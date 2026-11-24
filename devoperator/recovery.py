import json
import os
import re
from contextlib import closing, contextmanager
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from http.client import HTTPException, HTTPSConnection
from time import time
from urllib.parse import urlsplit
from uuid import UUID, uuid4


ACTIVE = ('awaiting_approval', 'queued', 'dispatching', 'running', 'verifying', 'execution_unknown')
APPROVAL_SECONDS = 300
EXECUTION_SECONDS = 600
VERIFICATION_SECONDS = 120
INVENTORY_FRESHNESS_SECONDS = 120
_NAME = re.compile(r'[a-z0-9][a-z0-9_-]{0,62}')
_VERSION = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}')
_AUTHORITY = re.compile(r'(?:\[[0-9a-f:.]+\]|[a-z0-9.-]+)(?::[0-9]{1,5})?', re.I)


class RecoveryConflict(ValueError):
    pass


class RunnerUnavailable(Exception):
    pass


def _https_url(value):
    if not isinstance(value, str) or not 1 <= len(value) <= 512 or re.search(r'[\x00-\x20\x7f\\?#]', value):
        raise ValueError('Configure an HTTPS base or probe URL.')
    url = urlsplit(value)
    if url.scheme != 'https' or not url.hostname or not _AUTHORITY.fullmatch(url.netloc) or url.port == 0:
        raise ValueError('Configure an HTTPS URL without embedded credentials.')
    return url


@dataclass(frozen=True)
class RecoveryTarget:
    job_id: str
    job_version: str
    project: str
    service: str
    probe_url: str
    runner_url: str

    def __post_init__(self):
        if str(UUID(self.job_id)) != self.job_id:
            raise ValueError('Configure a canonical Rundeck job UUID.')
        if not _VERSION.fullmatch(self.job_version):
            raise ValueError('Configure a valid Rundeck job version.')
        if not (_NAME.fullmatch(self.project) and _NAME.fullmatch(self.service)):
            raise ValueError('Configure fixed Compose project and service names.')
        _https_url(self.probe_url)
        _https_url(self.runner_url)


@dataclass(frozen=True)
class RecoveryConfig:
    targets: dict
    runner: object | None

    @classmethod
    def from_env(cls, *, worker=True):
        raw = os.getenv('DEVOPERATOR_RECOVERY_TARGETS') or '{}'
        try:
            data = json.loads(raw)
            if not isinstance(data, dict):
                raise ValueError
            if not data:
                return cls({}, None)
            runner_url = _https_url(os.getenv('DEVOPERATOR_RUNDECK_URL', '')).geturl().rstrip('/')
            runner = Rundeck(runner_url, os.getenv('DEVOPERATOR_RUNDECK_TOKEN', '')) if worker else None
            targets = {}
            for connector_id, fields in data.items():
                if not re.fullmatch(r'[1-9][0-9]{0,17}', connector_id) or not isinstance(fields, dict):
                    raise ValueError
                targets[int(connector_id)] = RecoveryTarget(**fields, runner_url=runner_url)
        except (TypeError, ValueError, AttributeError, OverflowError):
            raise ValueError('The staging recovery configuration is invalid.') from None
        return cls(targets, runner)

    def target(self, connector_id):
        return self.targets.get(connector_id)


class Rundeck:
    def __init__(self, url, token):
        self.url = _https_url(url).geturl().rstrip('/')
        if not re.fullmatch(r'[!-~]{1,512}', token):
            raise ValueError('Configure a Rundeck API token.')
        self._token = token

    def _api(self, method, path, body=None):
        url = _https_url(self.url)
        headers = {'X-Rundeck-Auth-Token': self._token, 'Accept': 'application/json'}
        if body is not None:
            headers['Content-Type'] = 'application/json'
            body = json.dumps(body).encode()
        try:
            with closing(HTTPSConnection(url.hostname, url.port, timeout=5)) as conn:
                conn.request(method, url.path + path, body=body, headers=headers)
                with closing(conn.getresponse()) as response:
                    if not 200 <= response.status < 300:
                        raise RunnerUnavailable('Rundeck rejected the API request.')
                    content = response.read(65537)
            if len(content) > 65536:
                raise ValueError
            return json.loads(content)
        except (OSError, HTTPException, RecursionError, ValueError):
            raise RunnerUnavailable('Rundeck did not return a usable response.') from None

    @staticmethod
    def _options(target, action_id, connector_id):
        return {
            'operation_id': action_id, 'connector_id': str(connector_id),
            'compose_project': target.project, 'compose_service': target.service,
            'job_version': target.job_version,
        }

    def run(self, target, action_id, connector_id):
        if target.runner_url != self.url:
            raise RunnerUnavailable('The configured Rundeck endpoint changed.')
        data = self._api('POST', f'/api/18/job/{target.job_id}/run', {
            'options': self._options(target, action_id, connector_id),
        })
        execution = None
        if isinstance(data, dict):
            execution = data.get('id')
            if execution is None and isinstance(data.get('execution'), dict):
                execution = data['execution'].get('id')
        if type(execution) is not int or not 0 < execution < 2**63:
            raise RunnerUnavailable('Rundeck did not return an execution ID.')
        return execution

    def status(self, execution_id, target, action_id, connector_id):
        if target.runner_url != self.url or type(execution_id) is not int or execution_id <= 0:
            raise RunnerUnavailable('The execution cannot be read safely.')
        data = self._api('GET', f'/api/18/execution/{execution_id}')
        if not isinstance(data, dict) or data.get('id') != execution_id or not isinstance(data.get('status'), str):
            raise RunnerUnavailable('Rundeck did not confirm the execution identity.')
        job = data.get('job')
        if not isinstance(job, dict) or job.get('id') != target.job_id or not isinstance(job.get('options'), dict):
            raise RunnerUnavailable('Rundeck did not confirm the execution identity.')
        expected = self._options(target, action_id, connector_id)
        if any(job['options'].get(key) != value for key, value in expected.items()):
            raise RunnerUnavailable('The Rundeck execution options do not match the approved operation.')
        return data['status'].lower()


def service_probe(url):
    target = _https_url(url)
    try:
        with closing(HTTPSConnection(target.hostname, target.port, timeout=5)) as conn:
            conn.request('GET', target.path or '/')
            with closing(conn.getresponse()) as response:
                return 200 <= response.status < 300
    except (OSError, HTTPException):
        return False


def _iso(timestamp):
    return datetime.fromtimestamp(timestamp, timezone.utc).isoformat()


def _snapshot_service(snapshot, target, now):
    last_success = snapshot.get('last_success')
    if not last_success or snapshot.get('error') or snapshot.get('status') in ('degraded', 'disabled'):
        return None, []
    checked = datetime.fromisoformat(last_success).timestamp()
    if not -2 <= now - checked <= INVENTORY_FRESHNESS_SECONDS:
        return None, []
    containers = (snapshot.get('inventory') or {}).get('containers', [])
    return checked, [
        row for row in containers if row.get('project') == target.project and row.get('service') == target.service
    ]


class Recovery:
    def __init__(self, registry):
        self.registry = registry
        self.p = registry.param
        with self._write() as db:
            if self.p == '%s':
                db.execute('SELECT pg_advisory_xact_lock(672049211)')
            db.execute("""
                CREATE TABLE IF NOT EXISTS recovery_actions (
                    id TEXT PRIMARY KEY,
                    connector_id BIGINT NOT NULL REFERENCES connectors(id) ON DELETE CASCADE,
                    revision TEXT NOT NULL,
                    state TEXT NOT NULL,
                    target TEXT NOT NULL,
                    requested_by TEXT NOT NULL,
                    approved_by TEXT,
                    requested_at TEXT NOT NULL,
                    expires_at DOUBLE PRECISION NOT NULL,
                    deadline DOUBLE PRECISION,
                    next_check DOUBLE PRECISION NOT NULL,
                    lease_until DOUBLE PRECISION,
                    claim TEXT,
                    execution_id BIGINT,
                    verified_after DOUBLE PRECISION,
                    first_verified DOUBLE PRECISION,
                    detail TEXT NOT NULL
                )
            """)
            if self.p == '%s':
                db.execute('ALTER TABLE recovery_actions ADD COLUMN IF NOT EXISTS first_verified DOUBLE PRECISION')
            elif not any(column['name'] == 'first_verified' for column in db.execute('PRAGMA table_info(recovery_actions)')):
                db.execute('ALTER TABLE recovery_actions ADD COLUMN first_verified DOUBLE PRECISION')
            states = ','.join(f"'{state}'" for state in ACTIVE)
            db.execute(f"""
                CREATE UNIQUE INDEX IF NOT EXISTS recovery_actions_active
                ON recovery_actions(connector_id) WHERE state IN ({states})
            """)

    @contextmanager
    def _write(self):
        with closing(self.registry.connect()) as db, db:
            if self.p == '?':
                db.execute('BEGIN IMMEDIATE')
            yield db

    def list(self, connector_id):
        with closing(self.registry.connect()) as db:
            rows = db.execute(
                f'SELECT * FROM recovery_actions WHERE connector_id = {self.p} ORDER BY requested_at DESC LIMIT 20',
                (connector_id,),
            ).fetchall()
        return [{**dict(row), 'target': json.loads(row['target'])} for row in rows]

    def _expire(self, db, now):
        db.execute(
            f"UPDATE recovery_actions SET state = 'expired', detail = 'The approval window expired.' "
            f"WHERE state IN ('awaiting_approval', 'queued') AND expires_at <= {self.p}", (now,),
        )
        db.execute(
            f"UPDATE recovery_actions SET state = 'execution_unknown', claim = NULL, lease_until = NULL, "
            f"detail = 'Dispatch outcome was not recorded. Reconcile in Rundeck before retrying.' "
            f"WHERE state = 'dispatching' AND lease_until <= {self.p}", (now,),
        )

    def request(self, connector_id, revision, actor, target):
        if not revision or not actor or not isinstance(target, RecoveryTarget):
            raise RecoveryConflict('An authorized staging target is required.')
        action_id, now = uuid4().hex, time()
        values = (action_id, connector_id, revision, json.dumps(asdict(target)), actor, _iso(now),
                  now + APPROVAL_SECONDS, now)
        with self._write() as db:
            self._expire(db, now)
            inserted = db.execute(
                f'INSERT INTO recovery_actions (id, connector_id, revision, target, requested_by, requested_at, expires_at, next_check, state, detail) '
                f'VALUES ({", ".join([self.p] * len(values))}, \'awaiting_approval\', \'Awaiting a second person’s approval.\') '
                'ON CONFLICT DO NOTHING', values,
            )
            if inserted.rowcount != 1:
                raise RecoveryConflict('This connector already has an active recovery request.')
        return action_id

    def _decision(self, action_id, connector_id, revision, actor, state):
        if not actor:
            raise RecoveryConflict('A signed-in approver is required.')
        p, now = self.p, time()
        with self._write() as db:
            updated = db.execute(
                f'UPDATE recovery_actions SET state = {p}, approved_by = {p}, next_check = {p}, detail = {p} '
                f'WHERE id = {p} AND connector_id = {p} AND revision = {p} AND requested_by <> {p} '
                f"AND expires_at > {p} AND state = 'awaiting_approval'",
                (state, actor, now, 'Approved for staging.' if state == 'queued' else 'Rejected.',
                 action_id, connector_id, revision, actor, now),
            )
            if updated.rowcount != 1:
                raise RecoveryConflict('This request needs a different approver and unchanged, unexpired settings.')
        return action_id

    def approve(self, action_id, connector_id, revision, actor):
        return self._decision(action_id, connector_id, revision, actor, 'queued')

    def reject(self, action_id, connector_id, revision, actor):
        return self._decision(action_id, connector_id, revision, actor, 'rejected')

    def _claim(self, now):
        p = self.p
        lock = ' FOR UPDATE SKIP LOCKED' if p == '%s' else ''
        with self._write() as db:
            self._expire(db, now)
            row = db.execute(
                f"SELECT * FROM recovery_actions WHERE state IN ('queued', 'running', 'verifying') "
                f'AND next_check <= {p} AND (lease_until IS NULL OR lease_until <= {p}) '
                f'ORDER BY next_check, requested_at LIMIT 1{lock}', (now, now),
            ).fetchone()
            if row is None:
                return None
            row = dict(row)
            row['claim'] = uuid4().hex
            row['state'] = 'dispatching' if row['state'] == 'queued' else row['state']
            db.execute(
                f'UPDATE recovery_actions SET state = {p}, claim = {p}, lease_until = {p} WHERE id = {p}',
                (row['state'], row['claim'], now + 35, row['id']),
            )
            row['target'] = RecoveryTarget(**json.loads(row['target']))
            return row

    def _finish(self, action, state, detail, **fields):
        values = {'state': state, 'detail': detail, 'claim': None, 'lease_until': None, **fields}
        assignments = ', '.join(f'{key} = {self.p}' for key in values)
        with self._write() as db:
            db.execute(
                f'UPDATE recovery_actions SET {assignments} WHERE id = {self.p} AND claim = {self.p}',
                (*values.values(), action['id'], action['claim']),
            )

    @staticmethod
    def check_target(operations, connector_id, target):
        _, containers = _snapshot_service(operations.snapshot(connector_id), target, time())
        if not containers:
            raise RecoveryConflict('The named Compose service needs a successful inventory check within the last two minutes.')

    def step(self, operations, *, runner, target_for, revision_for):
        now = time()
        action = self._claim(now)
        if action is None:
            return False
        connector_id, target, state = action['connector_id'], action['target'], action['state']
        current = target_for(connector_id) == target and revision_for(connector_id) == action['revision']
        if not current or runner is None:
            ending = 'execution_unknown' if state == 'running' else 'blocked'
            self._finish(action, ending, 'The configured staging target or connector revision changed.')
        elif state == 'dispatching':
            try:
                self.check_target(operations, connector_id, target)
            except RecoveryConflict as error:
                self._finish(action, 'blocked', str(error))
                return True
            try:
                execution = runner.run(target, action['id'], connector_id)
            except (RunnerUnavailable, OSError):
                self._finish(action, 'execution_unknown', 'Rundeck did not confirm dispatch. Reconcile before retrying.')
            else:
                self._finish(action, 'running', 'Rundeck accepted the staging restart.',
                             execution_id=execution, deadline=time() + EXECUTION_SECONDS, next_check=time())
        elif state == 'running':
            self._poll(action, runner, now)
        else:
            self._verify(action, operations, now)
        return True

    def _poll(self, action, runner, now):
        if now >= action['deadline']:
            self._finish(action, 'execution_unknown', 'Rundeck did not confirm a final execution state.')
            return
        try:
            status = runner.status(action['execution_id'], action['target'], action['id'], action['connector_id'])
        except (RunnerUnavailable, OSError):
            status = None
        if status == 'succeeded':
            check_from = time()
            self._finish(action, 'verifying', 'Rundeck completed the restart. Checking inventory and service.',
                         verified_after=check_from, deadline=check_from + VERIFICATION_SECONDS, next_check=check_from)
        elif status in ('failed', 'aborted', 'timedout'):
            self._finish(action, 'failed', 'Rundeck reported an unsuccessful restart.')
        else:
            self._finish(action, 'running', 'Waiting for the Rundeck execution result.', next_check=now + 5)

    def _verify(self, action, operations, now):
        if now >= action['deadline']:
            self._finish(action, 'failed', 'The service did not pass both its Docker and HTTPS checks within the recovery window.')
            return
        target = action['target']
        snapshot = operations.snapshot(action['connector_id'])
        checked, containers = _snapshot_service(snapshot, target, now)
        first = action['first_verified']
        if checked is not None and checked > (first or action['verified_after']):
            if containers and all(
                row.get('state') == 'running' and row.get('health') == 'healthy' for row in containers
            ) and service_probe(target.probe_url):
                if first is not None:
                    self._finish(action, 'verified', 'Two fresh Docker readiness checks and independent HTTPS probes passed.')
                    return
                first = checked
            else:
                first = None
        elif snapshot.get('error'):
            first = None
        operations.enqueue(action['connector_id'])
        detail = ('One recovery check passed. Waiting for a second fresh observation.' if first is not None
                  else 'Waiting for fresh healthy Docker checks and successful HTTPS probes.')
        self._finish(action, 'verifying', detail, next_check=now + 5, first_verified=first)
