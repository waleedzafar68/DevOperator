"""Connector configuration, inventory jobs, and durable observations."""

import json
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from time import time
from uuid import uuid4


MIGRATIONS = (
    (
        """
        CREATE TABLE connector_metadata (
            connector_id BIGINT PRIMARY KEY REFERENCES connectors(id) ON DELETE CASCADE,
            kind TEXT NOT NULL,
            owner TEXT NOT NULL,
            team TEXT NOT NULL,
            environment TEXT NOT NULL,
            enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
            config TEXT NOT NULL,
            revision TEXT NOT NULL
        )
        """,
        """
        CREATE TABLE connector_observations (
            connector_id BIGINT PRIMARY KEY REFERENCES connectors(id) ON DELETE CASCADE,
            inventory TEXT,
            last_success TEXT,
            checked_at TEXT NOT NULL,
            error TEXT
        )
        """,
        """
        CREATE TABLE connector_inventory_jobs (
            connector_id BIGINT PRIMARY KEY REFERENCES connectors(id) ON DELETE CASCADE,
            revision TEXT NOT NULL,
            queued_at DOUBLE PRECISION NOT NULL,
            token TEXT,
            lease_until DOUBLE PRECISION
        )
        """,
        """
        CREATE INDEX connector_inventory_job_order ON connector_inventory_jobs (queued_at, connector_id)
        """,
        """
        CREATE TABLE connector_audit (
            id TEXT PRIMARY KEY,
            connector_id BIGINT NOT NULL REFERENCES connectors(id) ON DELETE CASCADE,
            actor TEXT NOT NULL,
            event TEXT NOT NULL,
            recorded_at TEXT NOT NULL,
            details TEXT NOT NULL
        )
        """,
        """
        CREATE INDEX connector_audit_history ON connector_audit (connector_id, recorded_at)
        """,
    ),
)


def _timestamp(when):
    return datetime.fromtimestamp(when, timezone.utc).isoformat(timespec='microseconds')


def _json(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False)


class ConnectorOperations:
    def __init__(self, registry):
        self.registry = registry
        self.param = registry.param
        self.postgres = self.param == '%s'
        self._migrate()

    @contextmanager
    def _write(self):
        with closing(self.registry.connect()) as db, db:
            if not self.postgres:
                db.execute('BEGIN IMMEDIATE')
            yield db

    def _migrate(self):
        with self._write() as db:
            if self.postgres:
                db.execute('SELECT pg_advisory_xact_lock(324113503493)')
            db.execute('CREATE TABLE IF NOT EXISTS connector_operations_migrations (version INTEGER PRIMARY KEY)')
            versions = {row['version'] for row in db.execute('SELECT version FROM connector_operations_migrations')}
            for version, statements in enumerate(MIGRATIONS, start=1):
                if version in versions:
                    continue
                for statement in statements:
                    db.execute(statement)
                db.execute(
                    f'INSERT INTO connector_operations_migrations (version) VALUES ({self.param})', (version,)
                )

    def _metadata_row(self, db, connector_id, *, lock=False):
        lock_clause = ' FOR UPDATE' if lock and self.postgres else ''
        return db.execute(
            f'SELECT * FROM connector_metadata WHERE connector_id = {self.param}{lock_clause}', (connector_id,)
        ).fetchone()

    @staticmethod
    def _metadata(row):
        if row is None:
            return {
                'kind': 'docker_ssh', 'owner': '', 'team': '', 'environment': 'staging',
                'enabled': True, 'config': {}, 'revision': None,
            }
        return {
            'kind': row['kind'], 'owner': row['owner'], 'team': row['team'],
            'environment': row['environment'], 'enabled': bool(row['enabled']),
            'config': json.loads(row['config']), 'revision': row['revision'],
        }

    def metadata(self, connector_id):
        with closing(self.registry.connect()) as db:
            return self._metadata(self._metadata_row(db, connector_id))

    def _ensure_metadata(self, db, connector_id):
        p = self.param
        db.execute(
            f"INSERT INTO connector_metadata VALUES ({p}, 'docker_ssh', '', '', 'staging', 1, '{{}}', {p}) "
            'ON CONFLICT (connector_id) DO NOTHING', (connector_id, uuid4().hex),
        )
        return self._metadata_row(db, connector_id, lock=True)

    def save_metadata(
        self, connector_id, *, kind='docker_ssh', owner='', team='', environment='staging',
        enabled=True, config=None, invalidate=False, db=None,
    ):
        if db is None:
            with self._write() as connection:
                return self.save_metadata(
                    connector_id, kind=kind, owner=owner, team=team, environment=environment,
                    enabled=enabled, config=config, invalidate=invalidate, db=connection,
                )

        p = self.param
        old = self._metadata(self._ensure_metadata(db, connector_id))
        config = {} if config is None else config
        reset_snapshot = (
            invalidate or kind != old['kind'] or config != old['config']
            or team != old['team'] or environment != old['environment']
        )
        invalidate_jobs = reset_snapshot or bool(enabled) != old['enabled']
        revision = uuid4().hex if invalidate_jobs else old['revision']
        db.execute(
            f'UPDATE connector_metadata SET kind = {p}, owner = {p}, team = {p}, '
            f'environment = {p}, enabled = {p}, config = {p}, revision = {p} WHERE connector_id = {p}',
            (kind, owner, team, environment, int(bool(enabled)), _json(config), revision, connector_id),
        )
        if invalidate_jobs:
            db.execute(f'DELETE FROM connector_inventory_jobs WHERE connector_id = {p}', (connector_id,))
        if reset_snapshot:
            db.execute(f'DELETE FROM connector_observations WHERE connector_id = {p}', (connector_id,))
        return self._metadata(self._metadata_row(db, connector_id))

    def cancel(self, connector_id):
        """Discard queued and in-flight checks after a connector's target changes."""
        p = self.param
        with self._write() as db:
            self._ensure_metadata(db, connector_id)
            db.execute(
                f'UPDATE connector_metadata SET revision = {p} WHERE connector_id = {p}',
                (uuid4().hex, connector_id),
            )
            db.execute(f'DELETE FROM connector_inventory_jobs WHERE connector_id = {p}', (connector_id,))
            db.execute(f'DELETE FROM connector_observations WHERE connector_id = {p}', (connector_id,))

    def snapshot(self, connector_id):
        with closing(self.registry.connect()) as db:
            row = db.execute(f"""
                SELECT m.enabled, o.inventory, o.last_success, o.checked_at, o.error,
                       j.connector_id AS job_id, j.lease_until
                FROM connectors c
                LEFT JOIN connector_metadata m ON m.connector_id = c.id
                LEFT JOIN connector_observations o ON o.connector_id = c.id
                LEFT JOIN connector_inventory_jobs j ON j.connector_id = c.id
                WHERE c.id = {self.param}
            """, (connector_id,)).fetchone()
        if row is None:
            return {
                'status': 'unknown', 'last_success': None, 'checked_at': None, 'error': None,
                'inventory': None, 'job_pending': False,
            }
        if row['enabled'] == 0:
            status = 'disabled'
        elif row['job_id'] is not None:
            status = 'running' if row['lease_until'] and row['lease_until'] > time() else 'pending'
        elif row['error']:
            status = 'degraded'
        else:
            status = 'healthy' if row['last_success'] else 'unknown'
        return {
            'status': status, 'last_success': row['last_success'], 'checked_at': row['checked_at'],
            'error': row['error'], 'inventory': json.loads(row['inventory']) if row['inventory'] else None,
            'job_pending': row['job_id'] is not None,
        }

    def _queue(self, db, connector_id, now, *, due_before=None):
        p = self.param
        metadata = self._ensure_metadata(db, connector_id)
        if not metadata['enabled']:
            return False
        if due_before:
            row = db.execute(
                f'SELECT checked_at FROM connector_observations WHERE connector_id = {p}', (connector_id,)
            ).fetchone()
            if row and row['checked_at'] > due_before:
                return False
        queued = db.execute(
            f'INSERT INTO connector_inventory_jobs (connector_id, revision, queued_at) VALUES ({p}, {p}, {p}) '
            'ON CONFLICT (connector_id) DO NOTHING', (connector_id, metadata['revision'], now),
        )
        return queued.rowcount == 1

    def enqueue(self, connector_id, *, due_only=False):
        now = time()
        with self._write() as db:
            return self._queue(db, connector_id, now, due_before=_timestamp(now - 60) if due_only else None)

    def schedule_due(self, connector_ids, interval_seconds):
        if interval_seconds <= 0:
            return 0
        now = time()
        due_before = _timestamp(now - interval_seconds)
        # Commit each key individually so scheduling does not hold locks across a fleet.
        count = 0
        for connector_id in connector_ids:
            with self._write() as db:
                count += self._queue(db, connector_id, now, due_before=due_before)
        return count

    def claim(self, lease_seconds=60):
        token = uuid4().hex
        now = time()
        p = self.param
        lock_clause = ' FOR UPDATE OF j SKIP LOCKED' if self.postgres else ''
        with self._write() as db:
            job = db.execute(f"""
                SELECT j.connector_id, j.revision FROM connector_inventory_jobs j
                JOIN connector_metadata m ON m.connector_id = j.connector_id
                WHERE m.enabled = 1 AND j.revision = m.revision
                  AND (j.lease_until IS NULL OR j.lease_until <= {p})
                ORDER BY j.queued_at, j.connector_id LIMIT 1{lock_clause}
            """, (now,)).fetchone()
            if job is None:
                return None
            db.execute(
                f'UPDATE connector_inventory_jobs SET token = {p}, lease_until = {p} WHERE connector_id = {p}',
                (token, now + lease_seconds, job['connector_id']),
            )
            return {'connector_id': job['connector_id'], 'revision': job['revision'], 'token': token}

    def finish(self, job, *, inventory=None, error=None):
        if (inventory is None) == (error is None):
            raise ValueError('Supply an inventory snapshot or an error.')
        connector_id = job['connector_id']
        p = self.param
        now = time()
        stamp = _timestamp(now)
        with self._write() as db:
            metadata = self._metadata_row(db, connector_id, lock=True)
            if metadata is None or not metadata['enabled'] or metadata['revision'] != job['revision']:
                return False
            completed = db.execute(
                f'DELETE FROM connector_inventory_jobs WHERE connector_id = {p} '
                f'AND revision = {p} AND token = {p} AND lease_until > {p}',
                (connector_id, job['revision'], job['token'], now),
            )
            if completed.rowcount != 1:
                return False
            db.execute(f"""
                INSERT INTO connector_observations (connector_id, inventory, last_success, checked_at, error)
                VALUES ({p}, {p}, {p}, {p}, {p})
                ON CONFLICT (connector_id) DO UPDATE SET
                    inventory = COALESCE(excluded.inventory, connector_observations.inventory),
                    last_success = COALESCE(excluded.last_success, connector_observations.last_success),
                    checked_at = excluded.checked_at,
                    error = excluded.error
            """, (connector_id, _json(inventory) if inventory is not None else None,
                  stamp if inventory is not None else None, stamp, error))
        return True

    def audit(self, connector_id, actor, event, details=None, *, db=None):
        if db is None:
            with self._write() as connection:
                self.audit(connector_id, actor, event, details, db=connection)
            return
        p = self.param
        db.execute(
            f'INSERT INTO connector_audit VALUES ({p}, {p}, {p}, {p}, {p}, {p})',
            (uuid4().hex, connector_id, actor, event, _timestamp(time()), _json(details or {})),
        )

    def history(self, connector_id, limit=20):
        p = self.param
        with closing(self.registry.connect()) as db:
            rows = db.execute(f"""
                SELECT actor, event, recorded_at, details FROM connector_audit
                WHERE connector_id = {p} ORDER BY recorded_at DESC, id DESC LIMIT {p}
            """, (connector_id, max(0, min(limit, 100)))).fetchall()
        return [{**dict(row), 'details': json.loads(row['details'])} for row in rows]
