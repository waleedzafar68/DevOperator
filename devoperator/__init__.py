import hmac
import hashlib
import os
import re
import secrets
import sqlite3
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from threading import Lock
from time import monotonic
from urllib.parse import urlsplit

import psycopg
from flask import Flask, abort, g, jsonify, redirect, render_template, request, session, url_for
from itsdangerous import BadData, URLSafeTimedSerializer
from werkzeug.security import check_password_hash

from .ai_settings import AISettings, PROVIDERS as AI_PROVIDERS
from .connectors import ConnectorRegistry, DuplicateConnectorName, PostgresConnectorRegistry, database_url
from .docker import DemoDocker, InventoryUnavailable, SshDocker
from .identity import configure_identity
from .investigation import (
    BUNDLED_HOLMES_URL, MANAGED_DEEPSEEK, InvestigationStore, InvestigationUnavailable, log_container_names, run_next,
)
from .network import approved_ssh
from .operations import ConnectorOperations
from .providers import CONNECTOR_TYPES, ProviderUnavailable, validate_airflow_endpoint, validate_airflow_token
from .recovery import Recovery, RecoveryConfig, RecoveryConflict
from .worker import collect_docker_evidence
from . import managed_ssh


SESSION_SECONDS = 8 * 60 * 60


def create_app(config=None):
    app = Flask(__name__)
    app.config.from_mapping(
        SECRET_KEY=os.getenv('DEVOPERATOR_SECRET_KEY') or secrets.token_hex(32),
        OPERATOR=os.getenv('DEVOPERATOR_USER', 'operator'),
        PASSWORD_HASH=os.getenv('DEVOPERATOR_PASSWORD_HASH', ''),
        SSH_TARGET=os.getenv('DEVOPERATOR_SSH_TARGET', ''),
        SSH_TARGETS=tuple(os.getenv('DEVOPERATOR_SSH_TARGETS', '').replace(',', ' ').split()),
        CONNECTOR_DB=os.getenv('DEVOPERATOR_DB_PATH') or Path(app.instance_path) / 'connectors.sqlite3',
        CONNECTOR_KEY_FILE=os.getenv('DEVOPERATOR_CONNECTOR_KEY_FILE'),
        DEMO=False,
        SESSION_COOKIE_NAME='devoperator_session',
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE='Lax',
        PERMANENT_SESSION_LIFETIME=SESSION_SECONDS,
        SESSION_REFRESH_EACH_REQUEST=False,
        TRUSTED_HOSTS=os.getenv('DEVOPERATOR_PUBLIC_HOSTS', '127.0.0.1,localhost').split(','),
        SESSION_COOKIE_SECURE=os.getenv('DEVOPERATOR_SECURE_COOKIES') == '1',
        BACKGROUND=os.getenv('DEVOPERATOR_BACKGROUND') == '1',
        WORKER_PROCESS=False,
        COLLECTION_INTERVAL=int(os.getenv('DEVOPERATOR_COLLECTION_INTERVAL', '60')),
        AIRFLOW_ORIGINS=tuple(os.getenv('DEVOPERATOR_AIRFLOW_ORIGINS', '').replace(',', ' ').split()),
        SSH_NETWORKS=os.getenv('DEVOPERATOR_ALLOWED_SSH_NETWORKS'),
        MAX_CONTENT_LENGTH=8192,
    )
    app.config.update(config or {})
    host_offers = URLSafeTimedSerializer(app.secret_key, salt='connector-ssh-host-offer')
    key_path = app.config['CONNECTOR_KEY_FILE'] or Path(app.config['CONNECTOR_DB']).with_name('connector-master.key')
    legacy_target = app.config['SSH_TARGET']
    allowed_targets = dict.fromkeys(app.config['SSH_TARGETS'])
    if legacy_target:
        allowed_targets[legacy_target] = None
    adapters = {alias: SshDocker(alias) for alias in allowed_targets} if not app.config['DEMO'] else {}
    demo = DemoDocker() if app.config['DEMO'] else None
    registry = None
    if not demo:
        url = app.config['DATABASE_URL'] if 'DATABASE_URL' in app.config else database_url()
        registry = PostgresConnectorRegistry(url) if url else ConnectorRegistry(app.config['CONNECTOR_DB'])
    operations = ConnectorOperations(registry) if registry else None
    identity = configure_identity(app, registry) if registry and not app.config['WORKER_PROCESS'] else None
    networks = app.config['SSH_NETWORKS']
    if networks == '__local_default__':
        networks = None
    if networks is not None:
        networks = tuple(networks.replace(',', ' ').split())
    elif identity or os.getenv('DEVOPERATOR_OIDC_METADATA_URL'):
        networks = ()
    team_mode = bool(identity or os.getenv('DEVOPERATOR_OIDC_METADATA_URL'))
    recovery_config = RecoveryConfig.from_env(worker=app.config['WORKER_PROCESS']) if (
        registry and os.getenv('DEVOPERATOR_RECOVERY_TARGETS')
    ) else None
    recovery = Recovery(registry) if recovery_config and recovery_config.targets else None
    ai_settings_store = AISettings(registry, key_path, require_origins=team_mode) if registry else None
    investigations = InvestigationStore(registry) if registry else None

    def revision_for(connector_id):
        metadata = operations.metadata(connector_id)
        return metadata['revision'] if metadata['enabled'] and metadata['kind'] == 'docker_ssh' else None

    def recovery_target_for(connector_id):
        if not team_mode or not recovery:
            return None
        metadata = operations.metadata(connector_id)
        if metadata['kind'] != 'docker_ssh' or metadata['environment'] != 'staging' or not metadata['enabled']:
            return None
        return recovery_config.target(connector_id)

    def model_aliases(policy):
        result, _ = ai_settings_store.test_status(policy['connection_revision'])
        aliases = set((result or {}).get('models', [])) | ({policy['model']} if policy['model'] else set())
        if ai_settings_store.deepseek_available(policy):
            aliases.add(MANAGED_DEEPSEEK)
        elif ai_settings_store.managed_models:
            aliases.discard(MANAGED_DEEPSEEK)
        return sorted(aliases)

    def connector_ai_available(metadata, policy, workflow):
        return bool(app.config['BACKGROUND'] and metadata['kind'] == 'docker_ssh' and metadata['enabled']
                    and policy['enabled'] and policy['endpoint'] and not workflow['paused']
                    and metadata['environment'] in policy['environments'])

    def workflow_revision(policy, workflow):
        return f"{policy['revision']}:{workflow['revision']}"

    def log_destination(policy, model):
        effective_model = model or policy['model']
        destination = f"{policy['connection_revision']}:{policy['provider']}:{effective_model}"
        if effective_model == MANAGED_DEEPSEEK:
            destination += f":{policy['deepseek']['revision']}"
        return hashlib.sha256(destination.encode()).hexdigest()

    def log_capable(policy, connection):
        return bool(ai_settings_store.allow_bundled and policy['endpoint'] == BUNDLED_HOLMES_URL
                    and connection and connection['host_key'] and connection['auth_method'] == 'password')

    def prepare_investigation(connector_id):
        policy = ai_settings_store.load()
        workflow = investigations.settings(connector_id)
        metadata = operations.metadata(connector_id)
        revision = workflow_revision(policy, workflow)
        if connector_ai_available(metadata, policy, workflow):
            model = workflow['model'] or policy['model']
            if not model or model in model_aliases(policy):
                try:
                    return ai_settings_store.client({**policy, 'model': model}), revision
                except (ValueError, InvestigationUnavailable):
                    pass
        return None, revision

    def process_optional_jobs():
        worked = False
        if recovery and recovery_config.runner:
            worked = recovery.step(
                operations, runner=recovery_config.runner, target_for=recovery_target_for, revision_for=revision_for,
            )
        if investigations:
            policy = ai_settings_store.load()
            worked = ai_settings_store.run_test(policy) or worked
            worked = run_next(
                investigations, None, revision_for, prepare=prepare_investigation,
                collect=lambda job, scope: collect_docker_evidence(registry, job, scope, key_path, networks),
            ) or worked
        return worked

    if registry:
        app.extensions['ai_settings'] = ai_settings_store
        app.extensions['connector_services'] = {
            'registry': registry, 'operations': operations, 'adapters': adapters, 'key_path': key_path,
            'ssh_networks': networks, 'allowed_origins': app.config['AIRFLOW_ORIGINS'],
            'interval_seconds': app.config['COLLECTION_INTERVAL'],
            'extra_tick': process_optional_jobs if recovery or investigations else None,
        }
    app.config['TEAM_LOGIN'] = bool(identity)
    sessions = {}
    attempts = deque()
    state_lock = Lock()

    def principal():
        if 'connector_principal' not in g:
            g.connector_principal = identity.principal()
        return g.connector_principal

    def authorized():
        if identity:
            return principal() is not None
        with state_lock:
            return sessions.get(session.get('operator_session'), 0) > monotonic()

    def require_csrf():
        supplied = request.form.get('csrf', '').encode()
        expected = session.get('csrf', '').encode()
        if not expected or not hmac.compare_digest(supplied, expected):
            abort(400)

    def actor():
        return principal().subject if identity else app.config['OPERATOR']

    def audit(connector_id, event, details=None, db=None):
        attributes = dict(details or {})
        if identity:
            attributes['display_name'] = principal().display_name
        operations.audit(connector_id, actor(), event, attributes, db=db)

    def allowed(permission, metadata):
        return not identity or principal().allows(permission, metadata['team'], metadata['environment'])

    def can_manage_ai():
        return bool(ai_settings_store and (not identity or principal().allows('admin', '*', '*')))

    def render_ai_settings(page, error=None, status=200):
        settings = ai_settings_store.load()
        test_result, test_pending = ai_settings_store.test_status(settings['connection_revision'])
        safe = {key: settings[key] for key in ('enabled', 'model', 'provider', 'environments',
                                                'endpoint', 'has_token', 'source')}
        return render_template(
            'ai_settings.html', page=page, settings=safe, providers=AI_PROVIDERS,
            test_result=test_result, test_pending=test_pending, error=error,
            notice='Settings saved.' if request.args.get('saved') == '1' else None,
            deepseek=settings['deepseek'], managed_alias=MANAGED_DEEPSEEK,
            can_edit_deepseek=ai_settings_store.managed_models and settings['endpoint'] == BUNDLED_HOLMES_URL,
        ), status

    @app.route('/settings/ai', methods=['GET', 'POST'])
    def ai_settings():
        if not authorized():
            return redirect(url_for('login'))
        if not can_manage_ai():
            abort(403)
        if request.method == 'POST':
            require_csrf()
            try:
                ai_settings_store.save_policy(
                    enabled=request.form.get('enabled') == '1', model=request.form.get('model', '').strip(),
                    provider=request.form.get('provider', 'holmes_default'),
                    environments=request.form.getlist('environments'),
                )
            except ValueError as error:
                return render_ai_settings('ai', str(error), 400)
            return redirect(url_for('ai_settings', saved=1), code=303)
        return render_ai_settings('ai')

    @app.post('/settings/ai/deepseek')
    def save_deepseek_settings():
        if not authorized():
            return redirect(url_for('login'))
        if not can_manage_ai():
            abort(403)
        require_csrf()
        try:
            ai_settings_store.save_deepseek(
                request.form.get('endpoint', ''), request.form.get('model', '').strip(),
                request.form.get('api_key', '').strip(), request.form.get('remove_key') == '1',
            )
        except ValueError as error:
            return render_ai_settings('ai', str(error), 400)
        except OSError:
            return render_ai_settings('ai', 'Could not store the DeepSeek API key.', 503)
        return redirect(url_for('ai_settings', saved=1, _anchor='deepseek-provider'), code=303)

    @app.route('/settings/holmes', methods=['GET', 'POST'])
    def holmes_settings():
        if not authorized():
            return redirect(url_for('login'))
        if not can_manage_ai():
            abort(403)
        if request.method == 'POST':
            require_csrf()
            try:
                ai_settings_store.save_connection(
                    request.form.get('endpoint', ''), request.form.get('token', '').strip(),
                    request.form.get('remove_token') == '1',
                )
            except ValueError as error:
                return render_ai_settings('holmes', str(error), 400)
            except OSError:
                return render_ai_settings('holmes', 'Could not store the HolmesGPT token.', 503)
            return redirect(url_for('holmes_settings', saved=1), code=303)
        return render_ai_settings('holmes')

    @app.post('/settings/holmes/test')
    def test_holmes_settings():
        if not authorized():
            return redirect(url_for('login'))
        if not can_manage_ai():
            abort(403)
        require_csrf()
        try:
            ai_settings_store.request_test()
        except ValueError as error:
            return render_ai_settings('holmes', str(error), 400)
        return redirect(url_for('holmes_settings'), code=303)

    def visible_connectors():
        if not registry:
            return []
        return [
            {**record, **{key: metadata[key] for key in ('kind', 'team', 'environment', 'enabled', 'owner')}}
            for record in registry.list()
            if allowed('view', metadata := operations.metadata(record['id']))
        ]

    def active_connector(connector_id, permission='view'):
        if connector_id is not None:
            record = registry.get(connector_id) if registry else None
            if record is None or not allowed(permission, operations.metadata(connector_id)):
                abort(404)
            return record
        if registry:
            records = visible_connectors()
            if records:
                return records[0]
        return None

    def snapshot(record, managed=None, test=False):
        if record and app.config['BACKGROUND']:
            metadata = operations.metadata(record['id'])
            saved = operations.snapshot(record['id'])
            contents = saved.get('inventory') or {}
            target = metadata['config'].get('endpoint') if metadata['kind'] == 'airflow' else record['target']
            if managed:
                target = f"{managed['username']}@{managed['host']}:{managed['port']}"
            last_success = saved['last_success']
            stale = last_success and (
                datetime.now(timezone.utc) - datetime.fromisoformat(last_success)
            ).total_seconds() > app.config['COLLECTION_INTERVAL'] * 2
            return {
                'mode': 'live' if saved['last_success'] or saved['error'] else 'unconfigured',
                'target': target, 'containers': contents.get('containers', []), 'dags': contents.get('dags', []),
                'error': saved['error'], 'checked_at': saved['last_success'], 'status': saved['status'],
                'job_pending': saved['job_pending'],
                'stale': bool(stale),
            }
        if record and not operations.metadata(record['id'])['enabled']:
            return {'mode': 'unconfigured', 'target': record['target'], 'containers': [],
                    'error': None, 'checked_at': None, 'status': 'disabled'}
        if record and operations.metadata(record['id'])['kind'] == 'airflow':
            return {'mode': 'unconfigured', 'target': operations.metadata(record['id'])['config'].get('endpoint'),
                    'containers': [], 'dags': [], 'error': None, 'checked_at': None}
        if managed:
            display_target = f"{managed['username']}@{managed['host']}:{managed['port']}"
            view = {
                'mode': 'unconfigured', 'target': display_target, 'containers': [],
                'error': None, 'checked_at': managed['last_success'],
            }
            host_key = managed['host_key']
            if not test and not managed['last_success']:
                return view
            view['mode'] = 'live'
            try:
                remote = approved_ssh(managed, networks)
                if not host_key:
                    host_key = managed_ssh.discover_host_key(remote)
                rows = managed_ssh.inventory(remote, host_key, key_path)
            except InventoryUnavailable as problem:
                view['error'] = str(problem)
            else:
                now = datetime.now(timezone.utc).isoformat()
                if registry.record_success(managed, host_key, now):
                    view.update(containers=rows, checked_at=now)
                else:
                    view['error'] = 'The connection settings changed. Reload this connector and test it again.'
            return view
        target = record['target'] if record else legacy_target if not identity else None
        connector = demo or adapters.get(target)
        mode = 'unconfigured'
        rows = []
        error = None
        timestamp = None
        if connector:
            mode = 'demo' if demo else 'live'
            try:
                rows = connector.inventory()
                timestamp = datetime.now(timezone.utc)
            except InventoryUnavailable as problem:
                error = str(problem)
        return {
            'mode': mode, 'target': connector.target if connector else target or None,
            'containers': rows, 'error': error,
            'checked_at': timestamp.isoformat() if timestamp else None,
        }

    @app.after_request
    def secure_response(response):
        response.headers['Cache-Control'] = 'no-store'
        response.headers['X-Content-Type-Options'] = 'nosniff'
        response.headers['Referrer-Policy'] = 'no-referrer'
        response.headers['Content-Security-Policy'] = (
            "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
        )
        return response

    @app.get('/healthz')
    def health():
        try:
            if registry is not None:
                registry.check()
        except (psycopg.Error, sqlite3.Error):
            return jsonify(status='unavailable'), 503
        return jsonify(status='ok')

    @app.route('/login', methods=['GET', 'POST'])
    def login():
        if authorized():
            return redirect(url_for('dashboard'), code=303)
        if request.method == 'GET':
            session.setdefault('csrf', secrets.token_urlsafe(32))
            return render_template('login.html', sso=bool(identity))
        if identity:
            abort(405)
        require_csrf()
        with state_lock:
            now = monotonic()
            while attempts and attempts[0] <= now - 60:
                attempts.popleft()
            if len(attempts) >= 10:
                return render_template('login.html', error='Too many attempts. Try again in a minute.'), 429
            attempts.append(now)
        username = request.form.get('username', '').encode()
        password = request.form.get('password', '')
        password_hash = app.config['PASSWORD_HASH']
        valid_password = password_hash and len(password) <= 512 and check_password_hash(password_hash, password)
        if not (valid_password and hmac.compare_digest(username, app.config['OPERATOR'].encode())):
            return render_template('login.html', error='Check your username and password.'), 401

        token = secrets.token_urlsafe(32)
        with state_lock:
            now = monotonic()
            expired = [key for key, expiry in sessions.items() if expiry <= now]
            for key in expired:
                del sessions[key]
            if len(sessions) >= 128:
                del sessions[next(iter(sessions))]
            sessions[token] = now + SESSION_SECONDS
        session.clear()
        session.update(operator_session=token, csrf=secrets.token_urlsafe(32))
        session.permanent = True
        return redirect(url_for('dashboard'), code=303)

    @app.post('/logout')
    def logout():
        require_csrf()
        if identity:
            identity.logout()
        with state_lock:
            sessions.pop(session.get('operator_session'), None)
        session.clear()
        return redirect(url_for('login'), code=303)

    @app.get('/')
    @app.get('/connectors/<int:connector_id>')
    def dashboard(connector_id=None):
        if not authorized():
            return redirect(url_for('login'))
        record = active_connector(connector_id)
        connection = registry.managed(record['id']) if record else None
        return render_dashboard(record, connection, snapshot(record, connection))

    def render_dashboard(record, connection, inventory, host_candidates=(), host_discovery_error=None):
        metadata = operations.metadata(record['id']) if record else None
        target = recovery_target_for(record['id']) if record else None
        can_operate = record and allowed('operate', metadata)
        investigation = investigations.latest(record['id'], metadata['revision']) if can_operate and investigations else None
        ai_policy = ai_settings_store.load() if record and ai_settings_store else None
        workflow = investigations.settings(record['id']) if record and investigations else None
        rows = inventory['containers']
        counts = {
            'running': sum(row['state'] == 'running' for row in rows),
            'attention': sum(row['health'] == 'unhealthy' or row['state'] in {'dead', 'restarting'} for row in rows),
            'stopped': sum(row['state'] in {'exited', 'dead', 'created'} for row in rows),
        }
        setup = None
        if connection:
            using_password = connection['auth_method'] == 'password'
            setup = {
                'fingerprint': connection['fingerprint'],
                'authorized_key': None if using_password else managed_ssh.authorized_key(connection['public_key']),
                'using_password': using_password,
                'verified': bool(connection['host_key']) or bool(inventory['checked_at']),
            }
        return render_template(
            'dashboard.html', inventory=inventory, counts=counts,
            operator=principal().display_name if identity else app.config['OPERATOR'],
            active=record, connectors=visible_connectors(), setup=setup,
            metadata={**metadata, 'config': {field: metadata['config'].get(field) for field in ('logs_url', 'metrics_url')}}
            if metadata else None,
            provider=CONNECTOR_TYPES[metadata['kind']] if metadata else None,
            can_edit=record and allowed('admin', metadata),
            can_test=record and allowed('operate', metadata),
            can_create=not identity or principal().can_create,
            history=operations.history(record['id']) if record else [],
            background=app.config['BACKGROUND'],
            recovery_target=target,
            recovery_actions=recovery.list(record['id']) if record and recovery else [],
            can_approve=bool(target and allowed('approve', metadata)),
            viewer_id=actor(), investigation=investigation,
            can_manage_ai=can_manage_ai(),
            can_investigate=bool(can_operate and ai_policy and connector_ai_available(metadata, ai_policy, workflow)),
            ai_workflow=workflow,
            host_candidates=host_candidates, host_discovery_error=host_discovery_error,
        )

    @app.get('/api/inventory')
    @app.get('/api/connectors/<int:connector_id>/inventory')
    def inventory_api(connector_id=None):
        if not authorized():
            return jsonify(error='Sign in required.'), 401
        record = active_connector(connector_id)
        connection = registry.managed(record['id']) if record else None
        inventory = snapshot(record, connection)
        return jsonify(inventory), 502 if inventory['error'] and not app.config['BACKGROUND'] else 200

    @app.get('/api/connectors')
    def connectors_api():
        if not authorized():
            return jsonify(error='Sign in required.'), 401
        return jsonify(visible_connectors())

    def request_collection(record, connection, event):
        metadata = operations.metadata(record['id'])
        if not metadata['enabled']:
            abort(409, description='Enable this connector before testing or refreshing it.')
        if not app.config['BACKGROUND']:
            if metadata['kind'] == 'airflow':
                abort(409, description='Enable the background worker to run this connector.')
            inventory = snapshot(record, connection, test=True)
            return render_dashboard(record, connection, inventory), 502 if inventory['error'] else 200
        queued = operations.enqueue(record['id'])
        if queued:
            audit(record['id'], event)
        return redirect(url_for('dashboard', connector_id=record['id']), code=303)

    @app.post('/connectors/<int:connector_id>/investigate')
    def investigate_connector(connector_id):
        if not authorized():
            return redirect(url_for('login'))
        require_csrf()
        active_connector(connector_id, 'operate')
        metadata = operations.metadata(connector_id)
        if not allowed('operate', metadata):
            abort(404)
        if not investigations or not app.config['BACKGROUND'] or not metadata['enabled'] or metadata['kind'] != 'docker_ssh':
            abort(404)
        policy = ai_settings_store.load()
        workflow = investigations.settings(connector_id)
        if not connector_ai_available(metadata, policy, workflow):
            abort(409, description='AI investigations are paused or unavailable for this environment.')
        effective_model = workflow['model'] or policy['model']
        if effective_model and effective_model not in model_aliases(policy):
            abort(409, description='Review the saved connector model in AI workflow settings.')
        try:
            investigations.enqueue(connector_id, metadata['revision'], actor(), operations.snapshot(connector_id),
                                   ai_revision=workflow_revision(policy, workflow), settings=workflow,
                                   log_destination=log_destination(policy, workflow['model']), check_metadata=True)
        except ValueError as error:
            abort(409, description=str(error))
        audit(connector_id, 'investigation_requested')
        return redirect(url_for('dashboard', connector_id=connector_id), code=303)

    @app.route('/connectors/<int:connector_id>/ai', methods=['GET', 'POST'])
    def connector_ai(connector_id):
        if not authorized():
            return redirect(url_for('login'))
        record = active_connector(connector_id, 'admin')
        metadata = operations.metadata(connector_id)
        if not allowed('admin', metadata):
            abort(404)
        policy = ai_settings_store.load()
        workflow = investigations.settings(connector_id)
        connection = registry.managed(connector_id) if metadata['kind'] == 'docker_ssh' else None
        aliases = model_aliases(policy)
        log_ready = log_capable(policy, connection)
        choices = log_container_names(operations.snapshot(connector_id)) if log_ready else ()
        saved_containers = workflow['log_containers']
        saved_scope_current = (
            log_ready and connection['revision'] == workflow['log_connection']
            and log_destination(policy, workflow['model']) == workflow['log_destination']
        )
        error = None
        if request.method == 'POST':
            require_csrf()
            model = request.form.get('model', '').strip()
            selected = request.form.getlist('log_container')
            try:
                if model and model not in aliases:
                    raise ValueError('Choose a model from the current HolmesGPT model catalog.')
                if selected:
                    if not log_ready:
                        raise ValueError('Scoped logs require a verified managed SSH password connection and bundled HolmesGPT.')
                    if not model and not policy['model']:
                        raise ValueError('Select a named HolmesGPT model before enabling scoped logs.')
                    if (request.form.get('policy_revision') != policy['revision']
                            or request.form.get('log_connection_revision') != connection['revision']):
                        raise ValueError('HolmesGPT or the SSH connection changed. Review the workflow before saving.')
                    permitted = set(choices)
                    if saved_scope_current and log_destination(policy, model) == workflow['log_destination']:
                        permitted.update(saved_containers)
                    if not set(selected).issubset(permitted):
                        raise ValueError('Select containers from this connector’s current Docker inventory.')
                investigations.save_settings(
                    connector_id, paused=request.form.get('paused') == '1', model=model, log_containers=selected,
                    log_minutes=request.form.get('log_minutes', '15'), log_lines=request.form.get('log_lines', '200'),
                    log_connection=connection['revision'] if connection else '',
                    log_destination=log_destination(policy, model), metadata_revision=metadata['revision'],
                )
            except ValueError as problem:
                error = str(problem)
            else:
                audit(connector_id, 'connector_ai_updated')
                return redirect(url_for('connector_ai', connector_id=connector_id, saved='1'), code=303)
        return render_template(
            'connector_ai.html', connector=record, metadata=metadata, workflow=workflow, aliases=aliases,
            default_model=policy['model'] or 'HolmesGPT default',
            available=connector_ai_available(metadata, policy, workflow),
            endpoint=policy['endpoint'], policy_revision=policy['revision'],
            log_connection_revision=connection['revision'] if connection else '',
            log_ready=log_ready, log_stale=bool(saved_containers and not saved_scope_current),
            container_choices=choices, unavailable_containers=[name for name in saved_containers if name not in choices],
            error=error, saved=request.args.get('saved') == '1',
        ), 400 if error else 200

    @app.get('/api/connectors/<int:connector_id>/investigation')
    def investigation_activity(connector_id):
        if not authorized():
            return jsonify(error='Sign in required.'), 401
        active_connector(connector_id, 'operate')
        metadata = operations.metadata(connector_id)
        if not allowed('operate', metadata):
            abort(404)
        result = investigations.latest(connector_id, metadata['revision'])
        if result is None or (request.args.get('run') and result['id'] != request.args['run']):
            abort(404)
        return jsonify(result)

    @app.post('/connectors/<int:connector_id>/recovery')
    def request_recovery(connector_id):
        if not authorized():
            return redirect(url_for('login'))
        require_csrf()
        active_connector(connector_id, 'operate')
        target = recovery_target_for(connector_id)
        if not target or not app.config['BACKGROUND']:
            abort(404)
        try:
            recovery.check_target(operations, connector_id, target)
            recovery.request(connector_id, revision_for(connector_id), actor(), target)
        except RecoveryConflict as error:
            abort(409, description=str(error))
        audit(connector_id, 'staging_restart_requested', {'service': target.service})
        return redirect(url_for('dashboard', connector_id=connector_id), code=303)

    @app.post('/connectors/<int:connector_id>/recovery/<action_id>/<decision>')
    def decide_recovery(connector_id, action_id, decision):
        if not authorized():
            return redirect(url_for('login'))
        require_csrf()
        active_connector(connector_id, 'approve')
        target = recovery_target_for(connector_id)
        if not target or decision not in ('approve', 'reject') or not re.fullmatch(r'[0-9a-f]{32}', action_id):
            abort(404)
        decide = recovery.approve if decision == 'approve' else recovery.reject
        try:
            decide(action_id, connector_id, revision_for(connector_id), actor())
        except RecoveryConflict as error:
            abort(409, description=str(error))
        audit(connector_id, f'staging_restart_{decision}d', {'action_id': action_id})
        return redirect(url_for('dashboard', connector_id=connector_id), code=303)

    @app.post('/connectors/<int:connector_id>/test')
    def test_connector(connector_id):
        if not authorized():
            return redirect(url_for('login'))
        require_csrf()
        record = active_connector(connector_id, 'operate')
        connection = registry.managed(connector_id)
        metadata = operations.metadata(connector_id)
        if metadata['kind'] == 'docker_ssh' and not (
            connection and connection['fingerprint'] or not connection and record['target'] in adapters
        ):
            abort(400)
        return request_collection(record, connection, 'collection_requested')

    @app.post('/connectors/<int:connector_id>/host-keys')
    def discover_connector_host(connector_id):
        if not authorized():
            return redirect(url_for('login'))
        require_csrf()
        record = active_connector(connector_id, 'admin')
        connection = registry.managed(connector_id)
        if not connection or connection['fingerprint'] or not operations.metadata(connector_id)['enabled']:
            abort(409)
        inventory = snapshot(record, connection)
        try:
            candidates = managed_ssh.discover_host_keys(approved_ssh(connection, networks))
        except InventoryUnavailable as problem:
            return render_dashboard(record, connection, inventory, host_discovery_error=str(problem)), 502

        for candidate in candidates:
            candidate['offer'] = host_offers.dumps({
                'id': connector_id, 'revision': connection['revision'], 'key': candidate['key'],
                'fingerprint': candidate['fingerprint'],
            })
        return render_dashboard(record, connection, inventory, host_candidates=candidates)

    @app.post('/connectors/<int:connector_id>/trust-host')
    def trust_connector_host(connector_id):
        if not authorized():
            return redirect(url_for('login'))
        require_csrf()
        record = active_connector(connector_id, 'admin')
        connection = registry.managed(connector_id)
        if not operations.metadata(connector_id)['enabled']:
            abort(409)
        try:
            offer = host_offers.loads(request.form.get('host_key_offer', ''), max_age=300)
        except BadData:
            abort(409, description='Read the SSH host key again before trusting it.')
        if not connection or offer['id'] != connector_id or offer['revision'] != connection['revision']:
            abort(409, description='The connector changed. Read the SSH host key again.')
        if not registry.trust_host(connection, offer['fingerprint'], offer['key']):
            abort(409, description='This connector already has a trusted fingerprint. Open the connector to test it.')

        connection.update(fingerprint=offer['fingerprint'], host_key=offer['key'])
        audit(connector_id, 'ssh_host_trusted', {'fingerprint': offer['fingerprint']})
        return request_collection(record, connection, 'connection_test_requested')

    @app.get('/connectors/new')
    @app.post('/connectors')
    @app.route('/connectors/<int:connector_id>/edit', methods=['GET', 'POST'])
    def connector_form(connector_id=None):
        if not authorized():
            return redirect(url_for('login'))
        if registry is None:
            abort(404)
        current = active_connector(connector_id, 'admin') if connector_id is not None else None
        if not current and identity and not principal().can_create:
            abort(403)
        metadata = operations.metadata(connector_id) if current else {
            'kind': 'docker_ssh', 'owner': '', 'team': '', 'environment': 'staging', 'enabled': True, 'config': {},
        }
        attributes = {field: metadata[field] for field in ('kind', 'owner', 'team', 'environment', 'enabled')}
        endpoint = metadata['config'].get('endpoint', '')
        telemetry = {field: metadata['config'].get(field, '') for field in ('logs_url', 'metrics_url')}
        previous = registry.managed(connector_id) if current else None
        fields = {field: previous[field] for field in managed_ssh.FIELDS} if previous else {}
        name = current['name'] if current else ''
        target = current['target'] if current else None
        error = None
        status = 200
        if request.method == 'POST':
            require_csrf()
            name = request.form.get('name', '')
            target = request.form.get('target', '') or None
            try:
                fields = {field: request.form.get(field, '') for field in managed_ssh.FIELDS}
                attributes = {
                    'kind': request.form.get('kind', metadata['kind']),
                    'owner': request.form.get('owner', metadata['owner']).strip(),
                    'team': request.form.get('team', metadata['team']).strip(),
                    'environment': request.form.get('environment', metadata['environment']),
                    'enabled': request.form.get('enabled', '1' if metadata['enabled'] else '0') == '1',
                }
                if attributes['kind'] not in CONNECTOR_TYPES or current and attributes['kind'] != metadata['kind']:
                    raise ValueError('Choose a connector type when creating a connector.')
                if attributes['environment'] not in ('development', 'staging', 'production'):
                    raise ValueError('Choose a valid environment.')
                if len(attributes['owner']) > 80 or not re.fullmatch(r'[A-Za-z0-9_.-]{0,80}', attributes['team']):
                    raise ValueError('Enter a short owner and a valid team identifier.')
                if not allowed('admin', attributes):
                    abort(403)
                provider_config = metadata['config']
                settings = managed_ssh.validate_settings(fields) if attributes['kind'] == 'docker_ssh' else None
                if attributes['kind'] == 'airflow':
                    endpoint = validate_airflow_endpoint(
                        request.form.get('endpoint', ''), allowed_origins=app.config['AIRFLOW_ORIGINS']
                    )
                    token = request.form.get('api_token', '').strip()
                    if not token and (endpoint != provider_config.get('endpoint') or not provider_config.get('sealed_token')):
                        raise ValueError('Enter an API token for this Airflow endpoint.')
                    provider_config = {
                        'endpoint': endpoint,
                        'sealed_token': managed_ssh.cipher(key_path).encrypt(validate_airflow_token(token).encode()).decode()
                        if token else provider_config['sealed_token'],
                    }
                    target = None
                telemetry = {field: request.form.get(field, value).strip() for field, value in telemetry.items()}
                for address in telemetry.values():
                    if not address:
                        continue
                    url = urlsplit(address)
                    if (
                        len(address) > 1000 or url.scheme != 'https' or not url.hostname
                        or url.username is not None or any(char.isspace() or char == '\\' for char in address)
                    ):
                        raise ValueError('Enter an HTTPS link for logs and metrics.')
                provider_config = {**provider_config, **telemetry}
                if settings is None and previous:
                    raise ValueError('Keep a VM hostname and SSH username for this connector.')
                if not settings and target and target not in adapters and (not current or target != current['target']):
                    raise ValueError('Choose an approved SSH alias.')
                managed = None
                if settings:
                    managed = managed_ssh.prepare_record(settings, previous, key_path, request.form.get('password', ''))
                saved_target = None if settings else target
                invalidate = bool(current and (
                    managed or saved_target != current['target']
                    or any(provider_config.get(key) != metadata['config'].get(key) for key in ('endpoint', 'sealed_token'))
                    or attributes['team'] != metadata['team'] or attributes['environment'] != metadata['environment']
                ))
                def configure(db, saved_id):
                    operations.save_metadata(
                        saved_id, **attributes, config=provider_config, invalidate=invalidate, db=db,
                    )
                    audit(saved_id, 'connector_updated' if current else 'connector_created', {
                        'environment': attributes['environment'], 'enabled': attributes['enabled'],
                    }, db=db)
                saved_id = registry.save(name, saved_target, connector_id, managed, configure)
                return redirect(url_for('dashboard', connector_id=saved_id), code=303)
            except DuplicateConnectorName as problem:
                error, status = str(problem), 409
            except (ValueError, ProviderUnavailable) as problem:
                error, status = str(problem), 400
            except OSError:
                error, status = 'Could not save the connector key. Contact the DevOperator administrator.', 503
        return render_template(
            'connector_form.html', connector_id=connector_id, name=name, target=target,
            aliases=adapters, fields=fields, error=error,
            saved_password=bool(previous and previous['sealed_password']),
            saved_token=bool(metadata['config'].get('sealed_token')), endpoint=endpoint,
            attributes=attributes, connector_types=CONNECTOR_TYPES,
            telemetry=telemetry,
        ), status

    return app
