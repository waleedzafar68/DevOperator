import click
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

from .ai_settings import AISettings, ENVIRONMENTS, PROVIDERS as AI_PROVIDERS
from .connectors import ConnectorRegistry, DuplicateConnectorName, PostgresConnectorRegistry, database_url
from .docker import HOST_DIAGNOSTICS, READ_COMMANDS, READ_FAMILIES, READ_CATALOG_VERSION, DemoDocker, InventoryUnavailable, SshDocker
from .topology import diagram_boundary
from .dependencies import catalog_url, dependency_map, external_suggestions, inferred_connections
from .topology import SERVICE_ROLES, saved_svg, service_role
from .dependencies import with_service_links
from .identity import configure_identity
from .findings import findings_html, incident_report_sections, workflow_steps
from .investigation import (
    AI_DEFAULTS, BUNDLED_HOLMES_URL, FRESH_SECONDS, MANAGED_MODELS, InvestigationStore, InvestigationUnavailable, log_container_names, run_next,
    REPORT_INSTRUCTIONS, log_line_limits, selected_inventory,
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
    app.jinja_env.globals['dependency_map'] = dependency_map
    app.jinja_env.filters['with_service_links'] = with_service_links
    app.jinja_env.globals.update(service_roles=SERVICE_ROLES, service_role=service_role)
    app.jinja_env.filters['saved_svg'] = saved_svg
    app.jinja_env.filters['findings_html'] = findings_html
    app.jinja_env.filters['incident_report_sections'] = incident_report_sections
    app.jinja_env.filters['workflow_steps'] = workflow_steps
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
        if ai_settings_store.managed_models and policy['endpoint'] == BUNDLED_HOLMES_URL:
            aliases.difference_update(MANAGED_MODELS)
            aliases.update(ai_settings_store.managed_aliases(policy))
        return sorted(aliases)

    def connector_ai_available(metadata, policy, workflow):
        return bool(app.config['BACKGROUND'] and metadata['kind'] == 'docker_ssh' and metadata['enabled']
                    and policy['enabled'] and policy['endpoint'] and not workflow['paused']
                    and (workflow.get('environment') or metadata['environment']) in policy['environments'])

    def flow_rows(rows, workflow):
        if workflow.get('project'):
            return [row for row in rows if row.get('project') == workflow['project']]
        assigned = set(workflow.get('excluded_projects', []))
        return [row for row in rows if row.get('project') not in assigned]

    def scoped_snapshot(connector_id, workflow):
        saved = operations.snapshot(connector_id)
        inventory = saved.get('inventory')
        if inventory:
            rows = flow_rows(inventory.get('containers', []), workflow)
            saved = {**saved, 'inventory': {**inventory, 'containers': rows}}
        return saved

    def scope_current(connector_id, subject):
        ids = subject.get('container_ids')
        if ids is None:
            return True
        try:
            workflow = investigations.settings(connector_id, subject.get('flow_id', 'default'))
            selected_inventory(scoped_snapshot(connector_id, workflow), ids, datetime.now(timezone.utc).timestamp())
        except ValueError:
            return False
        return True

    def workflow_revision(policy, workflow):
        return f"{policy['revision']}:{workflow['revision']}"

    def log_destination(policy, model):
        effective_model = model or policy['model']
        destination = f"{policy['connection_revision']}:{policy['provider']}:{effective_model}"
        if effective_model in MANAGED_MODELS and policy['endpoint'] == BUNDLED_HOLMES_URL:
            destination += f":{policy['connections'][MANAGED_MODELS[effective_model]]['revision']}"
        return hashlib.sha256(destination.encode()).hexdigest()

    def log_capable(policy, connection):
        return bool(ai_settings_store.allow_bundled and policy['endpoint'] == BUNDLED_HOLMES_URL
                    and connection and connection['host_key'] and connection['auth_method'] == 'password')

    def approved_log_names(policy, connection, workflow, snapshot, destination):
        if ((workflow['model'] or policy['model']) and log_capable(policy, connection)
                and connection['revision'] == workflow['log_connection']
                and destination == workflow['log_destination']):
            selectable = set(log_container_names(snapshot))
            return [name for name in workflow['log_containers'] if name in selectable]
        return []

    def prepare_investigation(connector_id, flow_id='default'):
        policy = ai_settings_store.load()
        try:
            workflow = investigations.settings(connector_id, flow_id)
        except ValueError:
            return None, None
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

    def queue_flow_run(connector_id, flow_id, actor_name, *, force=False, containers=()):
        workflow = investigations.settings(connector_id, flow_id)
        policy = ai_settings_store.load()
        client, revision = prepare_investigation(connector_id, flow_id)
        if client is None or (not containers and not workflow['discover_dependencies']):
            raise ValueError('Enable dependency discovery and a managed investigation model for this flow.')
        snapshot = scoped_snapshot(connector_id, workflow)
        destination = log_destination(policy, workflow['model'])
        names = approved_log_names(policy, registry.managed(connector_id), workflow, snapshot, destination)
        if not names or force and set(names) != set(workflow['log_containers']):
            raise ValueError('Refresh inventory and approve available evidence containers for the current model.')
        if containers:
            if not set(containers) <= set(names):
                raise ValueError('Select containers approved for this flow and model.')
            names = list(dict.fromkeys(containers))
        ids = [row['id'] for row in snapshot['inventory']['containers'] if row.get('name') in names]
        return investigations.enqueue(connector_id, operations.metadata(connector_id)['revision'], actor_name, snapshot,
                                      ai_revision=revision, settings=workflow, selected_logs=names, selected_ids=ids,
                                      log_destination=destination, check_metadata=True, diagram_only=not containers, force_diagram=force)

    @app.cli.command('investigate-flow')
    @click.argument('connector_id', type=int)
    @click.argument('flow_id')
    @click.argument('containers', nargs=-1, required=True)
    def investigate_flow_cli(connector_id, flow_id, containers):
        """Investigate named containers with their flow-approved read-only evidence."""
        try:
            run = queue_flow_run(connector_id, flow_id, 'Local operator', containers=containers)
        except ValueError as error:
            raise click.ClickException(str(error)) from error
        click.echo(run['id'])

    @app.cli.command('build-flow-diagram')
    @click.argument('connector_id', type=int)
    @click.argument('flow_id')
    @click.option('--force', is_flag=True, help='Rebuild with AI even when the stack is unchanged.')
    def build_flow_diagram_cli(connector_id, flow_id, force):
        try:
            run = queue_flow_run(connector_id, flow_id, 'Local administrator', force=force)
        except ValueError as error:
            raise click.ClickException(str(error)) from error
        click.echo(run['id'])

    @app.post('/connectors/<int:connector_id>/diagram')
    def build_diagram(connector_id):
        if not authorized():
            return redirect(url_for('login'))
        require_csrf()
        active_connector(connector_id, 'admin')
        metadata = operations.metadata(connector_id)
        flow = request_flow(connector_id, metadata, 'admin')
        try:
            run = queue_flow_run(connector_id, flow['flow_id'], actor(), force=request.form.get('mode') == 'rebuild')
        except ValueError as error:
            abort(409, description=str(error))
        return redirect(url_for('investigation_run', connector_id=connector_id, run_id=run['id']), code=303)

    def process_optional_jobs():
        worked = False
        if recovery and recovery_config.runner:
            worked = recovery.step(
                operations, runner=recovery_config.runner, target_for=recovery_target_for, revision_for=revision_for,
            )
        if investigations:
            policy = ai_settings_store.load()
            worked = ai_settings_store.run_test(policy) or worked
            if policy['enabled'] and policy['auto_environments']:
                for connector in registry.list():
                    connector_id = connector['id']
                    metadata = operations.metadata(connector_id)
                    for workflow in investigations.flows(connector_id):
                        environment = workflow.get('environment') or metadata['environment']
                        if (environment not in policy['auto_environments']
                                or not connector_ai_available(metadata, policy, workflow)):
                            continue
                        model = workflow['model'] or policy['model']
                        if model and model not in model_aliases(policy):
                            continue
                        snapshot = scoped_snapshot(connector_id, workflow)
                        destination = log_destination(policy, workflow['model'])
                        approved = []
                        if environment in policy['auto_log_environments']:
                            approved = approved_log_names(policy, registry.managed(connector_id), workflow,
                                                          snapshot, destination)
                        try:
                            scheduled = investigations.observe_unhealthy(
                                connector_id, metadata['revision'], workflow,
                                snapshot, workflow_revision(policy, workflow), approved, destination,
                            )
                        except ValueError:
                            continue
                        worked = bool(scheduled) or worked
            worked = run_next(
                investigations, None, revision_for, prepare=prepare_investigation, scope_current=scope_current,
                collect=lambda job, scope: collect_docker_evidence(
                    registry, job, scope, key_path, networks,
                    trace=lambda message: investigations.trace(job, scope['container'], message)),
            ) or worked
            worked = send_next_report() or worked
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

    def flow_allowed(permission, metadata, workflow):
        return allowed(permission, metadata) and allowed(permission, {
            **metadata, 'environment': workflow.get('environment') or metadata['environment'],
        })

    def request_flow(connector_id, metadata, permission, *, optional=False):
        flow_id = request.form.get('flow_id', request.args.get('flow_id'))
        if flow_id is None:
            visible = [flow for flow in investigations.flows(connector_id) if flow_allowed(permission, metadata, flow)]
            if visible:
                return visible[0]
            if metadata['kind'] == 'airflow':
                return dict(AI_DEFAULTS)
            if optional:
                return None
            if request.endpoint == 'connector_ai' and permission == 'admin':
                flow_id = 'new'
            else:
                abort(404)
        if flow_id == 'default' and metadata['kind'] == 'airflow' and not investigations.flows(connector_id):
            return dict(AI_DEFAULTS)
        if flow_id == 'new' and permission == 'admin' and metadata['kind'] == 'docker_ssh':
            return {**AI_DEFAULTS, 'flow_id': 'new', 'name': '', 'project': '',
                    'environment': metadata['environment'], 'per_container_lines': 100}
        try:
            workflow = investigations.settings(connector_id, flow_id)
        except ValueError:
            abort(404)
        if not flow_allowed(permission, metadata, workflow):
            abort(404)
        return workflow

    def can_manage_ai():
        return bool(ai_settings_store and (not identity or principal().allows('admin', '*', '*')))

    def render_ai_settings(page, error=None, status=200, *, provider_notice=None, opened_provider=None):
        settings = ai_settings_store.load()
        test_result, test_pending = ai_settings_store.test_status(settings['connection_revision'])
        safe = {key: settings[key] for key in ('enabled', 'model', 'provider', 'environments',
                                                'endpoint', 'has_token', 'source')}
        return render_template(
            'ai_settings.html', page=page, settings=safe, providers=AI_PROVIDERS,
            test_result=test_result, test_pending=test_pending, error=error,
            notice=provider_notice or ('Settings saved.' if request.args.get('saved') == '1' else None),
            opened_provider=opened_provider or request.args.get('provider_panel'),
            provider_connections=settings['connections'],
            managed_aliases=sorted(ai_settings_store.managed_aliases(settings)),
            managed_model_providers=MANAGED_MODELS,
            can_edit_models=ai_settings_store.managed_models and settings['endpoint'] == BUNDLED_HOLMES_URL,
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
                    auto_environments=request.form.getlist('auto_environments'),
                    auto_log_environments=request.form.getlist('auto_log_environments'),
                )
            except ValueError as error:
                return render_ai_settings('ai', str(error), 400)
            return redirect(url_for('ai_settings', saved=1), code=303)
        return render_ai_settings('ai')

    @app.post('/settings/ai/<provider>')
    def save_provider_settings(provider):
        if not authorized():
            return redirect(url_for('login'))
        if not can_manage_ai():
            abort(403)
        require_csrf()
        if provider not in ai_settings_store.load()['connections']:
            abort(404)
        try:
            if request.form.get('intent') == 'default':
                ai_settings_store.use_provider_as_default(provider, request.form.get('revision', ''))
                return redirect(url_for('ai_settings', provider_panel=provider, _anchor=f'{provider}-provider'), code=303)
            if request.form.get('intent') == 'test':
                from .model_gateway import test_provider
                config = test_provider(ai_settings_store, provider)
                label = AI_PROVIDERS[provider]['label']
                notice = (f"{label} connection verified with {config['model']}." if config['model']
                          else f"{label} connection verified.")
                return render_ai_settings('ai', provider_notice=notice,
                                          opened_provider=provider)
            ai_settings_store.save_provider(
                provider, endpoint=request.form.get('endpoint', '').strip(),
                model=request.form.get('model', '').strip(), key=request.form.get('api_key', '').strip(),
                remove_key=request.form.get('remove_key') == '1', region=request.form.get('region', '').strip(),
                workspace=request.form.get('workspace', '').strip(),
            )
        except (ValueError, InvestigationUnavailable) as error:
            return render_ai_settings('ai', str(error), 400, opened_provider=provider)
        except OSError:
            return render_ai_settings('ai', 'Could not store the provider API key.', 503, opened_provider=provider)
        return redirect(url_for('ai_settings', saved=1, provider_panel=provider, _anchor=f'{provider}-provider'), code=303)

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
            freshness_limit = app.config['COLLECTION_INTERVAL'] * 2
            if metadata['kind'] == 'docker_ssh':
                freshness_limit = min(freshness_limit, FRESH_SECONDS)
            stale = last_success and not -5 <= (
                datetime.now(timezone.utc) - datetime.fromisoformat(last_success)
            ).total_seconds() < freshness_limit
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
            "default-src 'self'; img-src 'self' blob:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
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
        ai_policy = ai_settings_store.load() if record and ai_settings_store else None
        workflow = request_flow(record['id'], metadata, 'view', optional=True) if record and investigations else None
        flows = investigations.flows(record['id']) if workflow else []
        if record and investigations and not workflow and investigations.flows(record['id']):
            inventory = {**inventory, 'containers': []}
        if workflow:
            inventory = {**inventory, 'containers': flow_rows(inventory['containers'], workflow)}
            can_operate = flow_allowed('operate', metadata, workflow)
        history = investigations.history(record['id'], metadata['revision'], workflow['flow_id']) if can_operate and workflow else []
        history = [run for run in history if flow_allowed('operate', metadata, {'environment': run.get('flow_environment')})]
        investigation = investigations.get(record['id'], metadata['revision'], history[0]['id']) if history else None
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
        overview = None
        if metadata and metadata['kind'] == 'docker_ssh' and ai_policy and workflow:
            alias = workflow['model'] or ai_policy['model']
            model_provider = MANAGED_MODELS.get(alias) if ai_policy['endpoint'] == BUNDLED_HOLMES_URL else None
            model = ai_policy['connections'][model_provider]['model'] if model_provider else alias
            scoped_logs = workflow['log_containers'] if (
                alias and log_capable(ai_policy, connection)
                and workflow['log_destination'] == log_destination(ai_policy, alias)
                and workflow['log_connection'] == connection['revision']
            ) else []
            overview = {
                'model': model or alias or 'HolmesGPT default',
                'inherited': not workflow['model'], 'log_count': len(scoped_logs),
                'model_available': not alias or alias in model_aliases(ai_policy),
                'global_paused': not ai_policy['enabled'],
                'environment_allowed': (workflow.get('environment') or metadata['environment']) in ai_policy['environments'],
                'has_endpoint': bool(ai_policy['endpoint']),
            }
        return render_template(
            'dashboard.html', inventory=inventory, counts=counts,
            operator=principal().display_name if identity else app.config['OPERATOR'],
            active=record, connectors=visible_connectors(), setup=setup,
            metadata={**metadata, 'config': {field: metadata['config'].get(field) for field in ('logs_url', 'metrics_url')}}
            if metadata else None,
            provider=CONNECTOR_TYPES[metadata['kind']] if metadata else None,
            can_edit=record and allowed('admin', metadata),
            can_edit_flow=bool(workflow and flow_allowed('admin', metadata, workflow)),
            editable_flow_ids={flow['flow_id'] for flow in flows if flow_allowed('admin', metadata, flow)},
            can_test=record and allowed('operate', metadata),
            can_create=not identity or principal().can_create,
            history=operations.history(record['id']) if record else [],
            background=app.config['BACKGROUND'],
            recovery_target=target,
            recovery_actions=recovery.list(record['id']) if record and recovery else [],
            can_approve=bool(target and allowed('approve', metadata)),
            viewer_id=actor(), investigation=investigation,
            investigation_history=history,
            can_manage_ai=can_manage_ai(),
            can_investigate=bool(workflow and can_operate and ai_policy and connector_ai_available(metadata, ai_policy, workflow)),
            ai_workflow=workflow, workflow=workflow, ai_overview=overview,
            flows=[flow for flow in flows if flow_allowed('view', metadata, flow)],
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
        return redirect(url_for('dashboard', connector_id=record['id'], flow_id=request.args.get('flow_id')), code=303)

    @app.post('/connectors/<int:connector_id>/investigate/preview')
    def investigation_preview(connector_id):
        return investigation_request(connector_id, confirm=False)

    @app.post('/connectors/<int:connector_id>/investigate')
    def investigate_connector(connector_id):
        return investigation_request(connector_id, confirm=True)

    def investigation_request(connector_id, confirm):
        if not authorized():
            return redirect(url_for('login'))
        require_csrf()
        record = active_connector(connector_id, 'operate')
        metadata = operations.metadata(connector_id)
        if not allowed('operate', metadata):
            abort(404)
        if not investigations or not app.config['BACKGROUND'] or not metadata['enabled'] or metadata['kind'] != 'docker_ssh':
            abort(404)
        policy = ai_settings_store.load()
        workflow = request_flow(connector_id, metadata, 'operate')
        if not connector_ai_available(metadata, policy, workflow):
            abort(409, description='AI investigations are paused or unavailable for this environment.')
        effective_model = workflow['model'] or policy['model']
        if effective_model and effective_model not in model_aliases(policy):
            abort(409, description='Review the saved connector model in AI workflow settings.')
        if confirm and 'preview' not in request.form:
            if 'container_id' in request.form or workflow['project'] or workflow['flow_id'] != 'default':
                abort(409, description='Review a fresh investigation preview before confirming selected containers.')
            try:
                investigations.enqueue(connector_id, metadata['revision'], actor(), scoped_snapshot(connector_id, workflow),
                                       ai_revision=workflow_revision(policy, workflow), settings=workflow,
                                       log_destination=log_destination(policy, workflow['model']), check_metadata=True)
            except ValueError as error:
                abort(409, description=str(error))
            audit(connector_id, 'investigation_requested')
            return redirect(url_for('dashboard', connector_id=connector_id), code=303)
        signer = URLSafeTimedSerializer(app.secret_key, salt='investigation-preview-v1')
        if confirm:
            try:
                preview = signer.loads(request.form.get('preview', ''), max_age=300)
            except BadData:
                abort(409, description='Review a fresh investigation preview before confirming.')
            identities = preview['ids']
        else:
            identities = request.form.getlist('container_id')
        saved = scoped_snapshot(connector_id, workflow)
        try:
            rows = selected_inventory(saved, identities, datetime.now(timezone.utc).timestamp())
        except ValueError as error:
            abort(409, description=str(error))
        connection = registry.managed(connector_id)
        destination = log_destination(policy, workflow['model'])
        selected_names = {row.get('name') for row in rows}
        log_names = [name for name in approved_log_names(policy, connection, workflow, saved, destination)
                     if name in selected_names]
        revision = workflow_revision(policy, workflow)
        target = f"{connection['username']}@{connection['host']}:{connection['port']}" if connection else record['target']
        binding = {
            'actor': actor(), 'connector': connector_id, 'revision': metadata['revision'], 'workflow': revision,
            'destination': destination, 'target': target, 'flow_id': workflow['flow_id'],
            'ids': [row['id'] for row in rows], 'names': [row.get('name') for row in rows], 'logs': log_names,
        }
        if not confirm:
            provider = MANAGED_MODELS.get(effective_model) if policy['endpoint'] == BUNDLED_HOLMES_URL else None
            model = policy['connections'][provider]['model'] if provider else effective_model
            line_limits = {name: limit for name, limit in log_line_limits(workflow, log_names).items() if name in log_names}
            return render_template('investigation_preview.html', connector=record, target=target, rows=rows,
                                   model=model or effective_model or 'HolmesGPT default', endpoint=policy['endpoint'],
                                   workflow=workflow, read_commands=READ_COMMANDS, logs=log_names, rows_observed=saved['last_success'],
                                   line_limits=line_limits, log_lines=sum(line_limits.values()),
                                   preview=signer.dumps(binding))
        if preview != binding:
            abort(409, description='The target, inventory, or AI settings changed. Review a new preview.')
        if request.form.get('inventory_only') == '1':
            log_names = []
        try:
            run = investigations.enqueue(connector_id, metadata['revision'], actor(), saved,
                                         ai_revision=revision, settings=workflow, selected_logs=log_names,
                                         log_destination=destination, selected_ids=identities, check_metadata=True)
        except ValueError as error:
            abort(409, description=str(error))
        audit(connector_id, 'investigation_requested')
        return redirect(url_for('investigation_run', connector_id=connector_id, run_id=run['id']), code=303)

    @app.route('/connectors/<int:connector_id>/ai', methods=['GET', 'POST'])
    def connector_ai(connector_id):
        if not authorized():
            return redirect(url_for('login'))
        record = active_connector(connector_id, 'admin')
        metadata = operations.metadata(connector_id)
        if not allowed('admin', metadata):
            abort(404)
        policy = ai_settings_store.load()
        workflow = request_flow(connector_id, metadata, 'admin')
        flows = investigations.flows(connector_id)
        flow_id = workflow['flow_id']
        connection = registry.managed(connector_id) if metadata['kind'] == 'docker_ssh' else None
        aliases = model_aliases(policy)
        log_ready = log_capable(policy, connection)
        snapshot_data = operations.snapshot(connector_id)
        rows = (snapshot_data.get('inventory') or {}).get('containers', [])
        restricted = {flow['project'] for flow in flows if flow.get('project') and not flow_allowed('admin', metadata, flow)}
        container_projects = {row['name']: row.get('project', '') for row in rows
                              if row.get('name') and row.get('project') not in restricted}
        projects = sorted({project for project in container_projects.values() if project})
        project = request.form.get('project', workflow.get('project', ''))
        if project == '__unassigned__':
            project = ''
        assigned = {flow['project'] for flow in flows if flow['project'] and flow['flow_id'] != flow_id}
        choices = tuple(name for name in log_container_names(snapshot_data) if name in container_projects) if log_ready else ()
        saved_containers = workflow['log_containers']
        flow_services = {row.get('service') or row['name'] for row in flow_rows(rows, workflow)
                         if row.get('name') in container_projects}
        latest = investigations.latest(connector_id, metadata['revision'], flow_id) if flow_id != 'new' else None
        saved_diagram = investigations.diagram(connector_id, flow_id, diagram_boundary(metadata, workflow)) if (
            flow_id != 'new' and metadata['kind'] == 'docker_ssh' and workflow.get('discover_dependencies')) else None
        if latest and latest.get('catalog_scope') != [metadata['team'], workflow['project'], workflow['environment'], workflow['revision']]:
            latest = None
        provider_catalog = investigations.catalog(metadata['team'], connector_id, workflow) if metadata['kind'] == 'docker_ssh' else ([], [])
        observed = ((latest or {}).get('evidence') or {}).get('dependencies', {}).get('edges', [])
        topology = (saved_diagram or {}).get('topology') or dependency_map(
            provider_catalog[1], observed, flow_services, (latest or {}).get('inferred_connections', []))
        providers = (topology or {}).get('providers', [])
        peer_input = request.form.get('dependency_peers', '\n'.join(workflow['dependency_peers']))
        saved_scope_current = (
            log_ready and connection['revision'] == workflow['log_connection']
            and log_destination(policy, workflow['model']) == workflow['log_destination']
        )
        error = None
        if request.method == 'POST':
            require_csrf()
            model = request.form.get('model', '').strip()
            selected = request.form.getlist('log_container')
            diagnostics = request.form.getlist('diagnostic')
            if HOST_DIAGNOSTICS.intersection(diagnostics) and not can_manage_ai():
                abort(403)
            recent_logs = 'recent_logs' in request.form if 'family_form' in request.form else workflow['recent_logs']
            expected = request.form.getlist('expected_running')
            environment = request.form.get('environment', workflow.get('environment') or metadata['environment'])
            try:
                if 'all_reads' in request.form:
                    if request.form.get('catalog_version') != str(READ_CATALOG_VERSION):
                        raise ValueError('The read catalog changed. Reload and review the available commands.')
                    diagnostics = sorted(set(READ_COMMANDS) - {'recent'} - (set() if can_manage_ai() else HOST_DIAGNOSTICS))
                    recent_logs = True
                restricted_reads = HOST_DIAGNOSTICS.intersection(workflow['diagnostics'])
                if restricted_reads and not can_manage_ai() and selected:
                    if (not saved_scope_current or not set(selected) <= set(saved_containers)
                            or int(request.form.get('log_minutes', '15')) > workflow['log_minutes']
                            or project != workflow['project'] or environment != workflow['environment']
                            or log_destination(policy, model) != workflow['log_destination']):
                        raise ValueError('A platform admin must review host or audit reads for the changed scope.')
                    diagnostics = sorted(set(diagnostics) | restricted_reads)
                planning = 'planning' in request.form
                discovery = ('discover_dependencies' in request.form if 'dependency_peers' in request.form
                             else workflow['discover_dependencies'])
                if (planning or discovery) and (policy['endpoint'] != BUNDLED_HOLMES_URL
                        or (model or policy['model']) not in MANAGED_MODELS):
                    raise ValueError('Select a managed model on bundled HolmesGPT to enable brief preparation.')
                if metadata['kind'] == 'docker_ssh':
                    if flow_id == 'new' and not request.form.get('project'):
                        raise ValueError('Choose a scope for this flow.')
                    if not environment or not allowed('admin', {**metadata, 'environment': environment}):
                        abort(403)
                    if project and project not in projects and project != workflow.get('project'):
                        raise ValueError('Select a Compose project from this connector’s inventory.')
                eligible = {name for name, group in container_projects.items()
                            if (group == project if project else group not in assigned)}
                if project == workflow['project']:
                    eligible.update(name for name in workflow['expected_running']
                                    if name not in {row.get('name') for row in rows})
                if not set(expected) <= eligible:
                    raise ValueError('Choose expected-running containers from this flow.')
                if model and model not in aliases:
                    raise ValueError('Choose a model from the current HolmesGPT model catalog.')
                if not recent_logs and not diagnostics:
                    selected = []
                if selected:
                    if not log_ready:
                        raise ValueError('Scoped logs require a verified managed SSH password connection and bundled HolmesGPT.')
                    if not model and not policy['model']:
                        raise ValueError('Select a named HolmesGPT model before enabling scoped logs.')
                    if (request.form.get('policy_revision') != policy['revision']
                            or request.form.get('log_connection_revision') != connection['revision']):
                        raise ValueError('HolmesGPT or the SSH connection changed. Review the workflow before saving.')
                    permitted = set(choices)
                    if project:
                        permitted = {name for name in permitted if container_projects.get(name) == project}
                    else:
                        permitted = {name for name in permitted if container_projects.get(name) not in assigned}
                    if saved_scope_current and project == (workflow.get('project') or '') and log_destination(policy, model) == workflow['log_destination']:
                        permitted.update(name for name in saved_containers if name not in {row.get('name') for row in rows})
                    if not set(selected).issubset(permitted):
                        raise ValueError('Select containers from this connector’s current Docker inventory.')
                service_links = None
                roles = dict(workflow['service_roles'])
                for name in [*flow_services, *('provider:' + p for p in providers)]:
                    field = 'service_role:' + name
                    if field in request.form:
                        value = request.form[field]
                        if value and value not in SERVICE_ROLES:
                            raise ValueError('Choose a listed service classification.')
                        if value:
                            roles[name] = value
                        else:
                            roles.pop(name, None)
                if 'edit_service_links' in request.form:
                    removed = set(request.form.getlist('remove_link'))
                    service_links = [pair for i, pair in enumerate(workflow['service_links']) if str(i) not in removed]
                    callers = request.form.getlist('link_caller')
                    targets = request.form.getlist('link_target')
                    if len(callers) != len(targets):
                        raise ValueError('Each connection needs a calling service and a destination.')
                    for caller, target in zip(callers, targets):
                        if not caller and not target:
                            continue
                        if (project != workflow['project'] or environment != workflow['environment']
                                or caller == target or {caller, target} - flow_services):
                            raise ValueError('Choose two different services in the saved flow scope.')
                        if [caller, target] not in service_links:
                            service_links.append([caller, target])
                saved_workflow = investigations.save_settings(
                    connector_id, paused=request.form.get('paused') == '1', model=model, log_containers=selected,
                    expected_running=expected, diagnostics=diagnostics,
                    dependency_peers=peer_input.split() if 'dependency_peers' in request.form else None,
                    discover_dependencies=discovery, service_links=service_links, service_roles=roles,
                    recent_logs=recent_logs, planning=planning, focus=request.form.get('focus', workflow['focus']),
                    legacy_inspect=workflow['legacy_inspect'] and (
                        'family_form' not in request.form or bool(recent_logs and saved_containers)),
                    flow_id=flow_id, name=request.form.get('name', workflow.get('name', '')),
                    project=project, environment=environment, per_container_lines=request.form.get('per_container_lines') or None,
                    expected_flow_revision=(request.form.get('flow_revision', workflow['revision']) if flows or flow_id != 'default' else None),
                    log_minutes=request.form.get('log_minutes', '15'), log_lines=request.form.get('log_lines', '200'),
                    log_connection=connection['revision'] if connection else '',
                    log_destination=log_destination(policy, model), metadata_revision=metadata['revision'],
                )
            except ValueError as problem:
                error = str(problem)
            else:
                audit(connector_id, 'connector_ai_updated', {'flow_id': saved_workflow['flow_id']})
                return redirect(url_for('connector_ai', connector_id=connector_id, saved='1',
                                        flow_id=saved_workflow['flow_id']), code=303)
        return render_template(
            'connector_ai.html', connector=record, metadata=metadata, workflow=workflow, aliases=aliases, latest=latest, flow_services=flow_services, saved_diagram=saved_diagram,
            flows=[flow for flow in flows if flow_allowed('admin', metadata, flow)],
            projects=projects, container_projects=container_projects, assigned=assigned,
            flow_environments=[env for env in ENVIRONMENTS if allowed('admin', {**metadata, 'environment': env})],
            default_model=policy['model'] or 'HolmesGPT default',
            available=connector_ai_available(metadata, policy, workflow),
            endpoint=policy['endpoint'], policy_revision=policy['revision'],
            log_connection_revision=connection['revision'] if connection else '',
            read_families=READ_FAMILIES, read_commands=READ_COMMANDS, catalog_version=READ_CATALOG_VERSION,
            report_instructions=REPORT_INSTRUCTIONS, managed_aliases=list(MANAGED_MODELS),
            peer_input=peer_input,
            provider_catalog=provider_catalog, topology=topology, observed=observed, providers=providers,
            bundled_planner=policy['endpoint'] == BUNDLED_HOLMES_URL, host_checks=HOST_DIAGNOSTICS, host_allowed=can_manage_ai(),
            log_ready=log_ready, log_stale=bool(saved_containers and not saved_scope_current),
            container_choices=choices, unavailable_containers=[name for name in saved_containers if name not in choices],
            error=error, saved=request.args.get('saved') == '1',
        ), 400 if error else 200

    @app.route('/connectors/<int:connector_id>/ai/delete', methods=['GET', 'POST'])
    def delete_flow(connector_id):
        if not authorized():
            return redirect(url_for('login'))
        if request.method == 'POST':
            require_csrf()
        record = active_connector(connector_id, 'admin')
        metadata = operations.metadata(connector_id)
        flow = request_flow(connector_id, metadata, 'admin')
        if metadata['kind'] != 'docker_ssh' or flow['flow_id'] == 'new':
            abort(404)
        error = None
        if request.method == 'POST':
            try:
                investigations.delete_flow(
                    connector_id, flow['flow_id'], request.form.get('flow_revision'),
                    request.form.get('connector_revision'),
                    lambda db: audit(connector_id, 'flow_deleted', {
                        key: flow[key] for key in ('flow_id', 'name', 'project', 'environment')
                    }, db=db),
                )
            except ValueError as problem:
                error = str(problem)
            else:
                return redirect(url_for('dashboard', connector_id=connector_id, deleted='1'), code=303)
        return render_template('delete_flow.html', connector=record, workflow=flow,
                               metadata=metadata, error=error), 409 if error else 200

    @app.get('/investigations')
    def investigation_list():
        if not authorized():
            return redirect(url_for('login'))
        runs = []
        for connector in visible_connectors():
            metadata = operations.metadata(connector['id'])
            environments = [env for env in ('', *ENVIRONMENTS)
                            if flow_allowed('operate', metadata, {'environment': env})]
            if not environments:
                continue
            flows = {flow['flow_id']: flow['name'] for flow in investigations.flows(connector['id'])
                     if flow_allowed('operate', metadata, flow)}
            for run in investigations.recent_runs(connector['id'], metadata['revision'], environments):
                runs.append({**run, 'connector': connector['name'], 'connector_id': connector['id'],
                             'flow': flows.get(run['flow_id'], 'Archived flow'),
                             'environment': run['flow_environment'] or metadata['environment']})
        runs.sort(key=lambda run: run['created_at'], reverse=True)
        return render_template('investigations.html',
                               active=[run for run in runs if run['status'] in ('queued', 'running')],
                               recent=[run for run in runs if run['status'] not in ('queued', 'running')][:50])

    def dependency_review_context(result, connector_id, metadata):
        scope = result.get('catalog_scope')
        if not scope or result['status'] in ('queued', 'running'):
            return None
        flow = next((item for item in investigations.flows(connector_id) if item['flow_id'] == result['flow_id']), None)
        if (not flow or not flow_allowed('admin', metadata, flow) or
                scope != [metadata['team'], flow['project'], flow['environment'], flow['revision']]):
            return None
        entries, links = investigations.catalog(metadata['team'], connector_id, flow)
        graph = (result.get('evidence') or {}).get('dependencies', {})
        services = result['flow_services'] or graph.get('services', [])
        inferred = inferred_connections(result['signals'], result.get('brief'), services, entries, flow['dependency_peers'])
        pending = external_suggestions([{**link, 'peer': link['provider']} for link in inferred], services, entries, links)
        return dict(flow=flow, entries=entries, pending=pending, links=links, inferred=inferred)

    @app.post('/connectors/<int:connector_id>/investigations/<run_id>/dependency')
    def review_dependency(connector_id, run_id):
        if not authorized():
            return redirect(url_for('login'))
        require_csrf()
        active_connector(connector_id, 'operate')
        metadata = operations.metadata(connector_id)
        result = investigations.get(connector_id, metadata['revision'], run_id)
        review = dependency_review_context(result, connector_id, metadata) if result else None
        if not review:
            abort(403)
        candidate = next((item for item in review['pending'] if item['id'] == request.form.get('signal')), None)
        if candidate:
            choice = request.form.get('provider', '')
            create = choice == '+'
            provider = request.form.get('name', '').strip().lower() if create else choice
            dismiss = request.form.get('action') == 'dismiss'
            if not dismiss and not provider:
                abort(400)
            try:
                investigations.review_dependency(metadata['team'], connector_id, review['flow'], candidate,
                                                 None if dismiss else provider,
                                                 catalog_url(request.form.get('status_url', '')) if create and not dismiss else '',
                                                 create and not dismiss)
            except ValueError as error:
                return str(error), 400
        return redirect(url_for('investigation_run', connector_id=connector_id, run_id=run_id), code=303)

    @app.get('/connectors/<int:connector_id>/investigations/<run_id>')
    def investigation_run(connector_id, run_id):
        if not authorized():
            return redirect(url_for('login'))
        record = active_connector(connector_id, 'operate')
        result = investigations.get(connector_id, operations.metadata(connector_id)['revision'], run_id)
        if result is None or not flow_allowed('operate', operations.metadata(connector_id), {'environment': result.get('flow_environment')}):
            abort(404)
        metadata = operations.metadata(connector_id)
        back_flow = next((flow['flow_id'] for flow in investigations.flows(connector_id)
                          if flow['flow_id'] == result['flow_id'] and flow_allowed('view', metadata, flow)), None)
        return render_template('investigation_run.html', active=record, investigation=result, back_flow=back_flow,
                               review=dependency_review_context(result, connector_id, metadata),
                               report_environment=result['flow_environment'] or metadata['environment'],
                               report_ready=has_report_destination(connector_id, metadata['team'], result['flow_environment'] or metadata['environment']),
                               can_configure_reports=can_manage_ai())

    @app.post('/connectors/<int:connector_id>/investigations/<run_id>/guidance')
    def steer_investigation(connector_id, run_id):
        if not authorized():
            return redirect(url_for('login'))
        require_csrf()
        active_connector(connector_id, 'operate')
        metadata = operations.metadata(connector_id)
        run = investigations.get(connector_id, metadata['revision'], run_id)
        if not run or not flow_allowed('operate', metadata, {'environment': run['flow_environment']}):
            abort(404)
        try:
            workflow = investigations.settings(connector_id, run['flow_id'])
        except ValueError:
            abort(409, description='The investigation flow is no longer available.')
        if not flow_allowed('operate', metadata, workflow):
            abort(404)
        client, revision = prepare_investigation(connector_id, run['flow_id'])
        if client is None:
            abort(409, description='AI investigations are paused or unavailable for this flow.')
        try:
            investigations.steer(connector_id, metadata['revision'], run_id, revision, actor(),
                                 request.form.get('focus', ''), scope_current=scope_current)
        except ValueError as error:
            abort(409, description=str(error))
        return redirect(url_for('investigation_run', connector_id=connector_id, run_id=run_id), code=303)

    @app.get('/api/connectors/<int:connector_id>/investigation')
    def investigation_activity(connector_id):
        if not authorized():
            return jsonify(error='Sign in required.'), 401
        active_connector(connector_id, 'operate')
        metadata = operations.metadata(connector_id)
        run_id = request.args.get('run')
        result = (investigations.get(connector_id, metadata['revision'], run_id) if run_id is not None
                  else investigations.latest(connector_id, metadata['revision'], request_flow(connector_id, metadata, 'operate')['flow_id']))
        if result is None or not flow_allowed('operate', metadata, {'environment': result.get('flow_environment')}):
            abort(404)
        if request.args.get('activity_only') == '1':
            result.pop('collected_logs', None)
            result['summary_html'] = findings_html(result['summary'])
            result['workflow_steps'] = workflow_steps(result)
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

    from .report_delivery import register_reports
    send_next_report, has_report_destination = register_reports(app, registry, key_path, investigations, operations, authorized, can_manage_ai,
                                        active_connector, flow_allowed, require_csrf, audit)
    return app
