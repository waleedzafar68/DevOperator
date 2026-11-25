"""Run bounded connector reads independently of web requests."""

import logging
import sqlite3
from datetime import datetime, timezone
from threading import Event
from time import monotonic, time

import psycopg
from cryptography.fernet import InvalidToken

from . import managed_ssh
from .docker import InventoryUnavailable
from .network import approved_ssh
from .providers import ProviderUnavailable, airflow_inventory


logger = logging.getLogger(__name__)


def _eligible(registry, operations, adapters):
    for connector in registry.list():
        connector_id = connector['id']
        metadata = operations.metadata(connector_id)
        if not metadata['enabled']:
            continue
        if metadata['kind'] == 'airflow':
            config = metadata['config']
            if config.get('endpoint') and config.get('sealed_token'):
                yield connector_id
        elif metadata['kind'] == 'docker_ssh':
            settings = registry.managed(connector_id)
            if (settings and settings['fingerprint']) or (not settings and connector['target'] in adapters):
                yield connector_id


def _read_airflow(config, key_path, allowed_origins):
    try:
        endpoint = config['endpoint']
        token = managed_ssh.cipher(key_path).decrypt(config['sealed_token'].encode()).decode()
    except (AttributeError, KeyError, OSError, ValueError, InvalidToken) as error:
        raise ProviderUnavailable('The Airflow credential could not be read. Update the connector token.') from error
    return {'dags': airflow_inventory(endpoint, token, allowed_origins=allowed_origins)}


def _read_docker(connector, settings, adapters, key_path, ssh_networks):
    if settings:
        if not settings['fingerprint']:
            raise InventoryUnavailable('Trust the VM host key before requesting inventory.')
        connection = approved_ssh(settings, ssh_networks)
        host_key = connection['host_key'] or managed_ssh.discover_host_key(connection)
        return {'containers': managed_ssh.inventory(connection, host_key, key_path)}, host_key
    adapter = adapters.get(connector['target'])
    if adapter is None:
        raise InventoryUnavailable('Configure an approved SSH address before requesting inventory.')
    return {'containers': adapter.inventory()}, None


def collect_docker_evidence(registry, job, scope, key_path, ssh_networks, trace=None):
    settings = registry.managed(job['connector_id'])
    if not settings or not settings['host_key'] or settings['revision'] != scope['connection']:
        return {'status': 'unavailable', 'reason': 'The managed SSH connection changed. Review the connector log settings.'}
    end = int(job.get('created_at') or time())
    start = end - scope['minutes'] * 60
    try:
        connection = approved_ssh(settings, ssh_networks)
        evidence = managed_ssh.docker_evidence(
            connection, settings['host_key'], key_path, scope['id'], scope['container'], start, end, scope['limit'],
            **({'project': scope['project']} if scope.get('diagnostics') or scope.get('discover_env') else {}),
            **({'checks': scope['diagnostics']} if scope.get('diagnostics') else {}),
            **({'discover_env': True, 'url_inventory': scope.get('url_inventory', [])} if scope.get('discover_env') else {}),
            recent_logs=scope.get('recent_logs', True), legacy_inspect=scope.get('legacy_inspect', True), trace=trace,
        )
    except (InventoryUnavailable, ValueError) as error:
        return {'status': 'unavailable', 'reason': str(error)}
    return {
        **evidence, 'container_id': scope['id'][:12],
        'since': datetime.fromtimestamp(start, timezone.utc).isoformat(),
        'until': datetime.fromtimestamp(end, timezone.utc).isoformat(), 'limit': scope['limit'],
    }


def work_once(registry, operations, adapters, key_path, *, allowed_origins=(), ssh_networks=None):
    job = operations.claim()
    if job is None:
        return False
    connector_id = job['connector_id']
    connector = registry.get(connector_id)
    metadata = operations.metadata(connector_id)
    if not connector or not metadata['enabled'] or metadata['revision'] != job['revision']:
        return True
    settings = None
    host_key = None
    try:
        if metadata['kind'] == 'airflow':
            inventory = _read_airflow(metadata['config'], key_path, allowed_origins)
        elif metadata['kind'] == 'docker_ssh':
            settings = registry.managed(connector_id)
            # Do not use settings loaded after a concurrent edit invalidated this job.
            if operations.metadata(connector_id)['revision'] != job['revision']:
                return True
            inventory, host_key = _read_docker(connector, settings, adapters, key_path, ssh_networks)
        else:
            raise InventoryUnavailable('This connector type is unavailable.')
    except (InventoryUnavailable, ProviderUnavailable) as error:
        operations.finish(job, error=str(error))
        return True

    accepted = operations.finish(job, inventory=inventory)
    if accepted and settings and host_key:
        registry.record_success(settings, host_key, datetime.now(timezone.utc).isoformat())
    return True


def run_worker(
    registry, operations, adapters, key_path, interval_seconds=60, *,
    allowed_origins=(), ssh_networks=None, stop_event=None, extra_tick=None,
):
    stop = stop_event if stop_event is not None else Event()
    next_schedule = 0
    while not stop.is_set():
        try:
            now = monotonic()
            if interval_seconds > 0 and now >= next_schedule:
                operations.schedule_due(_eligible(registry, operations, adapters), interval_seconds)
                next_schedule = now + min(15, interval_seconds)
            worked = work_once(
                registry, operations, adapters, key_path,
                allowed_origins=allowed_origins, ssh_networks=ssh_networks,
            )
            if extra_tick is not None:
                try:
                    worked = bool(extra_tick()) or worked
                except Exception as error:
                    logger.error('Connector recovery worker step failed (%s). Inspect recovery history.', type(error).__name__)
            if not worked:
                stop.wait(1)
        except (psycopg.Error, sqlite3.Error):
            logger.warning('Connector worker database unavailable. It will retry.')
            stop.wait(3)
