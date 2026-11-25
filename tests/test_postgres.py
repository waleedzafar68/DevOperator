import os
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

import psycopg
from psycopg import sql
from psycopg.conninfo import make_conninfo

from devoperator import create_app
from devoperator.connectors import (
    ConnectorRegistry, DuplicateConnectorName, PostgresConnectorRegistry, database_url,
)
from devoperator.managed_ssh import prepare_record
from devoperator.investigation import InvestigationStore
from devoperator.operations import ConnectorOperations


@unittest.skipUnless(os.getenv('DEVOPERATOR_TEST_POSTGRES'), 'requires the Compose PostgreSQL service')
class PostgresRegistryTests(unittest.TestCase):
    def setUp(self):
        source_directory = tempfile.TemporaryDirectory()
        self.addCleanup(source_directory.cleanup)
        self.source = Path(source_directory.name) / 'connectors.sqlite3'
        self.base_url = database_url()
        self.schema = 'test_' + uuid4().hex
        self.execute_schema('CREATE SCHEMA {}')
        self.addCleanup(self.execute_schema, 'DROP SCHEMA {} CASCADE')
        self.url = make_conninfo(self.base_url, options=f'-csearch_path={self.schema}')
        self.registry = PostgresConnectorRegistry(self.url)

    def execute_schema(self, statement):
        with psycopg.connect(self.base_url) as db:
            db.execute(sql.SQL(statement).format(sql.Identifier(self.schema)))

    def test_registry_reopens_and_enforces_unique_names(self):
        connector = self.registry.save('Noodleflow VM', 'noodleflow')
        reopened = PostgresConnectorRegistry(self.url)
        self.assertEqual(reopened.get(connector)['target'], 'noodleflow')
        with self.assertRaises(DuplicateConnectorName):
            reopened.save('noodleflow vm')
        reopened.save('Noodleflow staging', 'staging', connector)
        self.assertEqual(reopened.get(connector)['name'], 'Noodleflow staging')

    def test_import_preserves_records_and_does_not_overwrite_existing_names(self):
        source = ConnectorRegistry(self.source)
        source.save('Noodleflow VM')
        source.save('Other VM', 'other')
        self.registry.save('Other VM', 'new-target')
        self.assertEqual(self.registry.import_sqlite(self.source), (1, 1))
        self.assertEqual(self.registry.import_sqlite(self.source), (0, 2))
        records = {row['name']: row['target'] for row in self.registry.list()}
        self.assertEqual(records, {'Noodleflow VM': None, 'Other VM': 'new-target'})

    def test_app_health_checks_the_postgres_registry(self):
        app = create_app({'TESTING': True, 'DATABASE_URL': self.url})
        client = app.test_client()
        self.assertEqual(client.get('/healthz').status_code, 200)
        with psycopg.connect(self.url) as db:
            db.execute('DROP TABLE managed_ssh')
        self.assertEqual(client.get('/healthz').status_code, 503)

    def test_managed_connector_preserves_identity_and_records_only_current_checks(self):
        key_file = self.source.with_suffix('.key')
        fields = {'host': 'example.net', 'port': 22, 'username': 'observer', 'fingerprint': ''}
        connection = prepare_record(fields, None, key_file)
        connector = self.registry.save('Managed VM', managed=connection)
        previous = PostgresConnectorRegistry(self.url).managed(connector)
        self.assertEqual(previous['public_key'], connection['public_key'])
        self.assertNotIn('OPENSSH PRIVATE KEY', previous['private_key'])
        self.assertTrue(self.registry.record_success(previous, 'host key', '2026-11-24T00:00:00+00:00'))
        updated = prepare_record({**fields, 'host': 'other.example.net'}, previous, key_file)
        self.registry.save('Managed VM', connector_id=connector, managed=updated)
        self.assertFalse(self.registry.record_success(previous, 'old host key', '2026-11-24T00:01:00+00:00'))
        self.assertIsNone(self.registry.managed(connector)['host_key'])

    def test_connector_workflow_and_activity_use_durable_postgres_records(self):
        connector = self.registry.save('Workflow VM')
        operations = ConnectorOperations(self.registry)
        metadata = operations.save_metadata(connector, kind='docker_ssh')
        store = InvestigationStore(self.registry)
        workflow = store.save_settings(connector, paused=False, model='ops', log_containers=[],
                                       log_minutes=15, log_lines=200, metadata_revision=metadata['revision'])
        snapshot = {'status': 'healthy', 'last_success': datetime.now(timezone.utc).isoformat(),
                    'inventory': {'containers': []}}
        result = store.enqueue(connector, metadata['revision'], 'operator', snapshot,
                               settings=workflow, check_metadata=True)
        job = dict(store.claim())
        self.assertTrue(store.record(job, 'holmes', 'Requested analysis.', {'context': {'safe': True}}))
        store.finish(job, summary='Complete.')
        reopened = InvestigationStore(PostgresConnectorRegistry(self.url))
        self.assertEqual(reopened.settings(connector)['model'], 'ops')
        view = reopened.latest(connector, metadata['revision'])
        self.assertEqual(view['id'], result['id'])
        self.assertEqual(view['evidence'], {'safe': True})
        self.assertEqual([entry['stage'] for entry in view['activity']], ['queue', 'holmes', 'findings'])

    def test_worker_restart_preserves_unhealthy_episode_and_operator_guidance(self):
        connector = self.registry.save('Drill fixture')
        operations = ConnectorOperations(self.registry)
        metadata = operations.save_metadata(connector, kind='docker_ssh')
        store = InvestigationStore(self.registry)
        flow = store.save_settings(connector, flow_id='new', project='drill', name='Probe',
                                   environment='staging', paused=False, model='', log_containers=[],
                                   log_minutes=15, log_lines=100)
        operations.enqueue(connector)
        operations.finish(operations.claim(), inventory={'containers': [
            {'name': 'probe', 'id': 'a' * 64, 'project': 'drill', 'state': 'running', 'health': 'unhealthy'}
        ]})
        snapshot = operations.snapshot(connector)
        self.assertTrue(store.observe_unhealthy(connector, metadata['revision'], flow, snapshot, 'policy', [], ''))
        reopened = InvestigationStore(PostgresConnectorRegistry(self.url))
        self.assertFalse(reopened.observe_unhealthy(connector, metadata['revision'], flow, snapshot, 'policy', [], ''))
        job = dict(reopened.claim())
        store.steer(connector, metadata['revision'], job['id'], 'policy', 'operator', 'Review probe timing.')
        reopened.record(job, 'holmes', 'Analyzing.', {})
        self.assertTrue(reopened.finish(job, summary='Probe failed.', submitted_notes=1))
        view = store.get(connector, metadata['revision'], job['id'])
        self.assertEqual(view['status'], 'succeeded')
        self.assertIn('Review probe timing.', [event.get('focus') for event in view['activity']])

    def test_expected_container_clean_exit_rearms_on_return_to_running(self):
        connector = self.registry.save('Database drill')
        operations = ConnectorOperations(self.registry)
        metadata = operations.save_metadata(connector, kind='docker_ssh')
        store = InvestigationStore(self.registry)
        flow = store.save_settings(connector, flow_id='new', project='dev', name='Dev',
                                   environment='development', paused=False, model='', log_containers=[],
                                   log_minutes=15, log_lines=100, expected_running=['db'])

        def observe(state):
            operations.enqueue(connector)
            operations.finish(operations.claim(), inventory={'containers': [
                {'name': 'db', 'id': 'a' * 64, 'project': 'dev', 'state': state, 'health': ''},
                {'name': 'migration', 'id': 'b' * 64, 'project': 'dev', 'state': 'exited', 'health': ''},
            ]})
            return store.observe_unhealthy(connector, metadata['revision'], flow,
                                           operations.snapshot(connector), 'policy', [], '')

        self.assertFalse(observe('running'))
        self.assertTrue(observe('exited'))
        store.finish(dict(store.claim()), summary='Stopped.')
        self.assertFalse(observe('exited'))
        self.assertFalse(observe('running'))
        self.assertTrue(observe('dead'))
        listed = store.recent_runs(connector, metadata['revision'], ['development'])
        self.assertEqual([run['status'] for run in listed], ['queued', 'succeeded'])
        self.assertEqual(listed[0]['actor'], 'Automatic investigation')
        self.assertEqual(store.recent_runs(connector, metadata['revision'], ['staging']), [])
