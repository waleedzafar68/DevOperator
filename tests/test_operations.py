import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from devoperator import managed_ssh
from devoperator.connectors import ConnectorRegistry
from devoperator.docker import InventoryUnavailable
from devoperator.operations import ConnectorOperations
from devoperator.worker import work_once


class ConnectorOperationsTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.registry = ConnectorRegistry(Path(directory.name) / 'state.sqlite3')
        self.key_path = Path(directory.name) / 'master.key'
        self.connector = self.registry.save('Sample VM')
        self.operations = ConnectorOperations(self.registry)

    def test_retains_last_good_snapshot_after_failure(self):
        self.assertTrue(self.operations.enqueue(self.connector))
        self.assertFalse(self.operations.enqueue(self.connector))
        job = self.operations.claim()
        self.assertTrue(self.operations.finish(job, inventory={'containers': [{'name': 'test'}]}))

        reopened = ConnectorOperations(self.registry)
        reopened.enqueue(self.connector)
        self.assertTrue(reopened.finish(reopened.claim(), error='Connection failed.'))
        report = reopened.snapshot(self.connector)
        self.assertEqual(report['status'], 'degraded')
        self.assertEqual(report['inventory'], {'containers': [{'name': 'test'}]})
        self.assertEqual(report['error'], 'Connection failed.')
        self.assertIsNotNone(report['last_success'])

    def test_expired_lease_can_retry_without_accepting_stale_completion(self):
        self.operations.enqueue(self.connector)
        with patch('devoperator.operations.time', return_value=100):
            first = self.operations.claim(lease_seconds=5)
            self.assertIsNone(self.operations.claim())
        with patch('devoperator.operations.time', return_value=106):
            second = self.operations.claim()
            self.assertNotEqual(first['token'], second['token'])
            self.assertFalse(self.operations.finish(first, inventory={'containers': []}))
            self.assertTrue(self.operations.finish(second, inventory={'containers': []}))

    def test_target_change_discards_inflight_snapshot(self):
        self.operations.enqueue(self.connector)
        job = self.operations.claim()
        self.operations.save_metadata(self.connector, owner='SRE', invalidate=True)
        self.assertFalse(self.operations.finish(job, inventory={'containers': [{'name': 'old'}]}))
        self.assertIsNone(self.operations.snapshot(self.connector)['inventory'])
        self.assertEqual(self.operations.metadata(self.connector)['owner'], 'SRE')

    def test_schedule_respects_interval_and_disabled_state(self):
        with patch('devoperator.operations.time', return_value=100):
            self.assertEqual(self.operations.schedule_due([self.connector], 60), 1)
            self.operations.finish(self.operations.claim(), inventory={'containers': []})
        with patch('devoperator.operations.time', return_value=130):
            self.assertEqual(self.operations.schedule_due([self.connector], 60), 0)
        with patch('devoperator.operations.time', return_value=160):
            self.assertEqual(self.operations.schedule_due([self.connector], 60), 1)
        self.operations.save_metadata(self.connector, enabled=False)
        self.assertFalse(self.operations.enqueue(self.connector))
        self.assertIsNone(self.operations.claim())
        self.assertEqual(self.operations.snapshot(self.connector)['status'], 'disabled')

    def test_records_latest_audit_events(self):
        self.operations.audit(self.connector, 'alice', 'connector.test', {'reason': 'operator request'})
        self.operations.audit(self.connector, 'bob', 'connector.disabled')
        event, = self.operations.history(self.connector, limit=1)
        self.assertEqual(event['actor'], 'bob')
        self.assertEqual(event['event'], 'connector.disabled')

    def test_worker_keeps_inventory_when_a_connector_becomes_unavailable(self):
        self.registry.save('Sample VM', target='vm-alias', connector_id=self.connector)
        adapter = Mock()
        adapter.inventory.side_effect = [[{'name': 'app'}], InventoryUnavailable('Network unavailable.')]

        for _ in range(2):
            self.operations.enqueue(self.connector)
            self.assertTrue(work_once(self.registry, self.operations, {'vm-alias': adapter}, None))

        self.assertFalse(work_once(self.registry, self.operations, {'vm-alias': adapter}, None))
        report = self.operations.snapshot(self.connector)
        self.assertEqual(report['inventory'], {'containers': [{'name': 'app'}]})
        self.assertEqual(report['error'], 'Network unavailable.')

    @patch('devoperator.worker.airflow_inventory')
    def test_worker_reads_airflow_with_its_sealed_credential(self, read):
        endpoint = 'https://airflow.example'
        sealed = managed_ssh.cipher(self.key_path).encrypt(b'a-read-token').decode()
        self.operations.save_metadata(self.connector, kind='airflow', config={'endpoint': endpoint, 'sealed_token': sealed})
        self.operations.enqueue(self.connector)
        read.return_value = [{'id': 'daily', 'name': 'daily', 'state': 'active'}]

        self.assertTrue(work_once(self.registry, self.operations, {}, self.key_path, allowed_origins=(endpoint,)))
        self.assertEqual(self.operations.snapshot(self.connector)['inventory'], {'dags': read.return_value})
        read.assert_called_once_with(endpoint, 'a-read-token', allowed_origins=(endpoint,))

    def test_metadata_and_audit_roll_back_with_connector_save(self):
        def configure(db, connector_id):
            self.operations.save_metadata(connector_id, owner='SRE', db=db)
            self.operations.audit(connector_id, 'alice', 'connector.edit', db=db)
            raise ValueError('Abort the change.')

        with self.assertRaisesRegex(ValueError, 'Abort the change'):
            self.registry.save('Renamed', connector_id=self.connector, configure=configure)
        self.assertEqual(self.registry.get(self.connector)['name'], 'Sample VM')
        self.assertEqual(self.operations.metadata(self.connector)['owner'], '')
        self.assertEqual(self.operations.history(self.connector), [])
