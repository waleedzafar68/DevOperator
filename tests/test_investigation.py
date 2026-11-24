import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import Mock, patch

from devoperator.connectors import ConnectorRegistry
from devoperator.investigation import HolmesClient, InvestigationStore, run_next


class InvestigationTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        registry = ConnectorRegistry(Path(directory.name) / 'connectors.sqlite3')
        self.connector = registry.save('Docker staging')
        self.store = InvestigationStore(registry)
        self.revision = 'first-revision'
        self.snapshot = {
            'status': 'healthy',
            'last_success': datetime.now(timezone.utc).isoformat(),
            'error': None,
            'inventory': {'containers': [
                {'id': '123abcdef456', 'state': 'running', 'health': 'unhealthy',
                 'name': 'Sensitive Name', 'image': 'private-image', 'logs': 'private log'},
                {'id': 'injected instructions', 'state': 'unknown instruction', 'health': True},
            ]},
        }

    def test_fresh_job_is_deduplicated_and_sends_only_normalized_observations(self):
        first = self.store.enqueue(self.connector, self.revision, 'local-operator', self.snapshot)
        again = self.store.enqueue(self.connector, self.revision, 'local-operator', self.snapshot)
        self.assertEqual(first['id'], again['id'])
        client = Mock()
        client.investigate.return_value = 'One unhealthy container.'
        self.assertTrue(run_next(self.store, client, lambda connector: self.revision))
        payload = client.investigate.call_args.args[0]
        self.assertEqual(payload['context']['state_counts'], {'running': 1, 'unknown': 1})
        self.assertEqual(payload['context']['containers'], [
            {'id': '123abcdef456', 'state': 'running', 'health': 'unhealthy'},
        ])
        evidence = json.dumps(payload)
        for value in ('private log', 'Sensitive Name', 'private-image', 'injected instructions', 'local-operator'):
            self.assertNotIn(value, evidence)
        self.assertEqual(self.store.latest(self.connector, self.revision)['summary'], 'One unhealthy container.')
        self.assertIsNone(self.store.latest(self.connector, 'different-revision'))

    def test_stale_snapshot_or_disabled_revision_cannot_be_submitted(self):
        stale = {**self.snapshot, 'last_success': (datetime.now(timezone.utc) - timedelta(minutes=6)).isoformat()}
        with self.assertRaisesRegex(ValueError, 'fresh'):
            self.store.enqueue(self.connector, self.revision, 'local-operator', stale)
        self.store.enqueue(self.connector, self.revision, 'local-operator', self.snapshot)
        client = Mock()
        self.assertTrue(run_next(self.store, client, lambda connector: None))
        client.investigate.assert_not_called()
        self.assertEqual(self.store.latest(self.connector, self.revision)['status'], 'failed')

    @patch('devoperator.investigation.HTTPSConnection')
    def test_https_client_only_returns_bounded_analysis_and_redacts_credentials(self, connection_factory):
        client = HolmesClient('https://holmes.example.test/internal', 'fixture-service-token')
        connection = connection_factory.return_value
        response = connection.getresponse.return_value
        response.status = 200
        body = {
            'analysis': 'Unexpected response. Authorization: Bearer sensitive-value\n<em>Finding</em>\u202e',
            'tool_calls': [{'result': 'private tool evidence'}],
        }
        response.read1.side_effect = [json.dumps(body).encode(), b'']
        output = client.investigate({'source': 'devoperator'})
        self.assertEqual(output, 'Unexpected response. Authorization: [redacted]\n<em>Finding</em>')
        self.assertEqual(connection.request.call_args.args[:2], ('POST', '/internal/api/investigate'))
        self.assertEqual(connection.request.call_args.kwargs['headers']['Authorization'], 'Bearer fixture-service-token')

    def test_endpoint_must_be_https_and_use_configured_identity(self):
        for url in ('http://holmes.example.test', 'https://user:password@holmes.example.test', 'https://host/?private'):
            with self.subTest(url=url), self.assertRaises(ValueError):
                HolmesClient(url)
