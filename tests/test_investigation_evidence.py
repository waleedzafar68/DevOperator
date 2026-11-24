import json
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import Mock, patch

from devoperator import docker
from devoperator.connectors import ConnectorRegistry
from devoperator.investigation import (
    BUNDLED_HOLMES_URL, MAX_MODEL_LOG_BYTES, HolmesClient, InvestigationStore, InvestigationUnavailable,
    _gather_logs, run_next,
)


class InvestigationEvidenceTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        registry = ConnectorRegistry(Path(temporary.name) / 'connectors.sqlite3')
        self.connector_id = registry.save('staging')
        self.store = InvestigationStore(registry)
        settings = self.store.save_settings(self.connector_id, paused=False, model='', log_containers=['web'],
                                            log_minutes=15, log_lines=200)
        snapshot = {
            'status': 'healthy', 'last_success': datetime.now(timezone.utc).isoformat(),
            'inventory': {'containers': [{'id': 'a' * 64, 'name': 'web', 'state': 'running'}]},
        }
        self.run_id = self.store.enqueue(self.connector_id, 'rev', 'operator', snapshot, settings=settings)['id']
        self.lines = ['operator-only-marker'] + [f'{n} ' + '€' * 150 for n in range(100)]
        self.collect = Mock(return_value={'status': 'collected', 'lines': self.lines})

    def view(self):
        return self.store.get(self.connector_id, 'rev', self.run_id)

    @patch('devoperator.investigation.HTTPSConnection')
    def test_exact_request_excerpts_and_independent_retention(self, factory):
        response = factory.return_value.getresponse.return_value
        response.status = 200
        response.read1.side_effect = [b'{"analysis":"Done"}', b'']
        run_next(self.store, HolmesClient('https://holmes.test'), lambda _: 'rev', collect=self.collect)
        body = factory.return_value.request.call_args.kwargs['body']
        self.assertNotIn(b'operator-only-marker', body)
        view = self.view()
        self.assertEqual(view['submission_state'], 'received')
        self.assertEqual(view['collected_logs'][0]['lines'], self.lines)
        excerpt = view['evidence']['logs'][0]['lines']
        self.assertEqual(json.loads(body)['context']['logs'][0]['lines'], excerpt)
        self.assertLessEqual(len('\n'.join(excerpt).encode()), 12000)
        self.assertEqual(excerpt, self.lines[-len(excerpt):])
        with patch('devoperator.investigation.time', return_value=datetime.now(timezone.utc).timestamp() + 4000):
            self.assertEqual(self.view()['collected_logs'], [])
            self.assertIsNone(self.view()['evidence'])

    def test_preflight_failure_records_unsent_excerpts(self):
        client = Mock(model='')
        prepare = Mock(side_effect=[(client, None), (None, None)])
        run_next(self.store, None, lambda _: 'rev', collect=self.collect, prepare=prepare)
        client.investigate.assert_not_called()
        self.assertEqual(self.view()['submission_state'], 'prepared')

    @patch('devoperator.investigation.HTTPConnection')
    def test_bundled_request_budget_includes_nested_json_escaping(self, factory):
        self.lines[:] = ['operator-only-marker'] + [('😀\t"\\' * 90) for _ in range(100)]
        response = factory.return_value.getresponse.return_value
        response.status = 200
        response.read1.side_effect = [b'{"analysis":"Done"}', b'']
        client = HolmesClient(BUNDLED_HOLMES_URL, allow_bundled=True)
        run_next(self.store, client, lambda _: 'rev', collect=self.collect)
        request = factory.return_value.request.call_args
        self.assertEqual(request.args[:2], ('POST', '/api/chat'))
        body = request.kwargs['body']
        self.assertNotIn(b'operator-only-marker', body)
        ask = json.loads(body)['ask']
        context = json.loads(ask.split('Evidence JSON:\n', 1)[1])
        self.assertEqual(context, self.view()['evidence'])
        lines = context['logs'][0]['lines']
        encoded = json.dumps(json.dumps(lines))[1:-1].encode()
        self.assertIn(encoded, body)
        self.assertLessEqual(len(encoded), MAX_MODEL_LOG_BYTES)

    def test_transport_failure_records_unconfirmed_delivery(self):
        client = Mock(model='')
        client.investigate.side_effect = InvestigationUnavailable('Could not reach HolmesGPT.')
        run_next(self.store, client, lambda _: 'rev', collect=self.collect)
        self.assertEqual(self.view()['submission_state'], 'attempted')

    def test_stale_project_scope_rechecked_before_submission(self):
        client = Mock(model='')
        valid = Mock(side_effect=[True, False])
        run_next(self.store, client, lambda _: 'rev', collect=self.collect, scope_current=valid)
        self.collect.assert_called_once()
        client.investigate.assert_not_called()
        self.assertEqual(self.view()['submission_state'], 'prepared')

    def test_docker_window_and_utf8_retention_limits(self):
        self.assertIn('--tail 500', docker.evidence_command('a' * 64, 'web', 20, 80, 500))
        with self.assertRaises(ValueError):
            docker.evidence_command('a' * 64, 'web', 20, 80, 501)
        body = ('界' * 700 + '\n').encode() * 200
        log = docker.parse_evidence(b'0 0 false\n' + body, 200)
        self.assertTrue(log['truncated'])
        self.assertTrue(log['tail_limit_reached'])
        self.assertLessEqual(len('\n'.join(log['lines']).encode()), docker.MAX_RETAINED_LOG_BYTES)
        self.assertTrue(all(len(line.encode()) <= docker.MAX_LOG_LINE_BYTES for line in log['lines']))

    def test_worker_bounds_parallelism_and_skips_expired_batches(self):
        scopes = [{'container': str(number), 'id': 'a' * 64, 'approved': True} for number in range(50)]
        with patch('devoperator.investigation.ThreadPoolExecutor', wraps=ThreadPoolExecutor) as executor:
            logs = _gather_logs({'fresh_until': 0}, scopes, self.collect)
        executor.assert_called_once_with(max_workers=8)
        self.collect.assert_not_called()
        self.assertEqual(len(logs), 50)
        self.assertTrue(all('expired' in row['reason'] for row in logs))
