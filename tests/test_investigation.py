import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import Mock, patch

from devoperator.connectors import ConnectorRegistry
from devoperator import docker
from devoperator.investigation import HolmesClient, InvestigationStore, run_next


class InvestigationTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        registry = ConnectorRegistry(Path(directory.name) / 'connectors.sqlite3')
        self.connector = registry.save('Docker staging')
        self.store = InvestigationStore(registry)
        self.store.save_settings(self.connector, paused=False, model='', log_containers=[], log_minutes=15, log_lines=200)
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

    def test_late_guidance_triggers_one_follow_up_on_the_same_evidence(self):
        run = self.store.enqueue(self.connector, self.revision, 'operator', self.snapshot)

        def steer(text):
            self.store.steer(self.connector, self.revision, run['id'], None, 'operator', text)

        steer('Review health.')
        client = Mock(model='test')

        def analyze(payload):
            if client.investigate.call_count == 1:
                self.assertEqual(payload['operator_guidance'], ['Review health.'])
                steer('Consider restart timing.')
                return 'Initial findings.'
            self.assertEqual(payload['operator_guidance'], ['Review health.', 'Consider restart timing.'])
            with self.assertRaisesRegex(ValueError, 'closed'):
                steer('Third pass.')
            return 'Revised findings.'

        client.investigate.side_effect = analyze
        run_next(self.store, client, lambda _: self.revision)
        self.assertEqual(client.investigate.call_count, 2)
        first, second = [call.args[0] for call in client.investigate.call_args_list]
        self.assertEqual(first['context'], second['context'])
        result = self.store.get(self.connector, self.revision, run['id'])
        self.assertEqual(result['summary'], 'Revised findings.')
        self.assertFalse(result['guidance_open'])
        self.assertEqual([e['stage'] for e in result['activity']],
                         ['queue', 'guidance', 'inventory', 'holmes', 'guidance', 'holmes', 'findings'])
        with patch('devoperator.investigation.time', return_value=10**10):
            self.assertNotIn('Review health.', str(self.store.get(self.connector, self.revision, run['id'])))

    def test_log_evidence_and_activity_are_recorded(self):
        identity = '1' * 64
        self.snapshot['inventory']['containers'].append({'id': identity, 'name': 'orders'})
        settings = self.store.save_settings(self.connector, paused=False, model='ops-model',
                                            log_containers=['orders'], log_minutes='15', log_lines='200')
        result = self.store.enqueue(self.connector, self.revision, 'operator', self.snapshot, settings=settings)
        client = Mock(model='ops-model')
        collect = Mock(return_value={'status': 'collected', 'lines': ['2026-11-24T00:00:00Z timeout']})

        def analyze(payload):
            view = self.store.latest(self.connector, self.revision)
            self.assertEqual(view['activity'][-1]['stage'], 'holmes')
            self.assertEqual(view['evidence'], payload['context'])
            return 'Connection timeout [docker-logs].'

        client.investigate.side_effect = analyze
        self.assertTrue(run_next(self.store, client, lambda _: self.revision, collect=collect))
        self.assertEqual(collect.call_args.args[1]['id'], identity)
        view = self.store.latest(self.connector, self.revision)
        self.assertEqual(view['id'], result['id'])
        self.assertEqual(view['status'], 'succeeded')
        self.assertEqual([entry['stage'] for entry in view['activity']],
                         ['queue', 'inventory', 'logs', 'logs', 'holmes', 'findings'])

    def test_settings_reject_unbounded_log_collection(self):
        with self.assertRaises(ValueError):
            self.store.save_settings(self.connector, paused=False, model='',
                                     log_containers=['orders'], log_minutes='61', log_lines='200')

    def test_docker_logs_bound_the_command_and_redact_sensitive_lines(self):
        identity = 'a' * 64
        cmd = docker.evidence_command(identity, 'orders', 100, 200, 20)
        self.assertIn(f"--format '{{{{.Name}}}}' {identity}", cmd)
        self.assertIn("= '/orders' &&", cmd)
        self.assertIn(f'--since 100 --until 200 --tail 20 --timestamps {identity}', cmd)
        with self.assertRaises(ValueError):
            docker.evidence_command('a; invalid', 'orders', 100, 200, 20)
        with self.assertRaises(ValueError):
            docker.evidence_command(identity, "orders'; invalid", 100, 200, 20)
        output = (b'3 137 true\n2026-11-24T00:00:00Z timeout\n'
                  b'2026-11-24T00:00:01Z {"password":"secret"}\n'
                  b'2026-11-24T00:00:02Z postgresql://user:pass@db/foo\n'
                  b'POSTGRES_PASSWORD=synthetic-db-credential\n'
                  b'AWS_SECRET_ACCESS_KEY=synthetic-cloud-credential\n')
        result = docker.parse_evidence(output, 20)
        self.assertEqual(result['restart_count'], 3)
        self.assertEqual(result['exit_code'], 137)
        self.assertTrue(result['oom_killed'])
        self.assertEqual(len(result['lines']), 5)
        self.assertNotIn('secret', str(result))
        self.assertNotIn('user:pass', str(result))
        self.assertNotIn('synthetic-', str(result))

    def test_docker_log_redaction_preserves_safe_context(self):
        output = (b'0 0 false\n2026-11-24T00:00:00Z timeout for synthetic@example.test from 192.0.2.15\n'
                  b'customer_phone="+1 (202) 555-0174"\n'
                  b'webhook=https://hooks.slack.com/services/T123/B456/secret-value\n'
                  b'{"event":"dependency_config","env_key":"PAYMENTS_API_URL","value":"never-include-value"}\n')
        lines = docker.parse_evidence(output, 20)['lines']
        self.assertIn('timeout', lines[0])
        self.assertIn('PAYMENTS_API_URL', lines[-1])
        for value in ('synthetic@example.test', '192.0.2.15', '555-0174', 'secret-value', 'never-include-value'):
            self.assertNotIn(value, '\n'.join(lines))

    def test_changed_log_destination_keeps_logs_out_of_worker_and_model(self):
        self.snapshot['inventory']['containers'].append({'id': '1' * 64, 'name': 'orders'})
        settings = self.store.save_settings(self.connector, paused=False, model='',
                                            log_containers=['orders'], log_minutes=15, log_lines=200,
                                            log_destination='previous')
        self.store.enqueue(self.connector, self.revision, 'operator', self.snapshot,
                           settings=settings, log_destination='current')
        client = Mock(model='')
        client.investigate.return_value = 'Partial evidence.'
        collect = Mock()
        self.assertTrue(run_next(self.store, client, lambda _: self.revision, collect=collect))
        collect.assert_not_called()
        logs = client.investigate.call_args.args[0]['context']['logs'][0]
        self.assertEqual(logs['status'], 'unavailable')
        self.assertIn('approval', logs['reason'])

    def test_log_budget_is_shared_and_a_missing_container_does_not_block_other_evidence(self):
        self.snapshot['inventory']['containers'].extend([
            {'id': 'a' * 64, 'name': 'web'},
            {'id': 'b' * 64, 'name': 'worker'},
            {'id': 'c' * 64, 'name': 'unapproved'},
        ])
        settings = self.store.save_settings(self.connector, paused=False, model='', log_minutes=15, log_lines=200,
                                            log_containers=['web', 'worker', 'missing', 'web'])
        self.assertEqual(self.store.settings(self.connector)['log_containers'], ['web', 'worker', 'missing'])
        self.store.enqueue(self.connector, self.revision, 'operator', self.snapshot, settings=settings)
        client = Mock(model='')
        client.investigate.return_value = 'Partial evidence.'
        collect = Mock(side_effect=lambda job, scope: {'status': 'collected', 'lines': [scope['container']]})
        self.assertTrue(run_next(self.store, client, lambda _: self.revision, collect=collect))
        self.assertEqual({call.args[1]['id']: call.args[1]['limit'] for call in collect.call_args_list},
                         {'a' * 64: 67, 'b' * 64: 67})
        evidence = client.investigate.call_args.args[0]['context']['logs']
        self.assertEqual([item['container'] for item in evidence], ['web', 'worker', 'missing'])
        self.assertEqual([item['status'] for item in evidence], ['collected', 'collected', 'unavailable'])
        self.assertEqual(len({item['evidence_id'] for item in evidence}), 3)

    def test_unavailable_model_is_rechecked_before_evidence_submission(self):
        self.store.enqueue(self.connector, self.revision, 'operator', self.snapshot, ai_revision='current')
        client = Mock(model='')
        prepare = Mock(side_effect=[(client, 'current'), (None, 'current')])
        self.assertTrue(run_next(self.store, None, lambda _: self.revision, prepare=prepare))
        client.investigate.assert_not_called()
        self.assertEqual(self.store.latest(self.connector, self.revision)['status'], 'failed')

    @patch('devoperator.investigation.HTTPConnection')
    def test_bundled_client_sends_evidence_to_chat(self, connection_factory):
        client = HolmesClient('http://holmes:5050', model='ops-model', allow_bundled=True)
        connection = connection_factory.return_value
        response = connection.getresponse.return_value
        response.status = 200
        response.read1.side_effect = [b'{"analysis":"No failures."}', b'']
        self.assertEqual(client.investigate({'context': {'logs': 'fixture'}}), 'No failures.')
        method, path = connection.request.call_args.args[:2]
        body = json.loads(connection.request.call_args.kwargs['body'])
        self.assertEqual((method, path, body['model']), ('POST', '/api/chat', 'ops-model'))
        self.assertIn('fixture', body['ask'])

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
