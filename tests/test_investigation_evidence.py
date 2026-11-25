import json
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import Mock, patch

from devoperator import docker
from devoperator.connectors import ConnectorRegistry
from devoperator.dependencies import shopify_status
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

    def test_flow_diagram_is_reused_until_service_or_environment_keys_added(self):
        from devoperator.operations import ConnectorOperations
        self.store.finish(dict(self.store.claim()), error='Superseded fixture')
        meta = ConnectorOperations(self.store.registry).save_metadata(self.connector_id, team='test')
        revision = meta['revision']
        flow = self.store.save_settings(self.connector_id, paused=False, model='', log_containers=['api'],
                                        log_minutes=15, log_lines=100, project='dev', discover_dependencies=True)
        now = datetime.now(timezone.utc).isoformat()
        rows = [dict(id='a'*64, name='api', service='backend', project='dev', state='running')]
        keys = ['PLAID_SECRET']
        model = Mock(model='investigation-model')
        model.investigate.return_value = 'Checked.'
        def planner(request):
            signal = next(item for item in request['dependency_signals'] if item['signal'] == 'PLAID_SECRET')
            return dict(questions=[dict(question='Check?', evidence_ids=['docker-inventory'])], uncertainties=[],
                        window_gaps=[], dependency_candidates=[dict(peer='plaid', scope='external', relationship='API request',
                                                                    signal_ids=[signal['id']])])
        model.prepare_brief.side_effect = planner
        def investigate(diagram_only=False, force_diagram=False):
            run = self.store.enqueue(self.connector_id, revision, 'operator',
                                     dict(last_success=now, inventory=dict(containers=rows)), settings=flow,
                                     selected_ids=['a'*64], check_metadata=True, diagram_only=diagram_only, force_diagram=force_diagram)
            run_next(self.store, model, lambda cid: revision,
                     collect=lambda job, scope: dict(status='collected', since=now, until=now, lines=[],
                                                     environment_keys=keys))
            return self.store.get(self.connector_id, revision, run['id'])['saved_topology']
        first = investigate()
        self.assertIn('API request', first['svg'])
        with patch('devoperator.investigation.render_svg', side_effect=AssertionError('Unexpected redraw')):
            self.assertEqual(investigate()['svg'], first['svg'])
        self.assertEqual(model.prepare_brief.call_count, 1)
        keys.append('SMTP_HOST')
        self.assertIn('smtp', investigate()['providers'])
        rows.append(dict(id='b'*64, name='pg', service='postgres', project='dev', state='running'))
        self.assertIn('postgres', investigate()['services'])
        self.assertEqual(model.prepare_brief.call_count, 3)
        count = model.investigate.call_count
        self.assertIsNotNone(investigate(diagram_only=True))
        self.assertEqual(model.prepare_brief.call_count, 3)
        self.assertEqual(model.investigate.call_count, count)
        self.assertFalse(self.store.latest(self.connector_id, revision)['summary'])
        self.assertIsNotNone(investigate(diagram_only=True, force_diagram=True))
        self.assertEqual(model.prepare_brief.call_count, 4)
        self.assertEqual(model.investigate.call_count, count)
        self.assertFalse(self.store.latest(self.connector_id, revision)['summary'])

    def test_dependencies_use_scoped_log_events_and_report_survives_evidence_expiry(self):
        self.store.finish(dict(self.store.claim()), error='Superseded fixture')
        settings = self.store.save_settings(self.connector_id, paused=False, model='', log_containers=['web', 'api'],
                                            log_minutes=15, log_lines=100, project='dev',
                                            dependency_peers=['payment-api'], discover_dependencies=True,
                                            shopify_peer='payment-api')
        now = datetime.now(timezone.utc)
        snapshot = {'last_success': now.isoformat(), 'inventory': {'containers': [
            {'id': 'a' * 64, 'name': 'web', 'project': 'dev', 'service': 'frontend', 'state': 'running'},
            {'id': 'b' * 64, 'name': 'api', 'project': 'dev', 'service': 'backend', 'state': 'running'},
            {'id': 'c' * 64, 'name': 'db', 'project': 'dev', 'service': 'postgres', 'state': 'exited'},
            {'id': 'd' * 64, 'name': 'other', 'project': 'staging', 'service': 'staging-db', 'state': 'running'},
        ]}}
        self.run_id = self.store.enqueue(self.connector_id, 'rev', 'operator', snapshot, settings=settings,
                                         selected_ids=[key * 64 for key in 'abc'])['id']

        def collect(job, scope):
            peers = [('backend', 'success')] if scope['container'] == 'web' else [
                ('postgres', 'failure'), ('staging-db', 'failure'), ('https://unapproved.example', 'failure'),
                ('payment-api', 'success'), ('billing-api', 'success')]
            lines = [f'{now.isoformat()} ' + json.dumps(dict(event='dependency_call', peer_service=peer, outcome=outcome))
                     for peer, outcome in peers]
            if scope['container'] == 'api':
                lines.append(f'{now.isoformat()} startup using CATALOG_API_URL at https://catalog.example.test/v1')
            lines.append('2020-01-01T00:00:00Z {"event":"dependency_call","peer_service":"frontend","outcome":"failure"}')
            return {'status': 'collected', 'since': '2025-01-01T00:00:00Z', 'until': '2100-01-01T00:00:00Z',
                    'lines': lines}

        client = Mock(model='model')
        def plan(payload):
            signals = payload['dependency_signals']
            self.assertTrue({'CATALOG_API_URL', 'catalog.example.test'} <= {item['signal'] for item in signals})
            return {'questions': [{'question': 'What failed?', 'evidence_ids': ['docker-inventory']}],
                    'window_gaps': [], 'uncertainties': [],
                    'dependency_candidates': [next(item['id'] for item in signals if item['signal'] == 'billing-api')]}
        client.prepare_brief.side_effect = plan
        client.investigate.return_value = '## Potential Cause\nShopify caused the database issue [provider-status-shopify] [docker-logs-2]'
        with patch('devoperator.dependencies.HTTPSConnection') as connection:
            response = connection.return_value.getresponse.return_value
            response.status = 200
            response.read1.side_effect = [json.dumps({'components': [
                {'id': '3yw249mdwsnm', 'status': 'partial_outage', 'updated_at': now.isoformat()},
            ]}).encode(), b'']
            run_next(self.store, client, lambda _: 'rev', collect=collect)
        run = self.view()
        edges = run['evidence']['dependencies']['edges']
        self.assertEqual([(e['caller'], e['peer'], e['failures']) for e in edges],
                         [('backend', 'payment-api', 0), ('backend', 'postgres', 1), ('frontend', 'backend', 0)])
        self.assertTrue(edges[0]['external'])
        self.assertEqual(run['collected_logs'][1]['evidence_id'], edges[1]['evidence_id'])
        self.assertEqual([item['signal'] for item in run['brief']['dependency_candidates']], ['billing-api'])
        status = run['evidence']['provider_status'][0]
        self.assertEqual((status['peer'], status['component_status']), ('payment-api', 'partial_outage'))
        report = run['report']
        self.assertEqual(report['impact']['confirmed'][0]['service'], 'backend')
        self.assertEqual(report['impact']['possible'][0]['service'], 'frontend')
        self.assertEqual(report['impact']['confirmed'][1]['service'], 'postgres')
        self.assertTrue(report['cause'].startswith('Unknown'))
        self.assertEqual(report['provider_status'], [status])
        self.assertEqual(report['priority'], 'Unassigned')
        with patch('devoperator.investigation.time', return_value=now.timestamp() + 4000):
            self.assertIsNone(self.view()['evidence'])
            self.assertEqual(self.view()['report'], report)

    @patch('devoperator.dependencies.HTTPSConnection')
    def test_provider_redirect_records_unavailable_and_never_follows_location(self, connection):
        connection.return_value.getresponse.return_value.status = 302
        status = shopify_status('checkout')
        self.assertEqual(status['component_status'], 'unavailable')
        connection.assert_called_once_with('www.shopifystatus.com', timeout=3)
        self.assertEqual(connection.return_value.request.call_args.args, ('GET', '/api/v2/summary.json'))

    def test_startup_history_cannot_displace_recent_errors_or_runtime_inspection(self):
        from devoperator.investigation import _model_log_excerpts
        row = dict(container='backend', status='collected', lines=['GET /api/industries 500'],
                   diagnostic_lines=['CHECK runtime', 'exit=0 oom=false', 'CHECK startup'] + ['old' * 80] * 300)
        excerpt, = _model_log_excerpts([row])
        self.assertEqual(excerpt['lines'], row['lines'])
        self.assertIn('exit=0 oom=false', excerpt['diagnostic_lines'])

    def test_diagnostics_are_opt_in_and_limited_to_known_checks(self):
        self.assertEqual(self.store.settings(self.connector_id)['diagnostics'], [])
        options = dict(paused=False, model='model', log_containers=['web'], log_minutes=15, log_lines=100)
        with self.assertRaises(ValueError):
            self.store.save_settings(self.connector_id, **options, diagnostics=['arbitrary-command'])
        settings = self.store.save_settings(self.connector_id, **options, diagnostics=['events'])
        self.assertEqual(settings['diagnostics'], ['events'])
        command = docker.diagnostic_command('a' * 64, 'web', '', 100, 200, ['events'])
        self.assertIn('docker events', command)
        self.assertNotIn('ausearch', command)
        self.assertNotIn('journalctl', command)

    def test_checks_follow_container_consent_and_model_approval(self):
        settings = self.store.save_settings(self.connector_id, paused=False, model='model', log_containers=['web'],
                                            log_minutes=15, log_lines=100, diagnostics=['events'], log_destination='ok')
        snapshot = {'status': 'healthy', 'last_success': datetime.now(timezone.utc).isoformat(),
                    'inventory': {'containers': [{'id': 'a' * 64, 'name': 'web', 'project': 'dev', 'state': 'running'}]}}
        client = Mock(model='model')
        client.investigate.return_value = 'Summary'
        run_next(self.store, client, lambda _: 'rev', collect=self.collect)
        for selected, destination, expected in [([], 'ok', False), (['web'], 'changed', False), (['web'], 'ok', True)]:
            with self.subTest(selected=selected, destination=destination):
                self.collect.reset_mock()
                self.store.enqueue(self.connector_id, 'rev', 'operator', snapshot, settings=settings,
                                   selected_ids=['a' * 64], selected_logs=selected, log_destination=destination)
                run_next(self.store, client, lambda _: 'rev', collect=self.collect)
                self.assertEqual(self.collect.called, expected)
                if expected:
                    scope = self.collect.call_args.args[1]
                    self.assertEqual((scope['diagnostics'], scope['project']), (['events'], 'dev'))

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

    def test_planning_uses_run_evidence_once_and_rejects_unknown_sources(self):
        client = Mock(model='devoperator-claude')
        client.investigate.return_value = 'Report'
        run_next(self.store, client, lambda _: 'rev', collect=self.collect)
        client.prepare_brief.assert_not_called()
        settings = self.store.save_settings(self.connector_id, paused=False, model=client.model,
                                            log_containers=['postgres'], log_minutes=15, log_lines=200,
                                            planning=True, focus='Check the exit time and attribution.')
        snapshot = {'status': 'healthy', 'last_success': datetime.now(timezone.utc).isoformat(),
                    'inventory': {'containers': [{'id': 'a' * 64, 'name': 'postgres', 'state': 'exited'}]}}
        self.collect.return_value = {'status': 'collected', 'lines': ['20:22 UTC shutdown', 'audit unavailable'],
                                     'exit_code': 0, 'restart_count': 0}
        for ref in ('docker-logs-1', 'unknown'):
            self.run_id = self.store.enqueue(self.connector_id, 'rev', 'operator', snapshot, settings=settings)['id']
            client.prepare_brief.return_value = {'questions': [{'question': 'Can we identify the actor at 20:22 UTC?',
                                                                 'evidence_ids': [ref]}],
                                                 'window_gaps': [], 'uncertainties': ['Audit unavailable']}
            run_next(self.store, client, lambda _: 'rev', collect=self.collect)
            client.prepare_brief.assert_called_once()
            original = client.prepare_brief.call_args.args[0]['context']
            self.assertEqual(original, client.investigate.call_args.args[0]['context'])
            self.assertEqual(original['logs'][0]['exit_code'], 0)
            self.assertEqual(self.view()['brief']['status'], 'prepared' if ref != 'unknown' else 'fallback')
            client.prepare_brief.reset_mock()

    def test_timeout_uses_current_guidance_and_drift_blocks_final_submission(self):
        client = Mock(model='devoperator-claude')
        client.investigate.return_value = 'Findings'
        run_next(self.store, client, lambda _: 'rev')
        settings = self.store.save_settings(self.connector_id, paused=False, model=client.model, planning=True,
                                            focus='token: fixture-secret', log_containers=[], log_minutes=15, log_lines=100)
        self.assertNotIn('fixture-secret', settings['focus'])
        snapshot = {'status': 'healthy', 'last_success': datetime.now(timezone.utc).isoformat(),
                    'inventory': {'containers': []}}
        for revoke in (False, True):
            self.run_id = self.store.enqueue(self.connector_id, 'rev', 'operator', snapshot, settings=settings)['id']
            permitted = True

            def plan(payload):
                nonlocal permitted
                self.assertNotIn('logs', payload['context'])
                self.store.steer(self.connector_id, 'rev', self.run_id, None, 'operator', 'Check impact.')
                permitted = not revoke
                raise TimeoutError

            client.reset_mock()
            client.prepare_brief.side_effect = plan
            run_next(self.store, client, lambda _: 'rev', scope_current=lambda *_: permitted)
            client.prepare_brief.assert_called_once()
            self.assertEqual(self.view()['brief']['status'], 'fallback')
            if revoke:
                client.investigate.assert_not_called()
                self.assertEqual(self.view()['status'], 'failed')
            else:
                client.investigate.assert_called_once()
                self.assertEqual(client.investigate.call_args.args[0]['operator_guidance'], ['Check impact.'])

    @patch.dict('os.environ', DEVOPERATOR_REQUIRE_MANUAL_BRIEF='1')
    def test_required_brief_retries_invalid_citation_once(self):
        client = Mock(model='devoperator-claude')
        client.investigate.return_value = 'Findings'
        run_next(self.store, client, lambda _: 'rev')
        settings = self.store.save_settings(self.connector_id, paused=False, model=client.model, planning=True,
                                            log_containers=[], log_minutes=15, log_lines=100)
        snapshot = {'status': 'healthy', 'last_success': datetime.now(timezone.utc).isoformat(),
                    'inventory': {'containers': []}}
        def brief(ref):
            return dict(questions=[dict(question='What changed?', evidence_ids=[ref])], window_gaps=[], uncertainties=[])
        for second, outcome in [('docker-inventory', 'succeeded'), ('signal-1', 'failed')]:
            client.reset_mock()
            client.prepare_brief.side_effect = [brief('signal-1'), brief(second)]
            self.run_id = self.store.enqueue(self.connector_id, 'rev', 'operator', snapshot, settings=settings)['id']
            run_next(self.store, client, lambda _: 'rev')
            first, correction = (entry.args[0] for entry in client.prepare_brief.call_args_list)
            self.assertEqual(first['allowed_question_evidence_ids'], ['docker-inventory'])
            self.assertIn('Question 1', correction['validation_feedback'])
            self.assertEqual(first['context'], correction['context'])
            self.assertEqual(self.view()['status'], outcome)
            self.assertEqual(client.investigate.call_count, int(outcome == 'succeeded'))

    @patch.dict('os.environ', DEVOPERATOR_REQUIRE_MANUAL_BRIEF='1')
    def test_required_manual_brief_stops_analysis_on_timeout(self):
        client = Mock(model='devoperator-claude')
        client.investigate.return_value = 'Findings'
        run_next(self.store, client, lambda _: 'rev')
        client.reset_mock()
        settings = self.store.save_settings(self.connector_id, paused=False, model=client.model, planning=True,
                                            log_containers=[], log_minutes=15, log_lines=100)
        snapshot = {'status': 'healthy', 'last_success': datetime.now(timezone.utc).isoformat(),
                    'inventory': {'containers': []}}
        self.run_id = self.store.enqueue(self.connector_id, 'rev', 'operator', snapshot, settings=settings)['id']
        client.prepare_brief.side_effect = TimeoutError
        run_next(self.store, client, lambda _: 'rev')
        self.assertEqual(self.view()['status'], 'failed')
        self.assertEqual(self.view()['brief']['status'], 'failed')
        client.investigate.assert_not_called()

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
