from datetime import datetime, timezone
import os
import re
from unittest import TestCase
from unittest.mock import patch

from test_connectors import ConnectorFixture
from devoperator.investigation import HolmesClient


class AISettingsTests(ConnectorFixture, TestCase):
    def submit(self, path, **fields):
        return self.client.post(path, data={'csrf': self.csrf(self.client), **fields})

    def test_policy_and_endpoint_survive_restart_without_leaking_token(self):
        secret = 'test.bearer.secret'
        self.assertEqual(self.submit('/settings/holmes', endpoint='https://holmes.example.test', token=secret).status_code, 303)
        self.assertEqual(self.submit('/settings/ai', enabled='1', model='staging-bedrock',
                                     environments=['staging']).status_code, 303)
        client = self.signed_in_client()
        self.assertIn(b'staging-bedrock', client.get('/settings/ai').data)
        self.assertNotIn(secret.encode(), client.get('/settings/holmes').data)
        self.assertNotIn(secret.encode(), self.config['CONNECTOR_DB'].read_bytes())

    def test_settings_require_login_csrf_and_https(self):
        anonymous = self.client.application.test_client()
        self.assertEqual(anonymous.get('/settings/ai').status_code, 302)
        self.assertEqual(self.client.post('/settings/holmes', data={'endpoint': 'https://example.test'}).status_code, 400)
        self.assertEqual(self.submit('/settings/holmes', endpoint='http://example.test').status_code, 400)

    @patch('devoperator.investigation.HolmesClient.models')
    def test_connection_test_runs_in_worker_and_drops_old_bearer_on_endpoint_change(self, models):
        models.return_value = ['stage-model']
        self.assertEqual(self.submit('/settings/holmes', endpoint='https://first.example.test', token='old.token').status_code, 303)
        self.assertEqual(self.submit('/settings/holmes', endpoint='https://next.example.test').status_code, 303)
        result = self.submit('/settings/holmes/test')
        self.assertEqual(result.status_code, 303)
        models.assert_not_called()
        services = self.client.application.extensions['connector_services']
        self.assertTrue(services['extra_tick']())
        self.assertIn(b'stage-model', self.client.get('/settings/holmes').data)
        config = self.client.application.extensions['ai_settings']
        self.assertEqual(config.token(config.load()), '')

    def test_model_discovery_uses_get_and_selected_alias_is_sent_to_investigate(self):
        client = HolmesClient('https://holmes.example.test', 'test.token', 'staging-bedrock')
        with patch.object(client, '_request', side_effect=[
            {'model_name': ['staging-bedrock', 'staging-bedrock', 'test.token']},
            {'analysis': 'Model returned findings.'},
        ]) as send:
            self.assertEqual(client.models(), ['staging-bedrock'])
            self.assertEqual(client.investigate({'context': {}}), 'Model returned findings.')
            self.assertEqual(send.call_args_list[0].args, ('GET', '/api/model'))
            self.assertEqual(send.call_args_list[1].args,
                             ('POST', '/api/investigate', {'context': {}, 'model': 'staging-bedrock'}))

    @patch.dict(os.environ, {'DEVOPERATOR_HOLMES_LOCAL': '1', 'DEVOPERATOR_MANAGED_MODELS': '1',
                             'DEVOPERATOR_HOLMES_URL': ''})
    def test_managed_deepseek_can_be_saved_and_selected_without_exposing_its_key(self):
        self.client = self.signed_in_client()
        route = '/settings/ai/deepseek'
        endpoint = 'https://api.deepseek.com'
        key = 'sk-deepseek-fixture-secret'
        self.assertEqual(self.client.application.test_client().post(route).status_code, 302)
        self.assertEqual(self.client.post(route, data={'api_key': key}).status_code, 400)
        self.assertEqual(self.submit(route, endpoint='https://localhost/deepseek',
                                     model='deepseek-flash', api_key=key).status_code, 400)
        self.assertEqual(self.submit(route, endpoint=endpoint, model='deepseek-flash', api_key=key).status_code, 303)
        store = self.client.application.extensions['ai_settings']
        provider = store.load()['deepseek']
        self.assertEqual(store.deepseek_credentials(provider['revision'])[1], key)
        self.assertNotIn(key.encode(), self.config['CONNECTOR_DB'].read_bytes())
        page = self.client.get('/settings/ai').data
        self.assertIn(b'devoperator-deepseek', page)
        self.assertNotIn(key.encode(), page)
        connector = self.submit('/connectors', name='Managed DeepSeek connector').location
        self.assertEqual(self.submit(connector + '/ai', model='devoperator-deepseek').status_code, 303)
        self.assertEqual(self.submit(route, endpoint=endpoint, model='deepseek-v4-pro').status_code, 303)
        revision = store.load()['deepseek']['revision']
        self.assertNotEqual(revision, provider['revision'])
        self.assertEqual(store.deepseek_credentials(revision)[1], key)
        self.assertEqual(self.submit(route, endpoint=endpoint, model='deepseek-v4-pro', remove_key='1').status_code, 303)
        self.assertFalse(store.load()['deepseek']['has_key'])

    @patch('devoperator.investigation.HolmesClient.investigate')
    @patch('devoperator.investigation.HolmesClient.models', return_value=['workload-model'])
    def test_connector_workflow_applies_model_and_exposes_connector_scoped_activity(self, models, investigate):
        self.config['BACKGROUND'] = True
        self.client = self.signed_in_client()
        self.submit('/settings/holmes', endpoint='https://holmes.example.test')
        self.submit('/settings/ai', enabled='1', environments=['staging'])
        self.submit('/settings/holmes/test')
        services = self.client.application.extensions['connector_services']
        services['extra_tick']()
        path = self.submit('/connectors', name='Noodleflow staging').location
        other = self.submit('/connectors', name='Another workload').location
        self.assertIn(b'Noodleflow staging AI workflow', self.client.get(path + '/ai').data)
        self.assertEqual(self.submit(path + '/ai', model='unknown-model').status_code, 400)
        self.assertEqual(self.submit(path + '/ai', log_container='web').status_code, 400)
        self.assertEqual(self.submit(path + '/ai', model='workload-model', paused='1').status_code, 303)
        self.assertEqual(self.submit(path + '/investigate').status_code, 409)
        self.assertNotIn(b'workload-model" selected', self.client.get(other + '/ai').data)
        self.assertEqual(self.submit(path + '/ai', model='workload-model').status_code, 303)
        connector_id = int(path.rsplit('/', 1)[1])
        ops = services['operations']
        ops.enqueue(connector_id)
        self.assertTrue(ops.finish(ops.claim(), inventory={'containers': []}))
        self.assertEqual(self.submit(path + '/investigate').status_code, 303)
        endpoint = '/api' + path + '/investigation'
        self.assertEqual(self.client.application.test_client().get(endpoint).status_code, 401)
        self.assertEqual(self.client.get('/api' + other + '/investigation').status_code, 404)
        queued = self.client.get(endpoint).json
        self.assertEqual(queued['activity'][0]['stage'], 'queue')
        self.assertIn(b'data-investigation-feed', self.client.get(path).data)
        investigate.return_value = '<script>findings</script>'
        self.assertTrue(services['extra_tick']())
        response = self.client.get(endpoint, query_string={'run': queued['id']})
        self.assertEqual(response.headers['Cache-Control'], 'no-store')
        self.assertEqual(response.json['status'], 'succeeded')
        self.assertIn('workload-model', response.json['activity'][-2]['message'])
        self.assertIn(b'&lt;script&gt;findings', self.client.get(path).data)

    @patch.dict(os.environ, {'DEVOPERATOR_HOLMES_LOCAL': '1', 'DEVOPERATOR_HOLMES_URL': ''})
    @patch('devoperator.investigation.HolmesClient._request', return_value={'analysis': 'Check [docker-logs].'})
    @patch('devoperator.managed_ssh._pinned_command')
    def test_bundled_log_workflow_keeps_raw_credentials_out_of_evidence(self, ssh, request):
        self.config['BACKGROUND'] = True
        self.client = self.signed_in_client()
        self.submit('/settings/ai', enabled='1', model='ops-model', environments=['staging'])
        path = self.submit('/connectors', name='Managed service', host='node.example.test',
                           username='observer', auth_method='password', password='fixture-passphrase').location
        connector_id = int(path.rsplit('/', 1)[1])
        services = self.client.application.extensions['connector_services']
        registry, ops = services['registry'], services['operations']
        connection = registry.managed(connector_id)
        self.assertTrue(registry.trust_host(connection, 'fixture-fingerprint', 'fixture-pinned-key'))
        page = self.client.get(path + '/ai').get_data(as_text=True)
        self.assertIn('Refresh Docker inventory', page)
        form = {field: re.search(f'name="{field}" value="([^"]*)"', page)[1]
                for field in ('policy_revision', 'log_connection_revision')}
        self.assertEqual(self.submit(path + '/ai', **form, log_container='workload').status_code, 400)
        identity = 'a' * 64
        ops.enqueue(connector_id)
        self.assertTrue(ops.finish(ops.claim(), inventory={'containers': [
            {'id': identity, 'name': 'workload', 'state': 'running', 'health': 'unhealthy'},
            {'id': 'b' * 64, 'name': 'unrelated', 'state': 'running', 'health': None},
        ]}))
        page = self.client.get(path + '/ai').get_data(as_text=True)
        self.assertRegex(page, r'type="checkbox" name="log_container" value="workload"')
        self.assertRegex(page, r'type="checkbox" name="log_container" value="unrelated"')
        self.assertEqual(self.submit(path + '/ai', **form, log_container='workload, unrelated').status_code, 400)
        self.assertEqual(self.submit(path + '/ai', **form, log_container=['workload']).status_code, 303)
        ssh.return_value = (b'2 0 false\n2026-11-24T01:00:00Z repeated timeouts\n'
                            b'2026-11-24T01:00:01Z POSTGRES_PASSWORD=local-credential-42\n'
                            b'2026-11-24T01:00:02Z echoed fixture-passphrase\n')
        self.assertEqual(self.submit(path + '/investigate').status_code, 303)
        self.assertTrue(services['extra_tick']())
        self.assertIn(identity, ssh.call_args.args[2])
        self.assertNotIn('b' * 64, ssh.call_args.args[2])
        self.assertEqual(ssh.call_args.kwargs['max_bytes'], 64 * 1024)
        endpoint = '/api' + path + '/investigation'
        self.assertEqual(self.client.get(endpoint).json['evidence']['logs'][0]['restart_count'], 2)
        self.assertEqual(request.call_args.args[:2], ('POST', '/api/chat'))
        prompt = request.call_args.args[2]['ask']
        view = self.client.get(path).get_data(as_text=True)
        for text in (prompt, view):
            self.assertIn('repeated timeouts', text)
            self.assertNotIn('local-credential-42', text)
            self.assertNotIn('fixture-passphrase', text)

    def test_bundled_compose_url_is_the_only_http_exception_and_starts_paused(self):
        with patch.dict(os.environ, {'DEVOPERATOR_HOLMES_LOCAL': '1', 'DEVOPERATOR_HOLMES_URL': ''}):
            client = self.signed_in_client()
            settings = client.application.extensions['ai_settings']
            self.assertEqual(settings.load()['endpoint'], 'http://holmes:5050')
            self.assertFalse(settings.load()['enabled'])
            for endpoint in ('http://elsewhere:5050', 'http://holmes:8080', 'http://holmes:5050/other'):
                with self.assertRaises(ValueError):
                    settings.save_connection(endpoint, '', False)
            settings.save_connection('http://holmes:5050', '', False)
            holmes = settings.client(settings.load())
            with patch.object(holmes, '_request', return_value={'model_name': '["local-model"]'}):
                self.assertEqual(holmes.models(), ['local-model'])

    @patch('devoperator.investigation.HolmesClient.investigate')
    def test_policy_change_cancels_queued_investigation_and_production_is_excluded(self, investigate):
        self.config['BACKGROUND'] = True
        self.client = self.signed_in_client()
        self.assertEqual(self.submit('/settings/holmes', endpoint='https://holmes.example.test').status_code, 303)
        security = dict(enabled='1', provider='bedrock', model='staging-bedrock', environments=['staging'])
        self.assertEqual(self.submit('/settings/ai', **security).status_code, 303)
        prod = self.submit('/connectors', name='Production VM', environment='production')
        self.assertEqual(self.submit(prod.location + '/investigate').status_code, 409)
        staged = self.submit('/connectors', name='Staging VM')
        connector_id = int(staged.location.rsplit('/', 1)[1])
        services = self.client.application.extensions['connector_services']
        ops = services['operations']
        ops.enqueue(connector_id)
        job = ops.claim()
        self.assertTrue(ops.finish(job, inventory={'containers': []}))
        self.assertEqual(self.submit(staged.location + '/investigate').status_code, 303)
        self.assertEqual(self.submit('/settings/ai', **{**security, 'enabled': '0'}).status_code, 303)
        self.assertTrue(services['extra_tick']())
        investigate.assert_not_called()
        self.assertIn(b'AI settings changed', self.client.get(staged.location).data)
