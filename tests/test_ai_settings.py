from datetime import datetime, timezone
import os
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
