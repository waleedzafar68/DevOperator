from datetime import datetime, timezone
import os
import re
from unittest import TestCase
from unittest.mock import patch

from test_connectors import ConnectorFixture
from devoperator.investigation import HolmesClient, InvestigationStore


class AISettingsTests(ConnectorFixture, TestCase):
    @patch('devoperator.investigation.HolmesClient.investigate', return_value='Review completed.')
    def test_automatic_investigation_policy_scope_recovery_and_restart(self, investigate):
        self.config['BACKGROUND'] = True
        self.client = self.signed_in_client()
        self.submit('/settings/holmes', endpoint='https://holmes.example.test')
        policy = dict(enabled='1', environments=['staging'])
        self.assertEqual(self.submit('/settings/ai', **policy, auto_log_environments=['staging']).status_code, 400)
        self.assertEqual(self.submit('/settings/ai', **policy, auto_environments=['production']).status_code, 400)
        self.assertEqual(self.submit('/settings/ai', **policy).status_code, 303)
        path = self.submit('/connectors', name='Staging VM', target='noodleflow').location
        connector_id = int(path.rsplit('/', 1)[1])
        services = self.client.application.extensions['connector_services']
        ops = services['operations']

        def observe(health):
            ops.enqueue(connector_id)
            self.assertTrue(ops.finish(ops.claim(), inventory={'containers': [
                {'id': 'a' * 64, 'name': 'api', 'project': 'app', 'health': health},
                {'id': 'b' * 64, 'name': 'worker', 'project': 'other', 'health': 'unhealthy'},
            ]}))

        observe('unhealthy')
        self.assertFalse(services['extra_tick']())
        self.assertEqual(self.submit('/settings/ai', **policy, auto_environments=['staging']).status_code, 303)
        self.assertFalse(services['extra_tick']())
        store = InvestigationStore(services['registry'])
        flow = dict(paused=True, model='', log_containers=[], log_minutes=15, log_lines=200,
                    flow_id='new', project='app', environment='staging', name='API')
        saved = store.save_settings(connector_id, **flow)
        self.assertFalse(services['extra_tick']())
        store.save_settings(connector_id, **{**flow, 'paused': False, 'flow_id': saved['flow_id']})
        self.assertTrue(services['extra_tick']())
        payload = investigate.call_args.args[0]
        self.assertEqual(payload['context']['container_total'], 1)
        self.assertEqual(payload['context']['containers'][0]['name'], 'api')
        self.assertNotIn('logs', payload['context'])
        self.client = self.signed_in_client()
        services = self.client.application.extensions['connector_services']
        observe(None)
        self.assertFalse(services['extra_tick']())
        ops.enqueue(connector_id)
        self.assertTrue(ops.finish(ops.claim(), error='Inventory unavailable'))
        self.assertFalse(services['extra_tick']())
        observe('unhealthy')
        self.assertFalse(services['extra_tick']())
        observe('healthy')
        self.assertFalse(services['extra_tick']())
        observe('unhealthy')
        self.assertTrue(services['extra_tick']())
        self.assertEqual(investigate.call_count, 2)

    @patch.dict(os.environ, {'DEVOPERATOR_HOLMES_LOCAL': '1', 'DEVOPERATOR_HOLMES_URL': ''})
    @patch('devoperator.investigation.HolmesClient.investigate', return_value='Review completed.')
    @patch('devoperator.collect_docker_evidence')
    def test_automatic_logs_require_current_environment_and_flow_grants(self, collect, investigate):
        self.config['BACKGROUND'] = True
        self.client = self.signed_in_client()
        policy = dict(enabled='1', model='ops-model', environments=['staging'], auto_environments=['staging'])
        self.assertEqual(self.submit('/settings/ai', **policy).status_code, 303)
        path = self.submit('/connectors', name='Service', host='node.example.test', username='observer',
                           auth_method='password', password='fixture-passphrase').location
        self.seed_legacy_flow(path)
        connector_id = int(path.rsplit('/', 1)[1])
        services = self.client.application.extensions['connector_services']
        registry, ops = services['registry'], services['operations']
        registry.trust_host(registry.managed(connector_id), 'fixture-fingerprint', 'fixture-pinned-key')

        def observe(health):
            ops.enqueue(connector_id)
            self.assertTrue(ops.finish(ops.claim(), inventory={'containers': [
                {'id': 'a' * 64, 'name': 'workload', 'health': health},
                {'id': 'b' * 64, 'name': 'unrelated', 'health': 'healthy'},
                {'id': 'c' * 64, 'name': 'unapproved', 'health': health},
            ]}))
            return services['extra_tick']()

        observe('healthy')
        page = self.client.get(path + '/ai').get_data(as_text=True)
        grants = {field: re.search(f'name="{field}" value="([^"]*)"', page)[1]
                  for field in ('policy_revision', 'log_connection_revision')}
        self.assertEqual(self.submit(path + '/ai', **grants, log_container=['workload', 'unrelated']).status_code, 303)
        self.assertTrue(observe('unhealthy'))
        collect.assert_not_called()
        self.assertFalse(observe('healthy'))
        policy['auto_log_environments'] = ['staging']
        self.assertEqual(self.submit('/settings/ai', **policy).status_code, 303)
        collect.return_value = {'status': 'collected', 'lines': ['upstream timeout']}
        self.assertTrue(observe('unhealthy'))
        self.assertEqual(collect.call_count, 1)
        self.assertEqual(collect.call_args.args[2]['id'], 'a' * 64)
        self.assertIn('upstream timeout', str(investigate.call_args.args[0]['context']))
        self.assertFalse(observe('healthy'))
        collect.reset_mock()
        connection = registry.managed(connector_id)
        with patch.object(registry, 'managed', return_value={**connection, 'revision': 'replacement'}):
            self.assertTrue(observe('unhealthy'))
        collect.assert_not_called()
        self.assertFalse(observe('healthy'))
        self.assertEqual(self.submit('/settings/ai', **{**policy, 'model': 'different-model'}).status_code, 303)
        self.assertTrue(observe('unhealthy'))
        collect.assert_not_called()
        self.assertNotIn('upstream timeout', str(investigate.call_args.args[0]['context']))

    def submit(self, path, **fields):
        return self.client.post(path, data={'csrf': self.csrf(self.client), **fields})

    def preview(self, path, *identities):
        page = self.submit(path + '/investigate/preview', container_id=list(identities))
        self.assertEqual(page.status_code, 200, page.data)
        token = re.search(r'name="preview" value="([^"]+)"', page.get_data(as_text=True))[1]
        return page.data, token

    @patch('devoperator.investigation.HolmesClient.investigate', return_value='Review completed.')
    def test_confirmed_rows_bind_container_identity_and_model_before_enqueue(self, investigate):
        self.config['BACKGROUND'] = True
        self.client = self.signed_in_client()
        self.submit('/settings/holmes', endpoint='https://holmes.example.test')
        policy = dict(enabled='1', model='ops-a', environments=['staging'])
        self.submit('/settings/ai', **policy)
        path = self.submit('/connectors', name='Staging VM', target='noodleflow').location
        self.seed_legacy_flow(path)
        services = self.client.application.extensions['connector_services']
        ops = services['operations']
        connector_id = int(path.rsplit('/', 1)[1])
        def observe(identity):
            ops.enqueue(connector_id)
            self.assertTrue(ops.finish(ops.claim(), inventory={'containers': [
                {'id': identity, 'name': 'web', 'state': 'running', 'health': None},
                {'id': 'b' * 64, 'name': 'worker', 'state': 'exited', 'health': None},
            ]}))
        observe('a' * 64)
        self.assertEqual(self.submit(path + '/investigate', container_id='a' * 64).status_code, 409)
        self.assertEqual(self.submit(path + '/investigate/preview', container_id='c' * 64).status_code, 409)
        page, old_token = self.preview(path, 'a' * 64)
        for expected in (b'ops-a', b'noodleflow', b'Inventory only', b'web'):
            self.assertIn(expected, page)
        self.assertNotIn(b'>worker<', page)
        self.assertEqual(self.client.get('/api' + path + '/investigation').status_code, 404)
        observe('d' * 64)
        self.assertEqual(self.submit(path + '/investigate', preview=old_token).status_code, 409)
        _, old_token = self.preview(path, 'd' * 64)
        self.submit('/settings/ai', **{**policy, 'model': 'ops-b'})
        self.assertEqual(self.submit(path + '/investigate', preview=old_token).status_code, 409)
        page, token = self.preview(path, 'd' * 64)
        self.assertIn(b'ops-b', page)
        self.assertEqual(self.submit(path + '/investigate', preview='invalid').status_code, 409)
        run = self.submit(path + '/investigate', preview=token)
        self.assertEqual(run.status_code, 303)
        self.assertRegex(run.location, rf'^{path}/investigations/[a-f0-9]+$')
        self.assertTrue(services['extra_tick']())
        context = investigate.call_args.args[0]['context']
        self.assertEqual(context['container_total'], 1)
        self.assertEqual(context['containers'][0]['name'], 'web')
        self.assertNotIn('logs', context)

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
        self.seed_legacy_flow(connector)
        self.assertEqual(self.submit(connector + '/ai', model='devoperator-deepseek').status_code, 303)
        self.assertEqual(self.submit(route, endpoint=endpoint, model='deepseek-v4-pro').status_code, 303)
        revision = store.load()['deepseek']['revision']
        self.assertNotEqual(revision, provider['revision'])
        self.assertEqual(store.deepseek_credentials(revision)[1], key)
        self.assertEqual(self.submit(route, endpoint=endpoint, model='deepseek-v4-pro', remove_key='1').status_code, 303)
        self.assertFalse(store.load()['deepseek']['has_key'])

    @patch.dict(os.environ, {'DEVOPERATOR_HOLMES_LOCAL': '1', 'DEVOPERATOR_MANAGED_MODELS': '1',
                             'DEVOPERATOR_HOLMES_URL': ''})
    @patch('devoperator.model_gateway.provider_completion', return_value='OK')
    def test_provider_settings_and_test_use_saved_connections(self, complete):
        self.client = self.signed_in_client()
        store = self.client.application.extensions['ai_settings']
        key = 'fixture-provider-key'
        examples = {
            'openai': {'model': 'gpt-fixture'}, 'claude': {'model': 'claude-fixture'},
            'bedrock': {'model': 'us.anthropic.fixture:0', 'region': 'us-east-1'}, 'cursor': {},
            'litellm': {'model': 'team-model', 'endpoint': 'https://gateway.example/v1'},
            'custom': {'model': 'local-model', 'endpoint': 'https://custom.example/v1'},
        }
        for provider, fields in examples.items():
            with self.subTest(provider=provider):
                route = f'/settings/ai/{provider}'
                self.assertEqual(self.submit(route, api_key=key, **fields).status_code, 303)
                response = self.submit(route, intent='test', api_key='unsaved-key')
                self.assertEqual(response.status_code, 200)
                self.assertIn(b'connection verified', response.data)
                self.assertNotIn(key.encode(), response.data)
                self.assertEqual(complete.call_args.args[0], provider)
                self.assertEqual(complete.call_args.args[2], key)
        self.assertNotIn('devoperator-cursor', store.managed_aliases(store.load()))
        self.assertIn('devoperator-bedrock', store.managed_aliases(store.load()))
        settings = store.load()
        prior_custom = settings['connections']['custom']['revision']
        response = self.submit('/settings/ai/custom', endpoint='https://other.example/v1', model='local-model')
        self.assertEqual(response.status_code, 303)
        self.assertFalse(store.load()['connections']['custom']['has_key'])
        self.assertNotEqual(store.load()['connections']['custom']['revision'], prior_custom)
        self.assertIn('devoperator-openai', store.managed_aliases(store.load()))

    @patch.dict(os.environ, {'DEVOPERATOR_HOLMES_LOCAL': '1', 'DEVOPERATOR_MANAGED_MODELS': '1',
                             'DEVOPERATOR_HOLMES_URL': ''})
    @patch('devoperator.model_gateway.provider_completion', return_value='OK')
    def test_verified_default_preserves_policy_and_rejects_stale_selection(self, complete):
        self.client = self.signed_in_client()
        self.submit('/settings/ai', environments=['staging'])
        route = '/settings/ai/openai'
        store = self.client.application.extensions['ai_settings']
        self.submit(route, model='verified-model', api_key='fixture-provider-key')
        revision = store.load()['connections']['openai']['revision']
        self.assertEqual(self.submit(route, intent='default', revision=revision).status_code, 400)
        page = self.submit(route, intent='test').get_data(as_text=True)
        self.assertIn('Use as default', page)
        self.assertIn('Verified model <code>verified-model</code>', page)
        self.assertEqual(store.load()['provider'], 'holmes_default')
        self.assertEqual(self.submit(route, intent='default', revision=revision).status_code, 303)
        settings = store.load()
        self.assertEqual((settings['provider'], settings['model']), ('openai', 'devoperator-openai'))
        self.assertEqual((settings['enabled'], settings['environments']), (False, ['staging']))
        self.assertLess(page.index('id="ai-providers"'), page.index('id="workflow-heading"'))
        self.assertLess(page.index('id="policy-heading"'), page.index('id="workflow-heading"'))
        self.submit(route, model='changed-model')
        self.assertEqual(self.submit(route, intent='default', revision=revision).status_code, 400)
        self.assertNotIn(b'Verified model', self.client.get('/settings/ai').data)
        self.submit(route, intent='test')
        self.assertIn(b'Verified model <code>changed-model</code>', self.client.get('/settings/ai').data)
        complete.side_effect = ValueError('Invalid response')
        self.assertEqual(self.submit(route, intent='test').status_code, 400)
        self.assertNotIn(b'Verified model', self.client.get('/settings/ai').data)

    @patch.dict(os.environ, {'DEVOPERATOR_HOLMES_LOCAL': '1', 'DEVOPERATOR_MANAGED_MODELS': '1',
                             'DEVOPERATOR_HOLMES_URL': ''})
    @patch('devoperator.model_gateway.requests.request')
    def test_http_rejection_clears_previous_provider_verification(self, request):
        self.client = self.signed_in_client()
        route = '/settings/ai/openai'
        self.submit(route, model='test-model', api_key='fixture-provider-key')
        response = request.return_value.__enter__.return_value
        response.status_code = 200
        response.iter_content.return_value = [b'{"choices":[{"message":{"content":"OK"}}]}']
        self.assertIn(b'Use as default', self.submit(route, intent='test').data)
        response.status_code = 401
        rejected = self.submit(route, intent='test')
        self.assertEqual(rejected.status_code, 400)
        self.assertIn(b'HTTP 401', rejected.data)
        self.assertNotIn(b'Use as default', rejected.data)
        provider = self.client.application.extensions['ai_settings'].load()['connections']['openai']
        self.assertFalse(provider['verified'])
        self.assertEqual(self.submit(route, intent='default', revision=provider['revision']).status_code, 400)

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
        self.seed_legacy_flow(path)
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
        self.seed_legacy_flow(path)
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
        self.assertEqual(self.submit(path + '/ai', **form, log_container=['workload', 'unrelated']).status_code, 303)
        ssh.return_value = (b'2 0 false\n2026-11-24T01:00:00Z repeated timeouts\n'
                            b'2026-11-24T01:00:01Z POSTGRES_PASSWORD=local-credential-42\n'
                            b'2026-11-24T01:00:02Z echoed fixture-passphrase\n')
        page, token = self.preview(path, identity)
        self.assertIn(b'Inventory and logs', page)
        self.assertIn(b'Last 15 minutes, up to 100 lines', page)
        self.assertNotIn(b'unrelated', page)
        self.assertEqual(self.submit(path + '/investigate', preview=token).status_code, 303)
        self.assertEqual(self.submit(path + '/investigate', preview=token, inventory_only='1').status_code, 409)
        self.assertTrue(services['extra_tick']())
        self.assertIn(identity, ssh.call_args.args[2])
        self.assertNotIn('b' * 64, ssh.call_args.args[2])
        self.assertEqual(ssh.call_args.kwargs['max_bytes'], 512 * 1024)
        endpoint = '/api' + path + '/investigation'
        self.assertEqual(self.client.get(endpoint).json['evidence']['logs'][0]['restart_count'], 2)
        self.assertEqual(request.call_args.args[:2], ('POST', '/api/chat'))
        prompt = request.call_args.args[2]['ask']
        view = self.client.get(path).get_data(as_text=True)
        for text in (prompt, view):
            self.assertIn('repeated timeouts', text)
            self.assertNotIn('local-credential-42', text)
            self.assertNotIn('fixture-passphrase', text)
        ssh.reset_mock()
        self.assertEqual(self.submit(path + '/investigate', preview=token, inventory_only='1').status_code, 303)
        self.assertTrue(services['extra_tick']())
        self.assertNotIn('logs', self.client.get(endpoint).json['evidence'])
        ssh.assert_not_called()

        from devoperator.docker import DIAGNOSTICS, READ_CATALOG_VERSION
        selections = dict(**form, family_form='1', log_container='workload', focus='Check the exit window.')
        self.assertEqual(self.submit(path + '/ai', **selections, all_reads='1', catalog_version='stale').status_code, 400)
        self.assertEqual(self.submit(path + '/ai', **selections, all_reads='1',
                                     catalog_version=str(READ_CATALOG_VERSION)).status_code, 303)
        store = InvestigationStore(registry)
        saved = store.settings(connector_id)
        self.assertEqual(set(saved['diagnostics']), set(DIAGNOSTICS))
        self.assertEqual(saved['focus'], selections['focus'])
        self.assertTrue(saved['recent_logs'])
        from devoperator import create_app
        with patch('devoperator.configure_identity') as identity:
            person = identity.return_value.principal.return_value
            person.allows.side_effect = lambda role, team, env: team != '*'
            person.subject, person.display_name = 'scoped-admin', 'Scoped admin'
            scoped = create_app(self.config).test_client()
            with scoped.session_transaction() as session:
                session['csrf'] = 'fixture'
            def scoped_save(**changes):
                return scoped.post(path + '/ai', data={**selections, 'csrf': 'fixture', **changes}).status_code
            self.assertEqual(scoped_save(diagnostic='audit'), 403)
            self.assertEqual(scoped_save(log_minutes='60'), 400)
            self.assertEqual(scoped_save(all_reads='1', catalog_version=str(READ_CATALOG_VERSION)), 303)
            self.assertEqual(set(store.settings(connector_id)['diagnostics']), set(DIAGNOSTICS))
        self.assertEqual(self.submit(path + '/ai', **selections).status_code, 303)
        cleared = store.settings(connector_id)
        self.assertEqual(cleared['log_containers'], [])
        self.assertFalse(cleared['recent_logs'])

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
        self.seed_legacy_flow(prod.location)
        self.assertEqual(self.submit(prod.location + '/investigate').status_code, 409)
        staged = self.submit('/connectors', name='Staging VM')
        self.seed_legacy_flow(staged.location)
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
