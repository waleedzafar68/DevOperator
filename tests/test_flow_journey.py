import re
from unittest import TestCase
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from test_connectors import ConnectorFixture


class SharedVMFlowTests(ConnectorFixture, TestCase):
    def test_operator_can_connect_and_disconnect_services_in_one_flow(self):
        path = self.save('Shared VM', 'noodleflow').location
        ops = self.client.application.extensions['connector_services']['operations']
        ops.enqueue(int(path.split('/')[-1]))
        ops.finish(ops.claim(), inventory={'containers': [
            dict(name=name, service=name, project=project, id=prefix * 64, state='running')
            for name, project, prefix in [('frontend','dev','a'), ('backend','dev','b'), ('other','prod','c')]
        ]})
        saved = self.post(path + '/ai', flow_id='new', name='Dev', project='dev', environment='development')
        editor = saved.location
        values = dict(edit_service_links='1', link_caller='frontend', link_target='backend')
        self.assertEqual(self.post(editor, **dict(values, link_target='other')).status_code, 400)
        batch = dict(values, link_caller=['frontend', 'backend', 'frontend'], link_target=['backend', 'frontend', 'backend'])
        self.assertEqual(self.post(editor, **batch, **{'service_role:frontend': 'Worker'}).status_code, 303)
        self.assertIn(b'backend to frontend', self.client.get(editor).data)
        self.assertEqual(self.client.get(editor).data.count(b'aria-label="frontend to backend'), 1)
        self.assertIn(b'data-role="worker"', self.client.get(editor).data)
        self.assertEqual(self.post(editor, **{'service_role:frontend': 'Invalid'}).status_code, 400)
        self.assertIn(b'frontend to backend', self.client.get(editor).data)
        self.assertEqual(self.post(editor, edit_service_links='1', remove_link='0', **{'service_role:frontend': ''}).status_code, 303)
        self.assertIn(b'data-role="frontend"', self.client.get(editor).data)
        self.assertNotIn(b'frontend to backend', self.client.get(editor).data)

    def post(self, path, **values):
        return self.client.post(path, data={'csrf': self.csrf(self.client), **values})

    def test_default_flow_can_be_renamed(self):
        path = self.save('Shared VM', 'noodleflow').location
        self.assertIn(b'No investigation flows available', self.client.get(path).data)
        self.assertEqual(self.client.get(path + '/ai?flow_id=default').status_code, 404)
        self.seed_legacy_flow(path)
        editor = path + '/ai?flow_id=default'
        field = re.search(rb'<input id="flow-name"[^>]+>', self.client.get(editor).data)[0]
        self.assertNotIn(b'readonly', field)
        self.assertEqual(self.post(editor, name='  Shared services  ').status_code, 303)
        self.assertEqual(self.post(editor, name='   ').status_code, 400)
        self.assertIn(b'value="Shared services"', self.client.get(editor).data)
        self.assertIn(b'Shared services', self.client.get(path).data)
        operations = self.client.application.extensions['connector_services']['operations']
        operations.enqueue(int(path.rsplit('/', 1)[1]))
        operations.finish(operations.claim(), inventory={'containers': [
            {'name': 'stage-api', 'project': 'app-stage', 'id': 'a' * 64, 'state': 'running'},
            {'name': 'main-api', 'project': 'app', 'id': 'b' * 64, 'state': 'running'},
        ]})
        self.assertEqual(self.post(editor, project='missing', environment='staging').status_code, 400)
        self.assertEqual(self.post(editor, project='app-stage', environment='staging').status_code, 303)
        self.assertIn(b'value="app-stage" selected', self.client.get(editor).data)
        self.assertEqual(self.post(editor, project='app', environment='production').status_code, 303)
        self.assertIn(b'value="app" selected', self.client.get(editor).data)
        confirm = self.client.get(path + '/ai/delete?flow_id=default')
        fields = {key: re.search(fr'name="{key}" value="([^"]+)"', confirm.get_data(as_text=True))[1]
                  for key in ('connector_revision', 'flow_revision')}
        self.assertEqual(self.post(path + '/ai/delete', flow_id='default', **fields).status_code, 303)
        self.assertIn(b'No investigation flows available', self.client.get(path).data)

    @patch('devoperator.investigation.HolmesClient.investigate', return_value='Reviewed staging.')
    def test_named_flows_on_shared_vm(self, analyze):
        self.config['BACKGROUND'] = True
        self.client = self.signed_in_client()
        self.post('/settings/holmes', endpoint='https://holmes.example.test')
        self.post('/settings/ai', enabled='1', model='review', environments=['staging'])
        path = self.save('Shared VM', 'noodleflow').location
        services = self.client.application.extensions['connector_services']
        operations = services['operations']
        operations.enqueue(int(path.split('/')[-1]))
        operations.finish(operations.claim(), inventory={'containers': [
            {'name': 'stage-api', 'project': 'app-stage', 'id': 'a' * 64, 'state': 'running', 'health': 'healthy'},
            {'name': 'main-api', 'project': 'app', 'id': 'b' * 64, 'state': 'running', 'health': 'healthy'},
        ]})
        def create_flow(name, project, environment):
            saved = self.post(path + '/ai', flow_id='new', name=name, project=project, environment=environment,
                              per_container_lines='250', dependency_peers=f'{environment}-payments')
            self.assertEqual(saved.status_code, 303, saved.data)
            return parse_qs(urlsplit(saved.location).query)['flow_id'][0]

        stage = create_flow('Staging service', 'app-stage', 'staging')
        main = create_flow('Main service', 'app', 'production')
        stage_editor = self.client.get(path + '/ai', query_string={'flow_id': stage}).data
        self.assertIn(b'staging-payments', stage_editor)
        self.assertNotIn(b'production-payments', stage_editor)
        main_editor = self.client.get(path + '/ai', query_string={'flow_id': main}).data
        self.assertIn(b'production-payments', main_editor)
        self.assertNotIn(b'staging-payments', main_editor)
        page = self.client.get(path, query_string={'flow_id': stage})
        self.assertIn(b'stage-api', page.data)
        self.assertNotIn(b'main-api', page.data)
        preview_path = path + '/investigate/preview'
        for flow_id, identity in [(stage, 'b'), (main, 'b')]:
            self.assertEqual(self.post(preview_path, flow_id=flow_id, container_id=identity * 64).status_code, 409)
        preview = self.post(preview_path, flow_id=stage, container_id='a' * 64)
        self.assertEqual(preview.status_code, 200)
        token = re.search(r'name="preview" value="([^"]+)"', preview.get_data(as_text=True))[1]
        self.assertEqual(self.post(path + '/investigate', flow_id='default', preview=token).status_code, 404)
        run = self.post(path + '/investigate', flow_id=stage, preview=token)
        self.assertEqual(run.status_code, 303)
        listing = self.client.get('/investigations').data
        self.assertIn(run.location.encode(), listing)
        self.assertIn(b'Manual', listing)
        self.assertIn(b'Queued', listing)
        guidance = run.location + '/guidance'
        self.assertIn(b'Steer this investigation', self.client.get(run.location).data)
        self.assertEqual(self.client.post(guidance, data={'focus': 'Review health.'}).status_code, 400)
        self.assertEqual(self.post(guidance, focus='Review health.').status_code, 303)
        delete_path = path + '/ai/delete'
        confirm = self.client.get(delete_path, query_string={'flow_id': stage})
        self.assertEqual(confirm.status_code, 200)
        fields = {key: re.search(fr'name="{key}" value="([^"]+)"', confirm.get_data(as_text=True))[1]
                  for key in ('connector_revision', 'flow_revision')}
        self.assertEqual(self.post(delete_path, flow_id=stage, **fields).status_code, 409)
        self.assertTrue(services['extra_tick']())
        self.assertIn(b'Succeeded', self.client.get('/investigations').data)
        self.assertEqual(analyze.call_args.args[0]['operator_guidance'], ['Review health.'])
        self.assertEqual(self.post(guidance, focus='Review health again.').status_code, 409)
        context = analyze.call_args.args[0]['context']
        self.assertEqual([row['name'] for row in context['containers']], ['stage-api'])
        completed = self.client.get(run.location).data
        for text in (b'Reviewed staging.', b'Service dependencies', b'Potential Cause',
                     b'Remediation Suggestions', b'Impacted Services', b'Unassigned'):
            self.assertIn(text, completed)
        self.assertEqual(self.client.get('/api' + path + '/investigation', query_string={'flow_id': main}).status_code, 404)
        self.assertEqual(self.post(delete_path, flow_id='default', **fields).status_code, 404)
        self.assertEqual(self.post(path + '/ai', flow_id=stage, name='Renamed staging', project='app-stage',
                                   environment='staging', flow_revision=fields['flow_revision']).status_code, 303)
        self.assertEqual(self.post(delete_path, flow_id=stage, **fields).status_code, 409)
        confirm = self.client.get(delete_path, query_string={'flow_id': stage})
        self.assertIn(b'Renamed staging', confirm.data)
        fields['flow_revision'] = re.search(r'name="flow_revision" value="([^"]+)"', confirm.get_data(as_text=True))[1]
        self.assertEqual(self.client.post(delete_path, data={'flow_id': stage, **fields}).status_code, 400)
        self.assertEqual(self.post(delete_path, flow_id=stage, **fields).status_code, 303)
        self.assertEqual(self.client.get(path, query_string={'flow_id': stage}).status_code, 404)
        self.assertIn(b'Reviewed staging.', self.client.get(run.location).data)
        self.assertEqual(self.client.get(path, query_string={'flow_id': main}).status_code, 200)
