from unittest import TestCase

from test_connectors import ConnectorFixture


class ConnectorReadinessTests(ConnectorFixture, TestCase):
    def test_connector_explains_pending_inventory_global_policy_and_local_pause(self):
        self.config['BACKGROUND'] = True
        self.client = self.signed_in_client()
        path = self.save('Noodleflow QA', 'noodleflow').location
        self.seed_legacy_flow(path)
        self.assertIn(b'Refresh inventory', self.client.get(path).data)
        store = self.client.application.extensions['ai_settings']
        store.save_connection('https://holmes.example.test', '', False)
        store.save_policy(enabled=False, model='team-model', provider='holmes_default', environments=['staging'])
        ops = self.client.application.extensions['connector_services']['operations']
        ops.enqueue(int(path.rsplit('/', 1)[1]))
        self.assertTrue(ops.finish(ops.claim(), inventory={'containers': []}))
        page = self.client.get(path).data
        self.assertIn(b'AI investigations are paused by platform policy', page)
        self.assertIn(b'team-model', page)
        self.assertIn(b'Inherited from AI configuration', page)
        store.save_policy(enabled=True, model='team-model', provider='holmes_default', environments=['staging'])
        self.client.post(path + '/ai', data={'csrf': self.csrf(self.client), 'paused': '1'})
        self.assertIn(b'Investigations are paused on this flow', self.client.get(path).data)
