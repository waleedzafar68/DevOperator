from unittest import TestCase
from unittest.mock import patch

from test_connectors import ConnectorFixture

from devoperator.docker import InventoryUnavailable
from devoperator.worker import work_once


class BackgroundConnectorTests(ConnectorFixture, TestCase):
    def setUp(self):
        super().setUp()
        self.config['BACKGROUND'] = True
        self.client = self.signed_in_client()

    def post(self, path, **fields):
        return self.client.post(path, data={'csrf': self.csrf(self.client), **fields})

    def run_job(self):
        services = self.client.application.extensions['connector_services']
        return work_once(
            services['registry'], services['operations'], services['adapters'], services['key_path'],
            allowed_origins=services['allowed_origins'],
        )

    @patch('devoperator.docker.SshDocker.inventory')
    def test_browser_reads_cached_inventory_while_refresh_returns_and_worker_retains_stale_data(self, read):
        row = {
            'id': 'abc', 'name': 'web', 'image': 'nginx', 'ports': '80/tcp', 'status': 'Up',
            'state': 'running', 'health': 'healthy', 'project': 'sample', 'service': 'web',
        }
        saved = self.save('Noodleflow VM', 'noodleflow')
        self.assertEqual(saved.status_code, 303)
        url = '/api' + saved.location + '/inventory'
        self.assertEqual(self.client.get(url).json['containers'], [])
        self.assertEqual(self.post(saved.location + '/test').status_code, 303)
        self.assertTrue(self.client.get(url).json['job_pending'])
        read.assert_not_called()
        read.return_value = [row]
        self.assertTrue(self.run_job())
        self.assertEqual(self.client.get(url).json['containers'], [row])
        self.assertEqual(self.post(saved.location + '/test').status_code, 303)
        read.side_effect = InventoryUnavailable('VM unavailable')
        self.assertTrue(self.run_job())
        result = self.client.get(url).json
        self.assertEqual(result['containers'], [row])
        self.assertEqual(result['status'], 'degraded')
        self.assertIn(b'Showing the last successful inventory', self.client.get(saved.location).data)

    def test_disabled_connector_cancels_pending_inventory(self):
        saved = self.save('Noodleflow VM', 'noodleflow')
        self.assertEqual(self.post(saved.location + '/test').status_code, 303)
        edited = self.post(saved.location + '/edit', name='Noodleflow VM', target='noodleflow',
                           enabled='0', owner='SRE', team='platform')
        self.assertEqual(edited.status_code, 303)
        self.assertFalse(self.run_job())
        self.assertEqual(self.post(saved.location + '/test').status_code, 409)
        self.assertEqual(self.client.get('/api' + saved.location + '/inventory').json['status'], 'disabled')

    @patch('devoperator.worker.airflow_inventory')
    def test_airflow_form_queues_and_displays_dags_without_exposing_the_credential(self, read):
        self.config['AIRFLOW_ORIGINS'] = ('https://airflow.example.test',)
        self.client = self.signed_in_client()
        token = 'fixture.token.example'
        read.return_value = [{'id': 'daily', 'name': 'Daily load', 'state': 'active', 'owners': ['data']}]
        saved = self.post('/connectors', name='Data workflows', kind='airflow',
                          endpoint='https://airflow.example.test', api_token=token, team='data')
        self.assertEqual(saved.status_code, 303)
        self.assertEqual(self.post('/connectors', name='Unapproved endpoint', kind='airflow',
                                   endpoint='https://another.example.test', api_token=token).status_code, 400)
        self.assertEqual(self.post(saved.location + '/test').status_code, 303)
        self.assertTrue(self.run_job())
        read.assert_called_once_with('https://airflow.example.test', token,
                                     allowed_origins=('https://airflow.example.test',))
        page = self.client.get(saved.location).data
        self.assertIn(b'Daily load', page)
        self.assertNotIn(token.encode(), page)
