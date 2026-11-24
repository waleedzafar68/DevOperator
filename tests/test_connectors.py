import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from werkzeug.security import generate_password_hash

from devoperator import create_app


PASSWORD_HASH = generate_password_hash('test-passphrase')


class ConnectorFixture:
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.config = {
            'TESTING': True, 'OPERATOR': 'operator', 'PASSWORD_HASH': PASSWORD_HASH,
            'CONNECTOR_DB': Path(directory.name) / 'connectors.sqlite3',
            'CONNECTOR_KEY_FILE': Path(directory.name) / 'master.key',
            'DATABASE_URL': '',
            'BACKGROUND': False,
            'SSH_TARGET': '', 'SSH_TARGETS': ('noodleflow', 'other-vm'),
        }
        self.client = self.signed_in_client()

    def seed_legacy_flow(self, path):
        from devoperator.investigation import InvestigationStore
        registry = self.client.application.extensions['connector_services']['registry']
        InvestigationStore(registry).save_settings(int(path.rsplit('/', 1)[1]), paused=False, model='',
                                                   log_containers=[], log_minutes=15, log_lines=200)

    def signed_in_client(self):
        client = create_app(self.config).test_client()
        client.get('/login')
        response = client.post('/login', data={
            'username': 'operator', 'password': 'test-passphrase', 'csrf': self.csrf(client),
        })
        self.assertEqual(response.status_code, 303)
        return client

    @staticmethod
    def csrf(client):
        with client.session_transaction() as session:
            return session['csrf']

    def save(self, name, target='', path='/connectors'):
        return self.client.post(path, data={
            'name': name, 'target': target, 'csrf': self.csrf(self.client),
        })


class ConnectorRegistryTests(ConnectorFixture, unittest.TestCase):
    def test_pending_connector_survives_restart(self):
        saved = self.save(' Noodleflow VM ')
        self.assertEqual(saved.status_code, 303)
        client = self.signed_in_client()
        record, = client.get('/api/connectors').json
        self.assertEqual(record['name'], 'Noodleflow VM')
        self.assertIsNone(record['target'])
        self.assertEqual(client.get(saved.location).status_code, 200)
        inventory = client.get(f"/api/connectors/{record['id']}/inventory").json
        self.assertEqual(inventory['mode'], 'unconfigured')

    def test_names_are_unique_without_case(self):
        self.assertEqual(self.save('Noodleflow VM').status_code, 303)
        self.assertEqual(self.save('noodleflow vm').status_code, 409)

    def test_connector_writes_require_login_and_csrf(self):
        anonymous = create_app(self.config).test_client()
        self.assertEqual(anonymous.get('/api/connectors').status_code, 401)
        self.assertEqual(anonymous.post('/connectors', data={'name': 'Noodleflow VM'}).status_code, 302)
        self.assertEqual(self.client.post('/connectors', data={'name': 'Noodleflow VM'}).status_code, 400)

    def test_connector_rejects_unlisted_target(self):
        self.assertEqual(self.save('Noodleflow VM', 'unlisted-vm').status_code, 400)
        self.assertEqual(self.client.get('/api/connectors').json, [])

    @patch('devoperator.docker.subprocess.run')
    def test_inventory_uses_selected_connector_target(self, run):
        run.return_value = subprocess.CompletedProcess([], 0, stdout=b'')
        saved = self.save('Noodleflow VM')
        self.assertEqual(self.save('Other VM', 'other-vm').status_code, 303)
        self.assertEqual(self.save('Noodleflow VM', 'noodleflow', saved.location + '/edit').status_code, 303)
        response = self.client.get('/api' + saved.location + '/inventory')
        self.assertEqual(response.json['target'], 'noodleflow')
        self.assertEqual(run.call_args.args[0][-2], 'noodleflow')
        self.assertEqual(run.call_count, 1)

    @patch('devoperator.docker.subprocess.run')
    def test_removed_target_is_never_queried(self, run):
        saved = self.save('Noodleflow VM', 'noodleflow')
        self.config['SSH_TARGETS'] = ()
        client = self.signed_in_client()
        response = client.get('/api' + saved.location + '/inventory')
        self.assertEqual(response.json['mode'], 'unconfigured')
        run.assert_not_called()
