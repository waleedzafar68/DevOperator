import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from werkzeug.security import generate_password_hash

from devoperator import create_app
from devoperator.docker import SshDocker


PASSWORD_HASH = generate_password_hash('test-passphrase')


class ConsoleTests(unittest.TestCase):
    def setUp(self):
        self.app = create_app({
            'TESTING': True, 'SECRET_KEY': 'test-key', 'DEMO': True,
            'OPERATOR': 'operator', 'PASSWORD_HASH': PASSWORD_HASH,
        })
        self.client = self.app.test_client()

    def login(self, password='test-passphrase'):
        self.client.get('/login')
        with self.client.session_transaction() as session:
            token = session['csrf']
        return self.client.post('/login', data={
            'username': 'operator', 'password': password, 'csrf': token,
        })

    def test_inventory_requires_login(self):
        self.assertEqual(self.client.get('/').location, '/login')
        self.assertEqual(self.client.get('/api/inventory').status_code, 401)

    def test_login_rejects_invalid_credentials(self):
        self.assertEqual(self.login('wrong').status_code, 401)

    def test_login_requires_csrf(self):
        self.assertEqual(self.client.post('/login', data={
            'username': 'operator', 'password': 'test-passphrase',
        }).status_code, 400)

    def test_login_loads_labeled_demo_inventory(self):
        self.assertEqual(self.login().status_code, 303)
        self.assertIn(b'Docker on VM', self.client.get('/').data)
        inventory = self.client.get('/api/inventory').get_json()
        self.assertEqual(inventory['mode'], 'demo')
        self.assertTrue(inventory['containers'])

    def test_logout_revokes_session(self):
        self.login()
        cookie = self.client.get_cookie('devoperator_session')
        with self.client.session_transaction() as session:
            token = session['csrf']
        self.assertEqual(self.client.post('/logout', data={'csrf': token}).status_code, 303)
        self.client.set_cookie(cookie.key, cookie.value)
        self.assertEqual(self.client.get('/api/inventory').status_code, 401)


class DockerTests(unittest.TestCase):
    @patch('devoperator.docker.subprocess.run')
    def test_ssh_inventory_maps_docker_output(self, run):
        run.return_value = subprocess.CompletedProcess([], 0, stdout=(
            b'{"ID":"abc123","Names":"web-1","Image":"nginx:alpine","State":"running",'
            b'"Status":"Up 2 hours (unhealthy)","Ports":"80/tcp"}\n'
        ))
        rows = SshDocker('staging-docker').inventory()
        self.assertEqual(rows[0]['name'], 'web-1')
        self.assertEqual(rows[0]['health'], 'unhealthy')
        command = run.call_args.args[0]
        self.assertIn('StrictHostKeyChecking=yes', command)
        self.assertEqual(command[-2], 'staging-docker')
        self.assertTrue(command[-1].startswith('docker container ls '))

    @patch('devoperator.docker.subprocess.run')
    def test_failed_ssh_reports_unavailable_without_raw_stderr(self, run):
        run.side_effect = subprocess.CalledProcessError(255, 'ssh', stderr=b'private path')
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        app = create_app({
            'TESTING': True, 'SECRET_KEY': 'test-key', 'SSH_TARGET': 'lab',
            'PASSWORD_HASH': PASSWORD_HASH, 'OPERATOR': 'operator',
            'CONNECTOR_DB': Path(directory.name) / 'connectors.sqlite3',
            'DATABASE_URL': '',
            'BACKGROUND': False,
        })
        client = app.test_client()
        client.get('/login')
        with client.session_transaction() as session:
            token = session['csrf']
        client.post('/login', data={
            'username': 'operator', 'password': 'test-passphrase', 'csrf': token,
        })
        response = client.get('/api/inventory')
        self.assertEqual(response.status_code, 502)
        self.assertNotIn(b'private path', response.data)
