import base64
import hashlib
import re
import subprocess
import unittest
from unittest.mock import patch

from test_connectors import ConnectorFixture


HOST_BYTES = b'approved host key'
HOST_B64 = base64.b64encode(HOST_BYTES).decode()
FINGERPRINT = 'SHA256:' + base64.b64encode(hashlib.sha256(HOST_BYTES).digest()).decode().rstrip('=')
PASSWORD = 'test ssh password with spaces'


class ManagedSshTests(ConnectorFixture, unittest.TestCase):
    def test_list_only_streams_scoped_output_without_log_read(self):
        from devoperator.managed_ssh import docker_evidence
        transcript = []
        def command(settings, host, shell, **options):
            self.assertIn('docker ps', shell)
            self.assertNotIn('docker logs', shell)
            callback = options['on_output']
            callback(b'web running\npassword=never')
            self.assertIn('web running', transcript)
            callback(b'-display\n-----BEGIN PRIVATE KEY-----\nprivate\n')
            callback(b'-----END PRIVATE KEY-----\ncontact person@')
            callback(b'example.test from 2001:db8::a\n')
            return b'web running\n'
        with patch('devoperator.managed_ssh._credential', return_value=b'fixture-pass'), \
                patch('devoperator.managed_ssh._pinned_command', side_effect=command):
            docker_evidence({'auth_method':'password'}, 'key', None, 'a'*64, 'web', 10, 20, 30,
                            checks=['project'], project='dev', recent_logs=False, legacy_inspect=False,
                            trace=transcript.append)
        self.assertNotIn('never-display', str(transcript))
        self.assertNotIn('\nprivate', str(transcript))
        self.assertNotIn('person@example.test', str(transcript))
        self.assertNotIn('2001:db8::a', str(transcript))
        self.assertIn('Command finished.', transcript)

    def managed(self, path='/connectors', **values):
        params = {'name': 'Noodleflow VM', 'host': 'node.example.test', 'port': '22',
                  'username': 'observer', 'fingerprint': '', 'csrf': self.csrf(self.client)}
        params.update(values)
        return self.client.post(path, data=params)

    def test_ui_sets_up_a_key_without_contacting_the_vm(self):
        with patch('devoperator.docker.subprocess.run') as ssh:
            response = self.managed()
            self.assertEqual(response.status_code, 303)
            dashboard = self.client.get(response.location)
            self.assertIn(b'ssh-ed25519', dashboard.data)
            self.assertNotIn(b'PRIVATE KEY', dashboard.data)
            ssh.assert_not_called()
        db = self.config['CONNECTOR_DB'].read_bytes()
        self.assertNotIn(b'OPENSSH PRIVATE KEY', db)

    def test_rejects_multi_target_ssh_scan_input(self):
        result = self.managed(host='10.0.0.0/24')
        self.assertEqual(result.status_code, 400)

    @patch('devoperator.docker.subprocess.run')
    def test_fingerprint_mismatch_never_sends_ssh_credentials(self, ssh):
        response = self.managed(fingerprint=FINGERPRINT)
        self.assertEqual(response.status_code, 303)
        ssh.return_value = subprocess.CompletedProcess([], 0, stdout=b'host ssh-ed25519 YmFk\n')
        tested = self.client.post(response.location + '/test', data={'csrf': self.csrf(self.client)})
        self.assertEqual(tested.status_code, 502)
        self.assertIn(b'fingerprint did not match', tested.data)
        self.assertEqual(ssh.call_count, 1)
        self.assertEqual(ssh.call_args.args[0][0], 'ssh-keyscan')

    @patch('devoperator.docker.subprocess.run')
    def test_verified_key_enables_inventory_and_stays_pinned(self, ssh):
        response = self.managed(fingerprint=FINGERPRINT)
        self.assertEqual(response.status_code, 303)
        ssh.side_effect = [
            subprocess.CompletedProcess([], 0, stdout=f'host ssh-ed25519 {HOST_B64}\n'.encode()),
            subprocess.CompletedProcess([], 0, stdout=b''),
            subprocess.CompletedProcess([], 0, stdout=b''),
        ]
        tested = self.client.post(response.location + '/test', data={'csrf': self.csrf(self.client)})
        self.assertEqual(tested.status_code, 200)
        self.assertIn(b'Connected', tested.data)
        client = self.signed_in_client()
        self.assertEqual(client.get('/api' + response.location + '/inventory').json['mode'], 'live')
        self.assertEqual([call.args[0][0] for call in ssh.call_args_list], ['ssh-keyscan', 'ssh', 'ssh'])
        self.assertIn('StrictHostKeyChecking=yes', ssh.call_args.args[0])

    def test_password_connector_saves_credentials_without_rendering_them(self):
        result = self.managed(auth_method='password', password=PASSWORD)
        self.assertEqual(result.status_code, 303)
        dashboard = self.client.get(result.location).data
        self.assertIn(b'SSH password', dashboard)
        self.assertNotIn(b'authorized_keys entry', dashboard)
        self.assertNotIn(PASSWORD.encode(), dashboard)
        self.assertNotIn(PASSWORD.encode(), self.client.get(result.location + '/edit').data)
        self.assertNotIn(PASSWORD.encode(), self.client.get('/api/connectors').data)
        self.assertNotIn(PASSWORD.encode(), self.config['CONNECTOR_DB'].read_bytes())

    def test_saved_password_can_only_be_reused_for_same_target(self):
        result = self.managed(auth_method='password', password=PASSWORD)
        self.assertEqual(result.status_code, 303)
        same = self.managed(result.location + '/edit', auth_method='password', fingerprint=FINGERPRINT)
        self.assertEqual(same.status_code, 303)
        moved = self.managed(result.location + '/edit', auth_method='password', host='another.example.test')
        self.assertEqual(moved.status_code, 400)

    @patch('devoperator.managed_ssh.password_inventory')
    @patch('devoperator.managed_ssh.discover_host_key')
    def test_password_is_used_only_after_fingerprint_verification(self, discover, read):
        saved = self.managed(auth_method='password', password=PASSWORD, fingerprint=FINGERPRINT)
        self.assertEqual(saved.status_code, 303)
        read.return_value = b''
        discover.return_value = f'ssh-ed25519 {HOST_B64}'
        tested = self.client.post(saved.location + '/test', data={'csrf': self.csrf(self.client)})
        self.assertEqual(tested.status_code, 200)
        self.assertEqual(read.call_args.args[1:], (discover.return_value, PASSWORD))
        self.assertEqual(self.client.get('/api' + saved.location + '/inventory').json['mode'], 'live')
        discover.assert_called_once()

    @patch('devoperator.managed_ssh.password_inventory')
    @patch('devoperator.docker.subprocess.run')
    def test_platform_discovers_and_pins_host_key_only_after_explicit_trust(self, scan, read):
        saved = self.managed(auth_method='password', password=PASSWORD)
        self.assertEqual(saved.status_code, 303)
        scan.return_value = subprocess.CompletedProcess(
            [], 0, stdout=f'host ssh-ed25519 {HOST_B64}\n'.encode(),
        )
        token = {'csrf': self.csrf(self.client)}
        discovered = self.client.post(saved.location + '/host-keys', data=token)
        self.assertEqual(discovered.status_code, 200)
        self.assertIn(FINGERPRINT.encode(), discovered.data)
        read.assert_not_called()
        self.assertEqual(self.client.get('/api' + saved.location + '/inventory').json['mode'], 'unconfigured')

        offered = re.search(rb'name="host_key_offer" value="([^"]+)"', discovered.data)[1].decode()
        read.return_value = b''
        trusted = self.client.post(saved.location + '/trust-host', data={**token, 'host_key_offer': offered})
        self.assertEqual(trusted.status_code, 200)
        self.assertEqual(read.call_args.args[1:], (f'ssh-ed25519 {HOST_B64}', PASSWORD))
        self.assertIn(b'Connected', trusted.data)
        self.assertEqual(self.client.get('/api' + saved.location + '/inventory').json['mode'], 'live')
        scan.assert_called_once()

    @patch('devoperator.docker.subprocess.run')
    def test_discovered_offer_cannot_be_used_after_connection_details_change(self, scan):
        saved = self.managed()
        scan.return_value = subprocess.CompletedProcess(
            [], 0, stdout=f'host ssh-ed25519 {HOST_B64}\n'.encode(),
        )
        token = {'csrf': self.csrf(self.client)}
        discovered = self.client.post(saved.location + '/host-keys', data=token)
        self.assertEqual(discovered.status_code, 200)
        offered = re.search(rb'name="host_key_offer" value="([^"]+)"', discovered.data)[1].decode()
        self.assertEqual(self.managed(saved.location + '/edit', host='new.example.test').status_code, 303)
        rejected = self.client.post(saved.location + '/trust-host', data={**token, 'host_key_offer': offered})
        self.assertEqual(rejected.status_code, 409)
        scan.assert_called_once()
