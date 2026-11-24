import json
import unittest
from unittest.mock import Mock, patch

from devoperator.investigation import HolmesClient, InvestigationUnavailable, MANAGED_DEEPSEEK
from devoperator.model_gateway import create_gateway, provider_completion


class ModelGatewayTests(unittest.TestCase):
    def test_managed_model_routes_to_deepseek_and_checks_the_configuration_revision(self):
        revision = 'a' * 32
        holmes = HolmesClient('http://holmes:5050', model=MANAGED_DEEPSEEK, allow_bundled=True,
                              managed_revision=revision)
        with patch.object(holmes, '_request', return_value={'analysis': 'Investigated.'}) as send:
            holmes.investigate({'context': {'evidence_id': 'docker-inventory'}})
        prompt = send.call_args.args[2]['ask']
        self.assertIn(revision, prompt)
        settings = Mock()
        settings.provider_credentials.side_effect = [
            ({'endpoint': 'https://api.deepseek.com', 'model': 'deepseek-flash'}, 'sk-fixture-key'),
            InvestigationUnavailable('DeepSeek configuration changed or its API key is missing.'),
        ]
        client = create_gateway(settings, 'internal-token').test_client()
        path = '/v1/chat/completions'
        body = {'model': MANAGED_DEEPSEEK, 'messages': [
            {'role': 'system', 'content': 'Read-only system prompt'},
            {'role': 'user', 'content': prompt},
        ]}
        self.assertEqual(client.post(path, json=body).status_code, 401)
        headers = {'Authorization': 'Bearer internal-token'}
        with patch('devoperator.model_gateway.requests.request') as upstream:
            response = upstream.return_value.__enter__.return_value
            response.status_code = 200
            response.iter_content.return_value = [json.dumps({'choices': [{'message': {'content': 'OK'}}]}).encode()]
            self.assertEqual(client.post(path, json=body, headers=headers).status_code, 200)
            self.assertEqual(client.post(path, json=body, headers=headers).status_code, 409)
        settings.provider_credentials.assert_called_with('deepseek', revision)
        upstream.assert_called_once()
        url = upstream.call_args.args[1]
        options = upstream.call_args.kwargs
        self.assertEqual(url, 'https://api.deepseek.com/chat/completions')
        self.assertEqual(options['headers']['Authorization'], 'Bearer sk-fixture-key')
        self.assertFalse(options['allow_redirects'])
        self.assertEqual(options['json']['model'], 'deepseek-flash')
        self.assertIn('docker-inventory', options['json']['messages'][1]['content'])
        self.assertNotIn(revision, options['json']['messages'][1]['content'])

    @patch('devoperator.model_gateway._request_provider')
    def test_native_protocols_and_compatible_gateways(self, send):
        messages = [{'role': 'system', 'content': 'Evidence only'}, {'role': 'user', 'content': 'Analyze'}]
        config = {'endpoint': 'https://provider.example/v1', 'model': 'fixture-model', 'workspace': 'wrkspc_fixture'}
        for name in ('openai', 'litellm', 'custom'):
            with self.subTest(provider=name):
                send.return_value = {'choices': [{'message': {'content': 'OK'}}]}
                self.assertEqual(provider_completion(name, config, 'fixture-key', messages), 'OK')
                self.assertEqual(send.call_args.args[2], '/chat/completions')
                self.assertEqual(send.call_args.args[3]['messages'], messages)
        send.return_value = {'content': [{'type': 'text', 'text': 'OK'}]}
        self.assertEqual(provider_completion('claude', config, 'fixture-key', messages), 'OK')
        self.assertEqual(send.call_args.args[2], '/messages')
        self.assertEqual(send.call_args.args[4]['x-api-key'], 'fixture-key')
        send.return_value = {'output': {'message': {'content': [{'text': 'OK'}]}}}
        config['model'] = 'arn:aws:bedrock:us-east-1:123:inference-profile/fixture'
        self.assertEqual(provider_completion('bedrock', config, 'fixture-key', messages), 'OK')
        self.assertIn('%2Ffixture/converse', send.call_args.args[2])
        self.assertEqual(send.call_args.args[3]['messages'][0]['content'], [{'text': 'Analyze'}])
        send.return_value = {'items': []}
        self.assertIsNone(provider_completion('cursor', config, 'fixture-key', messages))
        self.assertEqual(send.call_args.args[2:4], ('/v1/models', None))

    @patch('devoperator.model_gateway.socket.getaddrinfo')
    @patch('devoperator.model_gateway.HTTPSConnectionPool')
    def test_compatible_endpoint_rejects_private_dns_and_pins_public_address(self, pool, resolve):
        config = {'endpoint': 'https://gateway.example/v1', 'model': 'fixture-model'}
        messages = [{'role': 'system', 'content': 'Evidence only'}, {'role': 'user', 'content': 'Analyze'}]
        resolve.return_value = [(None, None, None, None, ('169.254.169.254', 443))]
        with self.assertRaisesRegex(ValueError, 'public'):
            provider_completion('custom', config, 'fixture-key', messages)
        pool.assert_not_called()
        resolve.return_value = [(None, None, None, None, ('1.1.1.1', 443))]
        response = pool.return_value.__enter__.return_value.request.return_value
        response.status = 200
        response.stream.return_value = [b'{"choices":[{"message":{"content":"OK"}}]}']
        self.assertEqual(provider_completion('custom', config, 'fixture-key', messages), 'OK')
        pool.assert_called_once_with('1.1.1.1', 443, assert_hostname='gateway.example',
                                     server_hostname='gateway.example', cert_reqs='CERT_REQUIRED')
