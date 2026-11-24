import json
import unittest
from unittest.mock import Mock, patch

from devoperator.investigation import HolmesClient, InvestigationUnavailable, MANAGED_DEEPSEEK
from devoperator.model_gateway import create_gateway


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
        settings.deepseek_credentials.side_effect = [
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
        with patch('devoperator.model_gateway.requests.post') as upstream:
            response = upstream.return_value.__enter__.return_value
            response.status_code = 200
            response.iter_content.return_value = [json.dumps({'choices': [{'message': {'content': 'OK'}}]}).encode()]
            self.assertEqual(client.post(path, json=body, headers=headers).status_code, 200)
            self.assertEqual(client.post(path, json=body, headers=headers).status_code, 409)
        settings.deepseek_credentials.assert_called_with(revision)
        upstream.assert_called_once()
        url = upstream.call_args.args[0]
        options = upstream.call_args.kwargs
        self.assertEqual(url, 'https://api.deepseek.com/chat/completions')
        self.assertEqual(options['headers']['Authorization'], 'Bearer sk-fixture-key')
        self.assertFalse(options['allow_redirects'])
        self.assertEqual(options['json']['model'], 'deepseek-flash')
        self.assertIn('docker-inventory', options['json']['messages'][1]['content'])
        self.assertNotIn(revision, options['json']['messages'][1]['content'])
