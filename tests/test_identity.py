import json
import tempfile
import unittest
from pathlib import Path
from time import time
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from authlib.oidc.core import UserInfo
from flask import Flask
from joserfc import jwt
from joserfc.jwk import RSAKey
from requests import Response

from devoperator.connectors import ConnectorRegistry
from devoperator.identity import configure_identity


class IdentityTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.database = Path(directory.name) / 'connectors.sqlite'
        self.configuration = {
            'DEVOPERATOR_SECRET_KEY': 'persistent-test-session-key-with-32-characters',
            'DEVOPERATOR_OIDC_METADATA_URL': 'https://idp.example.test/.well-known/openid-configuration',
            'DEVOPERATOR_OIDC_CLIENT_ID': 'devoperator',
            'DEVOPERATOR_OIDC_CLIENT_SECRET': 'test-provider-secret',
            'DEVOPERATOR_OIDC_GROUP_ROLES': json.dumps({
                'platform-operators': [{'team': 'platform', 'environment': 'staging', 'role': 'operator'}],
                'platform-approvers': [{'team': 'platform', 'environment': 'staging', 'role': 'approver'}],
                'pipeline-viewers': [{'team': 'pipelines', 'environment': '*', 'role': 'viewer'}],
            }),
        }

    def app(self):
        app = Flask(__name__)
        app.config.update(TESTING=True, SECRET_KEY=self.configuration['DEVOPERATOR_SECRET_KEY'])
        registry = ConnectorRegistry(self.database)
        with patch.dict('os.environ', self.configuration, clear=True):
            identity = configure_identity(app, registry)

        @app.get('/')
        def dashboard():
            principal = identity.principal()
            if principal is None:
                return '', 401
            return {
                'name': principal.display_name,
                'operate_staging': principal.allows('operate', 'platform', 'staging'),
                'operate_production': principal.allows('operate', 'platform', 'production'),
                'view_pipelines': principal.allows('view', 'pipelines', 'production'),
                'approve_staging': principal.allows('approve', 'platform', 'staging'),
            }

        @app.post('/logout')
        def logout():
            identity.logout()
            return '', 204

        return app

    def login(self, client, *groups):
        with patch('authlib.integrations.flask_client.FlaskOAuth2App.authorize_access_token') as exchange:
            exchange.return_value = {
                'access_token': 'unused-provider-token',
                'id_token': 'verified-by-authlib-in-the-production-flow',
                'userinfo': UserInfo({
                    'iss': 'https://idp.example.test', 'sub': 'operator-1',
                    'name': 'Platform Operator', 'groups': groups,
                }),
            }
            return client.get('/auth/callback')

    def test_only_explicit_group_grants_authorize_team_permissions(self):
        client = self.app().test_client()
        self.assertEqual(self.login(client, 'platform-operators', 'pipeline-viewers').status_code, 303)
        self.assertEqual(client.get('/').json, {
            'name': 'Platform Operator', 'operate_staging': True, 'operate_production': False,
            'view_pipelines': True, 'approve_staging': False,
        })

    def test_unassigned_identity_cannot_create_a_session(self):
        client = self.app().test_client()
        self.assertEqual(self.login(client, 'unassigned').status_code, 403)
        self.assertEqual(client.get('/').status_code, 401)

    def test_session_survives_app_recreation_and_logout_revokes_copy(self):
        first = self.app().test_client()
        self.assertEqual(self.login(first, 'platform-approvers').status_code, 303)
        cookie = first.get_cookie('session')
        self.assertIsNotNone(cookie)
        second = self.app().test_client()
        second.set_cookie(cookie.key, cookie.value)
        self.assertTrue(second.get('/').json['approve_staging'])
        self.assertEqual(first.post('/logout').status_code, 204)
        self.assertEqual(second.get('/').status_code, 401)

    def test_callback_rejects_unsigned_identity_and_partial_configuration(self):
        client = self.app().test_client()
        with patch('authlib.integrations.flask_client.FlaskOAuth2App.authorize_access_token', return_value={
            'access_token': 'access-token-without-valid-id-token',
            'userinfo': {'iss': 'https://idp.example.test', 'sub': 'injected', 'groups': ['platform-operators']},
        }):
            self.assertEqual(client.get('/auth/callback').status_code, 403)
        self.configuration.pop('DEVOPERATOR_OIDC_CLIENT_SECRET')
        with self.assertRaisesRegex(ValueError, 'DEVOPERATOR_OIDC_CLIENT_SECRET'):
            self.app()

    def test_oidc_exchange_verifies_signed_nonce_before_opening_session(self):
        issuer = 'https://idp.example.test'
        signing_key = RSAKey.generate_key(2048, parameters={'kid': 'idp-test'})
        http_replies = {
            issuer + '/.well-known/openid-configuration': {
                'issuer': issuer,
                'authorization_endpoint': issuer + '/authorize',
                'token_endpoint': issuer + '/token',
                'jwks_uri': issuer + '/jwks',
                'id_token_signing_alg_values_supported': ['RS256'],
            },
            issuer + '/jwks': {'keys': [signing_key.as_dict(private=False)]},
        }

        def provider_request(method, url, **kwargs):
            if url.endswith('/token'):
                self.assertEqual(method.upper(), 'POST')
                self.assertIn('code_verifier', kwargs['data'])
            response = Response()
            response.status_code = 200
            response.headers['content-type'] = 'application/json'
            response._content = json.dumps(http_replies[url]).encode()
            return response

        def attempt(client, nonce_override=None):
            response = client.get('/auth/sso')
            self.assertEqual(response.status_code, 302)
            query = parse_qs(urlsplit(response.location).query)
            self.assertEqual(query['code_challenge_method'], ['S256'])
            current = int(time())
            http_replies[issuer + '/token'] = {
                'access_token': 'provider-access-token',
                'token_type': 'Bearer',
                'id_token': jwt.encode(
                    {'alg': 'RS256', 'kid': 'idp-test'},
                    {'iss': issuer, 'sub': 'operator-1', 'aud': 'devoperator', 'iat': current,
                     'exp': current + 60, 'nonce': nonce_override or query['nonce'][0],
                     'groups': ['platform-operators']},
                    signing_key,
                ),
            }
            return client.get('/auth/callback', query_string={'code': 'provider-code', 'state': query['state'][0]})

        with patch('requests.sessions.Session.request', side_effect=provider_request):
            app = self.app()
            denied = app.test_client()
            self.assertEqual(attempt(denied, nonce_override='different-nonce').status_code, 403)
            self.assertEqual(denied.get('/').status_code, 401)
            allowed = app.test_client()
            self.assertEqual(attempt(allowed).status_code, 303)
            self.assertTrue(allowed.get('/').json['operate_staging'])
