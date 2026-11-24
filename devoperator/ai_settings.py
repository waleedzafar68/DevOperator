"""Persistent AI policy and worker-owned HolmesGPT connectivity tests."""

import hashlib
import json
import os
import re
from contextlib import closing, contextmanager
from time import time
from uuid import uuid4
from urllib.parse import urlsplit

from cryptography.fernet import InvalidToken

from .investigation import BUNDLED_HOLMES_URL, MANAGED_MODELS, HolmesClient, InvestigationUnavailable
from .managed_ssh import cipher


ENVIRONMENTS = ('development', 'staging', 'production')
PROVIDERS = {
    'holmes_default': {'label': 'HolmesGPT default', 'description': 'Use the default model configured in HolmesGPT.', 'supported': True},
    'deepseek': {'label': 'DeepSeek', 'description': 'Use the managed DeepSeek alias or an alias configured in HolmesGPT.', 'supported': True},
    'openai': {'label': 'OpenAI', 'description': 'Use the managed OpenAI connection or a HolmesGPT alias.', 'supported': True},
    'claude': {'label': 'Claude', 'description': 'Use the managed Anthropic connection or a HolmesGPT alias.', 'supported': True},
    'bedrock': {'label': 'AWS Bedrock', 'description': 'Use the managed Bedrock connection or a HolmesGPT alias.', 'supported': True},
    'litellm': {'label': 'LiteLLM', 'description': 'Use a model served by your LiteLLM gateway.', 'supported': True},
    'custom': {'label': 'Custom OpenAI-compatible', 'description': 'Use an HTTPS endpoint that implements OpenAI Chat Completions.', 'supported': True},
    'cursor': {'label': 'Cursor', 'description': 'Cursor offers an agent API. HolmesGPT investigations require a model connection.', 'supported': False},
}
TEST_SECONDS = 60
DEEPSEEK_URL = 'https://api.deepseek.com'
PROVIDER_ENDPOINTS = {
    'deepseek': DEEPSEEK_URL, 'openai': 'https://api.openai.com/v1',
    'claude': 'https://api.anthropic.com/v1', 'bedrock': '',
    'litellm': '', 'custom': '', 'cursor': 'https://api.cursor.com',
}


def compatible_endpoint(value):
    try:
        target = urlsplit(value)
        if (
            len(value) > 256 or target.scheme != 'https' or not target.hostname
            or not re.fullmatch(r'[a-zA-Z0-9.-]+', target.hostname)
            or target.username is not None or target.password is not None or target.query or target.fragment
            or not re.fullmatch(r'(?:/[A-Za-z0-9._~-]+)*/?', target.path)
            or any(part in ('.', '..') for part in target.path.split('/'))
        ):
            raise ValueError
        port = target.port
        if port == 0:
            raise ValueError
    except ValueError as error:
        raise ValueError('Enter an HTTPS API base URL without credentials, a query, or a fragment.') from error
    host = target.hostname.lower()
    return f"https://{host}{f':{port}' if port and port != 443 else ''}{target.path.rstrip('/')}"


class AISettings:
    def __init__(self, registry, key_path, require_origins=False):
        self.registry = registry
        self.key_path = key_path
        self.p = registry.param
        self.allow_bundled = os.getenv('DEVOPERATOR_HOLMES_LOCAL') == '1'
        self.managed_models = self.allow_bundled and os.getenv('DEVOPERATOR_MANAGED_MODELS') == '1'
        self.env_endpoint = os.getenv('DEVOPERATOR_HOLMES_URL', '').strip().rstrip('/')
        if self.allow_bundled and not self.env_endpoint:
            self.env_endpoint = BUNDLED_HOLMES_URL
        self.env_is_bundled = self.allow_bundled and self.env_endpoint == BUNDLED_HOLMES_URL
        self.env_token = '' if self.env_is_bundled else os.getenv('DEVOPERATOR_HOLMES_TOKEN', '')
        self.has_env_token = not self.env_is_bundled and bool(
            self.env_token or os.getenv('DEVOPERATOR_HOLMES_ENV_AUTH') == '1'
        )
        origins = os.getenv('DEVOPERATOR_HOLMES_ALLOWED_ORIGINS', '').replace(',', ' ').split()
        self.origins = {self._origin(value) for value in origins}
        if self.env_endpoint:
            self.origins.add(self._origin(self.env_endpoint))
        if self.allow_bundled:
            self.origins.add(self._origin(BUNDLED_HOLMES_URL))
        self.require_origins = require_origins or bool(origins)
        with self._write() as db:
            if self.p == '%s':
                db.execute('SELECT pg_advisory_xact_lock(324113503498)')
            db.execute('CREATE TABLE IF NOT EXISTS ai_configuration (id INTEGER PRIMARY KEY, document TEXT NOT NULL)')
            db.execute("INSERT INTO ai_configuration VALUES (1, '{}') ON CONFLICT (id) DO NOTHING")
            db.execute("""
                CREATE TABLE IF NOT EXISTS ai_connection_test (
                    id INTEGER PRIMARY KEY, revision TEXT NOT NULL, request_id TEXT NOT NULL,
                    queued_at DOUBLE PRECISION NOT NULL, claimed INTEGER NOT NULL, result TEXT
                )
            """)

    @contextmanager
    def _write(self):
        with closing(self.registry.connect()) as db, db:
            if self.p == '?':
                db.execute('BEGIN IMMEDIATE')
            yield db

    def _origin(self, value):
        target = HolmesClient(value, allow_bundled=self.allow_bundled).target
        return target.scheme, target.hostname.rstrip('.').lower(), target.port or 443

    def _document(self, db, lock=False):
        query = 'SELECT document FROM ai_configuration WHERE id = 1'
        row = db.execute(query + (' FOR UPDATE' if lock and self.p == '%s' else '')).fetchone()
        return json.loads(row['document'])

    def _settings(self, document):
        endpoint = document.get('endpoint', self.env_endpoint)
        source = ('saved' if 'endpoint' in document else 'environment') if endpoint else 'none'
        if source == 'environment' and self.env_is_bundled:
            source = 'bundled'
        inherit_token = 'sealed_token' not in document and bool(endpoint)
        configured_token = document.get('sealed_token')
        connection_revision = hashlib.sha256(f"{document.get('connection_revision', '')}|{endpoint}".encode()).hexdigest()
        connections = {
            name: self._connection_view(document, name) for name in PROVIDER_ENDPOINTS
        }
        revision = f"{connection_revision}:{document.get('policy_revision', '')}"
        revision += ':' + ':'.join(row['revision'] for name, row in connections.items() if name != 'cursor')
        return {
            'endpoint': endpoint, 'source': source, 'sealed_token': configured_token,
            'has_token': bool(configured_token or inherit_token and self.has_env_token),
            'inherit_token': inherit_token, 'connection_revision': connection_revision,
            'revision': revision,
            'enabled': document.get('enabled', bool(endpoint and endpoint != BUNDLED_HOLMES_URL)),
            'model': document.get('model', ''), 'provider': document.get('provider', 'holmes_default'),
            'deepseek': connections['deepseek'], 'connections': connections,
            'auto_environments': document.get('auto_environments', []),
            'auto_log_environments': document.get('auto_log_environments', []),
            'environments': document.get('environments', list(
                ENVIRONMENTS if self.env_endpoint and not self.env_is_bundled else ENVIRONMENTS[:2]
            )),
        }

    @staticmethod
    def _connection(document, provider):
        connections = document.get('provider_connections', {})
        return connections.get(provider, document.get('deepseek', {}) if provider == 'deepseek' else {})

    def _connection_view(self, document, provider):
        saved = self._connection(document, provider)
        return {
            'endpoint': saved.get('endpoint', PROVIDER_ENDPOINTS[provider]),
            'model': saved.get('model', 'deepseek-flash' if provider == 'deepseek' else ''),
            'region': saved.get('region', ''),
            'workspace': saved.get('workspace', ''),
            'has_key': bool(saved.get('sealed_key')),
            'revision': saved.get('revision', ''),
            'verified': bool(saved.get('revision') and
                             document.get('verified_providers', {}).get(provider) == saved['revision']),
        }

    def load(self):
        with closing(self.registry.connect()) as db:
            return self._settings(self._document(db))

    def save_policy(self, *, enabled, model, provider, environments, auto_environments=(), auto_log_environments=()):
        if provider not in PROVIDERS or not PROVIDERS[provider]['supported']:
            raise ValueError('Choose a provider supported by your HolmesGPT model configuration.')
        if model and not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._:/-]{0,159}', model):
            raise ValueError('Enter a valid HolmesGPT model alias.')
        if provider != 'holmes_default' and not model:
            raise ValueError('Enter the model alias configured in HolmesGPT for this provider.')
        if any(environment not in ENVIRONMENTS for environment in environments) or enabled and not environments:
            raise ValueError('Choose the environments where investigations are allowed.')
        if not set(auto_environments) <= set(environments):
            raise ValueError('Allow investigations in each environment selected for automatic investigations.')
        if not set(auto_log_environments) <= set(auto_environments):
            raise ValueError('Enable automatic investigations in each environment selected for automatic log collection.')
        with self._write() as db:
            document = self._document(db, lock=True)
            settings = self._settings(document)
            if enabled and not settings['endpoint']:
                raise ValueError('Save a HolmesGPT endpoint before enabling investigations.')
            if enabled and model in MANAGED_MODELS and settings['endpoint'] == BUNDLED_HOLMES_URL:
                if model not in self.managed_aliases(settings):
                    raise ValueError('Save the provider connection before enabling this model.')
                if provider not in ('holmes_default', MANAGED_MODELS[model]):
                    raise ValueError('Choose the provider that matches this managed alias.')
            document.update(enabled=enabled, model=model, provider=provider,
                            auto_environments=[value for value in ENVIRONMENTS if value in auto_environments],
                            auto_log_environments=[value for value in ENVIRONMENTS if value in auto_log_environments],
                            environments=[value for value in ENVIRONMENTS if value in environments],
                            policy_revision=uuid4().hex)
            self._save(db, document)

    def managed_aliases(self, settings):
        if self.managed_models and settings['endpoint'] == BUNDLED_HOLMES_URL:
            return {alias for alias, provider in MANAGED_MODELS.items() if settings['connections'][provider]['has_key']}
        return set()

    def record_provider_test(self, provider, revision, *, verified):
        with self._write() as db:
            document = self._document(db, lock=True)
            if self._connection(document, provider).get('revision') != revision:
                raise ValueError('The provider changed during verification. Test its saved connection again.')
            results = document.setdefault('verified_providers', {})
            if verified:
                results[provider] = revision
            else:
                results.pop(provider, None)
            self._save(db, document)

    def use_provider_as_default(self, provider, revision):
        alias = f'devoperator-{provider}'
        with self._write() as db:
            document = self._document(db, lock=True)
            settings = self._settings(document)
            connection = settings['connections'][provider]
            if (alias not in self.managed_aliases(settings) or not connection['verified']
                    or revision != connection['revision']):
                raise ValueError('Test the current provider connection before selecting it as the default.')
            if (settings['provider'], settings['model']) != (provider, alias):
                document.update(provider=provider, model=alias, policy_revision=uuid4().hex)
                self._save(db, document)

    def save_provider(self, provider, *, endpoint, model, key, remove_key, region='', workspace=''):
        if provider not in PROVIDER_ENDPOINTS:
            raise ValueError('Choose a valid AI provider.')
        if provider in ('litellm', 'custom'):
            endpoint = compatible_endpoint(endpoint)
        elif provider == 'bedrock':
            if not re.fullmatch(r'[a-z]{2}(?:-[a-z]+){1,3}-[0-9]', region):
                raise ValueError('Enter a valid AWS region, such as us-east-1.')
            suffix = 'amazonaws.com.cn' if region.startswith('cn-') else 'amazonaws.com'
            endpoint = f'https://bedrock-runtime.{region}.{suffix}'
        elif (endpoint or PROVIDER_ENDPOINTS[provider]).rstrip('/') != PROVIDER_ENDPOINTS[provider]:
            raise ValueError(f'Use {PROVIDER_ENDPOINTS[provider]} for this provider.')
        else:
            endpoint = PROVIDER_ENDPOINTS[provider]
        if provider != 'cursor' and not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._:/-]{0,159}', model):
            raise ValueError('Enter a valid model ID.')
        if provider == 'deepseek' and not re.fullmatch(r'deepseek-[a-z0-9][a-z0-9.-]{0,68}', model):
            raise ValueError('Enter a valid DeepSeek model ID, such as deepseek-flash.')
        if key and (remove_key or not re.fullmatch(r'[!-~]{8,4096}', key)):
            raise ValueError('Enter a valid API key or select Remove key.')
        if workspace and (provider != 'claude' or not re.fullmatch(r'wrkspc_[A-Za-z0-9_-]{1,100}', workspace)):
            raise ValueError('Enter a valid Anthropic workspace ID.')
        with self._write() as db:
            document = self._document(db, lock=True)
            current = self._settings(document)
            if provider != 'cursor' and (not self.managed_models or current['endpoint'] != BUNDLED_HOLMES_URL):
                raise ValueError('Managed model providers require bundled HolmesGPT.')
            previous = self._connection(document, provider)
            sealed = previous.get('sealed_key', '')
            if key:
                sealed = cipher(self.key_path).encrypt(key.encode()).decode()
            elif remove_key or previous.get('endpoint') != endpoint:
                sealed = ''
            updated = {
                'endpoint': endpoint, 'model': model if provider != 'cursor' else '',
                'sealed_key': sealed, 'region': region if provider == 'bedrock' else '', 'workspace': workspace,
            }
            if updated != {name: previous.get(name) for name in updated}:
                document.setdefault('provider_connections', {})[provider] = {**updated, 'revision': uuid4().hex}
                if provider == 'deepseek':
                    document.pop('deepseek', None)
                self._save(db, document)

    def deepseek_credentials(self, revision):
        return self.provider_credentials('deepseek', revision)

    def provider_credentials(self, provider, revision):
        with closing(self.registry.connect()) as db:
            document = self._document(db)
        settings = self._settings(document)
        saved = settings['connections'][provider]
        if (
            not saved['has_key'] or saved['revision'] != revision
            or provider != 'cursor' and f'devoperator-{provider}' not in self.managed_aliases(settings)
        ):
            raise InvestigationUnavailable('Provider configuration changed or its API key is missing.')
        try:
            key = cipher(self.key_path).decrypt(self._connection(document, provider)['sealed_key'].encode()).decode()
        except (InvalidToken, OSError, ValueError) as error:
            raise InvestigationUnavailable('Could not read the saved provider key.') from error
        return saved, key

    def save_connection(self, endpoint, token, remove_token):
        endpoint = endpoint.strip().rstrip('/')
        if not endpoint:
            raise ValueError('Enter the HTTPS URL for your HolmesGPT service.')
        self._validate_origin(endpoint)
        HolmesClient(endpoint, token, allow_bundled=self.allow_bundled)
        if token and remove_token:
            raise ValueError('Choose to replace or remove the existing token.')
        with self._write() as db:
            document = self._document(db, lock=True)
            previous = self._settings(document)
            if token:
                document['sealed_token'] = cipher(self.key_path).encrypt(token.encode()).decode()
            elif remove_token or endpoint != previous['endpoint']:
                document['sealed_token'] = ''
            # A pilot that already uses environment configuration keeps its current policy.
            document.setdefault('enabled', previous['enabled'])
            document.setdefault('environments', previous['environments'])
            document.update(endpoint=endpoint, connection_revision=uuid4().hex)
            self._save(db, document)

    def _save(self, db, document):
        db.execute(f'UPDATE ai_configuration SET document = {self.p} WHERE id = 1', (json.dumps(document),))

    def _validate_origin(self, endpoint):
        origin = self._origin(endpoint)
        if self.require_origins and origin not in self.origins:
            raise ValueError('The HolmesGPT endpoint is outside the deployment’s approved HTTPS origins.')

    def token(self, settings):
        if settings['inherit_token']:
            return self.env_token
        if settings['sealed_token']:
            try:
                return cipher(self.key_path).decrypt(settings['sealed_token'].encode()).decode()
            except (InvalidToken, OSError, ValueError) as error:
                raise InvestigationUnavailable('The saved HolmesGPT token could not be read. Save a replacement token.') from error
        return ''

    def client(self, settings):
        self._validate_origin(settings['endpoint'])
        managed = MANAGED_MODELS.get(settings['model']) if settings['endpoint'] == BUNDLED_HOLMES_URL else None
        if managed and settings['model'] not in self.managed_aliases(settings):
            raise InvestigationUnavailable('The selected provider connection is unavailable.')
        return HolmesClient(
            settings['endpoint'], self.token(settings), settings['model'], allow_bundled=self.allow_bundled,
            managed_revision=settings['connections'][managed]['revision'] if managed else '',
        )

    def request_test(self):
        p, now = self.p, time()
        with self._write() as db:
            settings = self._settings(self._document(db, lock=True))
            if not settings['endpoint']:
                raise ValueError('Save a HolmesGPT endpoint before testing it.')
            self._validate_origin(settings['endpoint'])
            db.execute(f"""
                INSERT INTO ai_connection_test VALUES (1, {p}, {p}, {p}, 0, NULL)
                ON CONFLICT (id) DO UPDATE SET
                    revision = excluded.revision, request_id = excluded.request_id, queued_at = excluded.queued_at,
                    claimed = 0, result = NULL
                WHERE ai_connection_test.revision <> excluded.revision
                    OR ai_connection_test.result IS NOT NULL OR ai_connection_test.queued_at <= {p}
            """, (settings['connection_revision'], uuid4().hex, now, now - TEST_SECONDS))

    def test_status(self, revision):
        with closing(self.registry.connect()) as db:
            row = db.execute('SELECT * FROM ai_connection_test WHERE id = 1').fetchone()
        if row is None or row['revision'] != revision:
            return None, False
        if row['result'] is not None:
            return json.loads(row['result']), False
        if row['queued_at'] <= time() - TEST_SECONDS:
            return {'ok': False, 'message': 'The worker did not finish the connection test. Check worker status and try again.', 'models': []}, False
        return None, True

    def run_test(self, settings):
        p = self.p
        with self._write() as db:
            row = db.execute(f"""
                UPDATE ai_connection_test SET claimed = 1
                WHERE id = 1 AND revision = {p} AND claimed = 0 AND result IS NULL AND queued_at > {p}
                RETURNING request_id
            """, (settings['connection_revision'], time() - TEST_SECONDS)).fetchone()
        if row is None:
            return False
        try:
            models = self.client({**settings, 'model': ''}).models()
            if self.managed_models and settings['endpoint'] == BUNDLED_HOLMES_URL:
                allowed = self.managed_aliases(settings)
                models = [model for model in models if model not in MANAGED_MODELS or model in allowed]
            message = (
                'HolmesGPT responded to the model discovery request.' if models else
                'HolmesGPT is reachable. Configure a model in HolmesGPT before enabling investigations.'
            )
            result = {'ok': True, 'message': message, 'models': models}
        except (ValueError, InvestigationUnavailable) as error:
            result = {'ok': False, 'message': str(error), 'models': []}
        with self._write() as db:
            db.execute(f'UPDATE ai_connection_test SET result = {p} WHERE id = 1 AND request_id = {p}',
                       (json.dumps(result), row['request_id']))
        return True
