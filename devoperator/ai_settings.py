"""Persistent AI policy and worker-owned HolmesGPT connectivity tests."""

import hashlib
import json
import os
import re
from contextlib import closing, contextmanager
from time import time
from uuid import uuid4

from cryptography.fernet import InvalidToken

from .investigation import BUNDLED_HOLMES_URL, MANAGED_DEEPSEEK, HolmesClient, InvestigationUnavailable
from .managed_ssh import cipher


ENVIRONMENTS = ('development', 'staging', 'production')
PROVIDERS = {
    'holmes_default': {'label': 'HolmesGPT default', 'description': 'Use the default model configured in HolmesGPT.', 'supported': True},
    'deepseek': {'label': 'DeepSeek', 'description': 'Use the managed DeepSeek alias or an alias configured in HolmesGPT.', 'supported': True},
    'openai': {'label': 'OpenAI', 'description': 'Use an OpenAI model alias configured in HolmesGPT.', 'supported': True},
    'claude': {'label': 'Claude', 'description': 'Use an Anthropic Claude alias configured in HolmesGPT.', 'supported': True},
    'bedrock': {'label': 'AWS Bedrock', 'description': 'Use a Bedrock model alias configured in HolmesGPT.', 'supported': True},
    'litellm': {'label': 'LiteLLM', 'description': 'Use an alias backed by your LiteLLM gateway.', 'supported': True},
    'cursor': {'label': 'Cursor', 'description': 'Cursor offers an agent API. HolmesGPT investigations require a model connection.', 'supported': False},
}
TEST_SECONDS = 60
DEEPSEEK_URL = 'https://api.deepseek.com'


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
        deepseek = document.get('deepseek', {})
        provider_revision = deepseek.get('revision', '')
        revision = f"{connection_revision}:{document.get('policy_revision', '')}"
        if provider_revision:
            revision += f':{provider_revision}'
        return {
            'endpoint': endpoint, 'source': source, 'sealed_token': configured_token,
            'has_token': bool(configured_token or inherit_token and self.has_env_token),
            'inherit_token': inherit_token, 'connection_revision': connection_revision,
            'revision': revision,
            'enabled': document.get('enabled', bool(endpoint and endpoint != BUNDLED_HOLMES_URL)),
            'model': document.get('model', ''), 'provider': document.get('provider', 'holmes_default'),
            'deepseek': {
                'endpoint': deepseek.get('endpoint', DEEPSEEK_URL),
                'model': deepseek.get('model', 'deepseek-flash'),
                'has_key': bool(deepseek.get('sealed_key')),
                'revision': provider_revision,
            },
            'environments': document.get('environments', list(
                ENVIRONMENTS if self.env_endpoint and not self.env_is_bundled else ENVIRONMENTS[:2]
            )),
        }

    def load(self):
        with closing(self.registry.connect()) as db:
            return self._settings(self._document(db))

    def save_policy(self, *, enabled, model, provider, environments):
        if provider not in PROVIDERS or not PROVIDERS[provider]['supported']:
            raise ValueError('Choose a provider supported by your HolmesGPT model configuration.')
        if model and not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._:/-]{0,159}', model):
            raise ValueError('Enter a valid HolmesGPT model alias.')
        if provider != 'holmes_default' and not model:
            raise ValueError('Enter the model alias configured in HolmesGPT for this provider.')
        if any(environment not in ENVIRONMENTS for environment in environments) or enabled and not environments:
            raise ValueError('Choose the environments where investigations are allowed.')
        with self._write() as db:
            document = self._document(db, lock=True)
            settings = self._settings(document)
            if enabled and not settings['endpoint']:
                raise ValueError('Save a HolmesGPT endpoint before enabling investigations.')
            if enabled and model == MANAGED_DEEPSEEK and not self.deepseek_available(settings):
                raise ValueError('Save a DeepSeek API key for bundled HolmesGPT before enabling this model.')
            document.update(enabled=enabled, model=model, provider=provider,
                            environments=[value for value in ENVIRONMENTS if value in environments],
                            policy_revision=uuid4().hex)
            self._save(db, document)

    def deepseek_available(self, settings):
        return self.managed_models and settings['endpoint'] == BUNDLED_HOLMES_URL and settings['deepseek']['has_key']

    def save_deepseek(self, endpoint, model, key, remove_key):
        endpoint = endpoint.strip().rstrip('/')
        if endpoint != DEEPSEEK_URL:
            raise ValueError('Enter https://api.deepseek.com as the DeepSeek API endpoint.')
        if not re.fullmatch(r'deepseek-[a-z0-9][a-z0-9.-]{0,68}', model):
            raise ValueError('Enter a valid DeepSeek model ID, such as deepseek-flash.')
        if key and (remove_key or not re.fullmatch(r'[A-Za-z0-9_-]{8,512}', key)):
            raise ValueError('Enter a valid DeepSeek API key or select Remove key.')
        with self._write() as db:
            document = self._document(db, lock=True)
            current = self._settings(document)
            if not self.managed_models or current['endpoint'] != BUNDLED_HOLMES_URL:
                raise ValueError('Managed DeepSeek requires bundled HolmesGPT.')
            previous = document.get('deepseek', {})
            sealed = previous.get('sealed_key', '')
            if key:
                sealed = cipher(self.key_path).encrypt(key.encode()).decode()
            elif remove_key:
                sealed = ''
            updated = {'endpoint': endpoint, 'model': model, 'sealed_key': sealed}
            if updated != {name: previous.get(name) for name in updated}:
                document['deepseek'] = {**updated, 'revision': uuid4().hex}
                self._save(db, document)

    def deepseek_credentials(self, revision):
        with closing(self.registry.connect()) as db:
            document = self._document(db)
        settings = self._settings(document)
        if not self.deepseek_available(settings) or settings['deepseek']['revision'] != revision:
            raise InvestigationUnavailable('DeepSeek configuration changed or its API key is missing.')
        try:
            key = cipher(self.key_path).decrypt(document['deepseek']['sealed_key'].encode()).decode()
        except (InvalidToken, OSError, ValueError) as error:
            raise InvestigationUnavailable('Could not read the saved DeepSeek key.') from error
        return settings['deepseek'], key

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
        return HolmesClient(
            settings['endpoint'], self.token(settings), settings['model'], allow_bundled=self.allow_bundled,
            managed_revision=settings['deepseek']['revision'] if settings['model'] == MANAGED_DEEPSEEK else '',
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
            models = self.client(settings).models()
            if self.managed_models and not self.deepseek_available(settings):
                models = [model for model in models if model != MANAGED_DEEPSEEK]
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
