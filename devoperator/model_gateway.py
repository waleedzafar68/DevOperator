"""Private OpenAI-compatible relay for the managed DeepSeek model."""

import hmac
import json
import os
import re
import secrets
from pathlib import Path
from tempfile import NamedTemporaryFile
from time import monotonic

import requests
from flask import Flask, jsonify, request
from waitress import serve

from .ai_settings import AISettings, DEEPSEEK_URL
from .connectors import PostgresConnectorRegistry, database_url
from .investigation import MANAGED_DEEPSEEK, MANAGED_MODEL_MARKER, InvestigationUnavailable


def _gateway_token(path):
    if not path.exists():
        with NamedTemporaryFile(dir=path.parent, delete=False) as temporary:
            temporary.write(secrets.token_urlsafe(32).encode())
        try:
            os.link(temporary.name, path)
        except FileExistsError:
            pass
        finally:
            Path(temporary.name).unlink()
    path.parent.chmod(0o750)
    path.chmod(0o640)
    return path.read_text(encoding='ascii')


def create_gateway(settings, token):
    app = Flask(__name__)
    app.config['MAX_CONTENT_LENGTH'] = 128 * 1024

    @app.get('/healthz')
    def health():
        return '', 204

    @app.post('/v1/chat/completions')
    def chat():
        supplied = request.headers.get('Authorization', '').encode()
        if not hmac.compare_digest(supplied, f'Bearer {token}'.encode()):
            return jsonify(error={'message': 'Model gateway authentication failed.'}), 401
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict) or payload.get('model') != MANAGED_DEEPSEEK or payload.get('stream'):
            return jsonify(error={'message': 'Unsupported model request.'}), 400
        messages = payload.get('messages')
        if not isinstance(messages, list) or len(messages) != 2 or any(not isinstance(m, dict) for m in messages):
            return jsonify(error={'message': 'Expected an evidence-only investigation.'}), 400
        system, user = messages
        text = user.get('content')
        if (system.get('role') != 'system' or not isinstance(system.get('content'), str)
                or user.get('role') != 'user' or not isinstance(text, str)):
            return jsonify(error={'message': 'Expected an evidence-only investigation.'}), 400
        marker, separator, prompt = text.partition('\n')
        revision = marker.removeprefix(MANAGED_MODEL_MARKER)
        if not separator or not marker.startswith(MANAGED_MODEL_MARKER) or not re.fullmatch(r'[a-f0-9]{32}', revision):
            return jsonify(error={'message': 'Select the managed model in DevOperator AI settings.'}), 400
        try:
            provider, key = settings.deepseek_credentials(revision)
        except InvestigationUnavailable as error:
            return jsonify(error={'message': str(error)}), 409
        if provider['endpoint'] != DEEPSEEK_URL:
            return jsonify(error={'message': 'Invalid DeepSeek API endpoint.'}), 409
        outgoing = {
            'model': provider['model'], 'stream': False, 'max_tokens': 2048,
            'messages': [{'role': 'system', 'content': system['content']}, {'role': 'user', 'content': prompt}],
        }
        deadline = monotonic() + 30
        try:
            with requests.post(
                DEEPSEEK_URL + '/chat/completions', json=outgoing,
                headers={'Authorization': f'Bearer {key}'}, timeout=(5, 24), allow_redirects=False, stream=True,
            ) as response:
                if response.status_code != 200:
                    status = response.status_code if response.status_code in (400, 401, 402, 403, 404, 429) else 502
                    return jsonify(error={'message': f'DeepSeek returned HTTP {response.status_code}.'}), status
                data = bytearray()
                for chunk in response.iter_content(8192):
                    data.extend(chunk)
                    if len(data) > 128 * 1024 or monotonic() > deadline:
                        raise ValueError('Provider response exceeded its limits')
                document = json.loads(data)
                if not isinstance(document, dict) or not isinstance(document.get('choices'), list):
                    raise ValueError('Invalid provider response')
                return jsonify(document)
        except (requests.RequestException, ValueError, RecursionError):
            return jsonify(error={'message': 'DeepSeek response was unavailable or invalid.'}), 502

    return app


def main():
    registry = PostgresConnectorRegistry(database_url())
    settings = AISettings(registry, os.environ['DEVOPERATOR_CONNECTOR_KEY_FILE'])
    token = _gateway_token(Path('/home/devoperator/model-gateway/token'))
    serve(create_gateway(settings, token), host='0.0.0.0', port=8090, max_request_body_size=128 * 1024)


if __name__ == '__main__':
    main()
