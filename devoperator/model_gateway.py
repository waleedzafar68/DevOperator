"""Private evidence-only relay for managed AI providers."""

import hmac
import json
import os
import re
import secrets
from pathlib import Path
from tempfile import NamedTemporaryFile
from time import monotonic, time
from urllib.parse import quote, urlsplit

import requests
from urllib3 import HTTPSConnectionPool
from urllib3.exceptions import HTTPError
from flask import Flask, jsonify, request
from waitress import serve

from .public_endpoint import public_address
from .ai_settings import AISettings, compatible_endpoint
from .connectors import PostgresConnectorRegistry, database_url
from .investigation import MANAGED_MODELS, MANAGED_MODEL_MARKER, InvestigationUnavailable


MAX_BODY = 128 * 1024


def _request_provider(provider, endpoint, path, payload, headers, seconds):
    deadline = monotonic() + seconds
    method = 'GET' if payload is None else 'POST'
    if provider in ('litellm', 'custom'):
        # Pin the validated DNS result while retaining certificate and hostname verification.
        target = urlsplit(compatible_endpoint(endpoint))
        port = target.port or 443
        address = public_address(target.hostname, port)
        remaining = max(0.1, deadline - monotonic())
        with HTTPSConnectionPool(
            address, port, assert_hostname=target.hostname, server_hostname=target.hostname,
            cert_reqs='CERT_REQUIRED',
        ) as pool:
            response = pool.request(
                method, target.path + path, body=json.dumps(payload).encode(),
                headers={**headers, 'Host': target.netloc, 'Content-Type': 'application/json'},
                timeout=remaining, retries=False, redirect=False, preload_content=False,
            )
            try:
                return _read_response(response.status, response.stream(8192), deadline)
            finally:
                response.close()
    with requests.request(
        method, endpoint + path, json=payload, headers=headers, timeout=(min(5, seconds), seconds),
        allow_redirects=False, stream=True,
    ) as response:
        return _read_response(response.status_code, response.iter_content(8192), deadline)


def _read_response(status, chunks, deadline):
    if status != 200:
        raise InvestigationUnavailable(f'Provider returned HTTP {status}.')
    data = bytearray()
    for chunk in chunks:
        data.extend(chunk)
        if len(data) > MAX_BODY or monotonic() > deadline:
            raise ValueError('Provider response exceeded its limits.')
    document = json.loads(data)
    if not isinstance(document, dict):
        raise ValueError('Invalid provider response.')
    return document


def provider_completion(provider, config, key, messages, *, max_tokens=4096, seconds=30):
    headers = {'Authorization': f'Bearer {key}'}
    model = config['model']
    endpoint = config['endpoint']
    if provider == 'cursor':
        document = _request_provider(provider, endpoint, '/v1/models', None, headers, seconds)
        if not isinstance(document.get('items') if 'items' in document else document.get('models'), list):
            raise ValueError('Invalid Cursor model list.')
        return None
    system, user = (message['content'] for message in messages)
    if provider == 'claude':
        headers = {'x-api-key': key, 'anthropic-version': '2023-06-01'}
        if config['workspace']:
            headers['anthropic-workspace-id'] = config['workspace']
        payload = {'model': model, 'system': system, 'messages': [messages[1]], 'max_tokens': max_tokens}
        document = _request_provider(provider, endpoint, '/messages', payload, headers, seconds)
        stop = document.get('stop_reason')
        content = ''.join(part['text'] for part in document['content'] if part.get('type') == 'text')
    elif provider == 'bedrock':
        payload = {
            'system': [{'text': system}], 'messages': [{'role': 'user', 'content': [{'text': user}]}],
            'inferenceConfig': {'maxTokens': max_tokens},
        }
        path = f"/model/{quote(model, safe='')}/converse"
        document = _request_provider(provider, endpoint, path, payload, headers, seconds)
        stop = document.get('stopReason')
        content = ''.join(part.get('text', '') for part in document['output']['message']['content'])
    else:
        budget = 'max_completion_tokens' if provider == 'openai' else 'max_tokens'
        payload = {'model': model, 'messages': messages, 'stream': False, budget: max_tokens}
        if provider == 'deepseek':
            payload['thinking'] = {'type': 'disabled'}
        document = _request_provider(provider, endpoint, '/chat/completions', payload, headers, seconds)
        stop = document['choices'][0].get('finish_reason')
        content = document['choices'][0]['message']['content']
    if stop is not None and stop not in ('stop', 'end_turn', 'stop_sequence'):
        raise InvestigationUnavailable('The provider stopped before completing the report.')
    if not isinstance(content, str) or not content.strip():
        raise ValueError('Provider returned no text.')
    return content.replace(key, '[redacted]')


def test_provider(settings, provider):
    revision = settings.load()['connections'][provider]['revision']
    config, key = settings.provider_credentials(provider, revision)
    try:
        provider_completion(provider, config, key, [
            {'role': 'system', 'content': 'This is a connectivity test.'},
            {'role': 'user', 'content': 'Reply with OK.'},
        ], max_tokens=128, seconds=8)
    except InvestigationUnavailable:
        settings.record_provider_test(provider, revision, verified=False)
        raise
    except (requests.RequestException, HTTPError, OSError, ValueError, KeyError, TypeError, AttributeError,
            IndexError, RecursionError) as error:
        settings.record_provider_test(provider, revision, verified=False)
        raise InvestigationUnavailable('The provider could not be reached or returned an invalid response.') from error
    settings.record_provider_test(provider, revision, verified=True)
    return config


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
    app.config['MAX_CONTENT_LENGTH'] = MAX_BODY

    @app.get('/healthz')
    def health():
        return '', 204

    @app.post('/v1/chat/completions')
    def chat():
        supplied = request.headers.get('Authorization', '').encode()
        if not hmac.compare_digest(supplied, f'Bearer {token}'.encode()):
            return jsonify(error={'message': 'Model gateway authentication failed.'}), 401
        payload = request.get_json(silent=True)
        model = payload.get('model') if isinstance(payload, dict) else None
        if not isinstance(model, str) or model not in MANAGED_MODELS or payload.get('stream'):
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
        provider = MANAGED_MODELS[model]
        try:
            config, key = settings.provider_credentials(provider, revision)
        except InvestigationUnavailable as error:
            return jsonify(error={'message': str(error)}), 409
        try:
            planning = prompt.startswith('Prepare investigation brief v1\n')
            budget = {'max_tokens': 4096, 'seconds': 60} if planning else {}
            system_text = system['content']
            if planning:
                system_text += ('\nFor this planning request, return exactly one JSON object. '
                                'Use the requested schema and evidence IDs. '
                                'Omit Markdown, introductory text and closing commentary.')
            content = provider_completion(provider, config, key, [
                {'role': 'system', 'content': system_text}, {'role': 'user', 'content': prompt},
            ], **budget)
            return jsonify(id=f'chatcmpl-{secrets.token_hex(12)}', object='chat.completion', model=model,
                           created=int(time()),
                           choices=[{'index': 0, 'message': {'role': 'assistant', 'content': content},
                                     'finish_reason': 'stop'}])
        except InvestigationUnavailable as error:
            return jsonify(error={'message': str(error)}), 502
        except (requests.RequestException, HTTPError, OSError, ValueError, KeyError, TypeError, AttributeError,
                IndexError, RecursionError):
            return jsonify(error={'message': 'Provider response was unavailable or invalid.'}), 502

    return app


def main():
    registry = PostgresConnectorRegistry(database_url())
    settings = AISettings(registry, os.environ['DEVOPERATOR_CONNECTOR_KEY_FILE'])
    token = _gateway_token(Path('/home/devoperator/model-gateway/token'))
    serve(create_gateway(settings, token), host='0.0.0.0', port=8090, max_request_body_size=128 * 1024)


if __name__ == '__main__':
    main()
