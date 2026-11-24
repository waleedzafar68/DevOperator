"""Register the internal model gateway alongside any existing Holmes model aliases."""

import os
from pathlib import Path
from tempfile import NamedTemporaryFile

import yaml


source = Path(os.environ['MODEL_LIST_FILE_LOCATION'])
models = yaml.safe_load(source.read_text(encoding='utf-8')) if source.exists() else {}
if models is None:
    models = {}
token = Path('/run/devoperator-gateway/token').read_text(encoding='ascii')
for provider in ('deepseek', 'openai', 'claude', 'bedrock', 'litellm', 'custom'):
    alias = f'devoperator-{provider}'
    models[alias] = {
        'model': f'openai/{alias}',
        'api_base': 'http://model-gateway:8090/v1',
        'api_key': token,
        'max_tokens': 2048,
        'custom_args': {'max_context_size': 128000},
    }
with NamedTemporaryFile(mode='w', prefix='devoperator-holmes-models-', delete=False) as config:
    yaml.safe_dump(models, config, sort_keys=False)
os.environ['MODEL_LIST_FILE_LOCATION'] = config.name
os.execvp('python', ['python', '-u', 'server.py'])
