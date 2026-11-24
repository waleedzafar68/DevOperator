import ipaddress
import json
import re
import ssl
from collections.abc import Iterable
from contextlib import closing
from dataclasses import dataclass
from http.client import HTTPException, HTTPSConnection
from time import monotonic
from types import MappingProxyType
from urllib.parse import urlencode, urlsplit


@dataclass(frozen=True)
class ConnectorType:
    key: str
    label: str
    capabilities: tuple[str, ...]
    inventory_label: str


CONNECTOR_TYPES = MappingProxyType({
    'docker_ssh': ConnectorType('docker_ssh', 'Docker on a Linux VM', ('inventory', 'connection_test', 'host_verification'), 'Containers'),
    'airflow': ConnectorType('airflow', 'Apache Airflow 3', ('inventory', 'connection_test'), 'DAGs'),
})


class ProviderUnavailable(Exception):
    pass


_HOST_LABEL = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?')
_AUTHORITY = re.compile(r'(?:\[[0-9a-f:.]+\]|[a-z0-9.-]+)(?::[0-9]{1,5})?', re.IGNORECASE)
_PATH_SEGMENT = re.compile(r'[A-Za-z0-9][A-Za-z0-9._~-]*')
_TOKEN = re.compile(r'[A-Za-z0-9._~+/-]{1,4096}={0,2}')
_MAX_PAGE_BYTES = 512 * 1024
_MAX_DAGS = 250
_PAGE_SIZE = 50
_MAX_PAGES = 10


def _airflow_url(endpoint: str) -> tuple[str, str]:
    if not isinstance(endpoint, str):
        raise ValueError('Enter the Airflow HTTPS base URL.')
    endpoint = endpoint.strip(' ')
    if not endpoint or len(endpoint) > 512 or re.search(r'[\x00-\x20\x7f\\?#]', endpoint):
        raise ValueError('Enter the Airflow HTTPS base URL without a query or fragment.')
    try:
        target = urlsplit(endpoint)
        host, port = target.hostname, target.port
    except ValueError:
        raise ValueError('Enter a valid Airflow HTTPS hostname or IP address and port.') from None
    if target.scheme != 'https' or not host or not _AUTHORITY.fullmatch(target.netloc) or port == 0:
        raise ValueError('Enter the Airflow HTTPS base URL without embedded credentials.')

    try:
        address = ipaddress.ip_address(host)
        if '%' in host:
            raise ValueError
    except ValueError:
        host = host.removesuffix('.')
        if not all(_HOST_LABEL.fullmatch(label) for label in host.split('.')):
            raise ValueError('Enter a valid Airflow hostname or IP address.') from None
    else:
        host = f'[{address}]' if address.version == 6 else str(address)

    path = target.path.removesuffix('/')
    if path and not all(_PATH_SEGMENT.fullmatch(segment) for segment in path.split('/')[1:]):
        raise ValueError('The Airflow base path must contain plain, nonempty path segments.')
    if path.endswith('/api/v2'):
        raise ValueError('Enter the Airflow base URL. DevOperator adds /api/v2/dags.')
    origin = f'https://{host}' + (f':{port}' if port not in (None, 443) else '')
    return origin, path


def validate_airflow_endpoint(endpoint: str, *, allowed_origins: Iterable[str] | None = None) -> str:
    origin, path = _airflow_url(endpoint)
    if allowed_origins is not None:
        approved = set()
        for entry in allowed_origins:
            configured_origin, configured_path = _airflow_url(entry)
            if configured_path:
                raise ValueError('The Airflow origin allowlist accepts HTTPS origins without paths.')
            approved.add(configured_origin)
        if origin not in approved:
            raise ValueError('This Airflow HTTPS origin is not approved for this DevOperator deployment.')
    return origin + path


def validate_airflow_token(token: str) -> str:
    if not isinstance(token, str) or not _TOKEN.fullmatch(token):
        raise ValueError('Enter an Airflow bearer token without spaces or line breaks.')
    return token


def _read_page(response, deadline):
    if response.status in (401, 403):
        raise ProviderUnavailable('Airflow rejected the bearer token or its DAG read permissions.')
    if 300 <= response.status < 400:
        raise ProviderUnavailable('The Airflow endpoint responded with a redirect. Configure its final HTTPS base URL.')
    if response.status == 404:
        raise ProviderUnavailable('The Airflow v2 DAG API was not found. Check the Airflow base URL.')
    if response.status != 200:
        raise ProviderUnavailable(f'The Airflow v2 DAG API returned HTTP {response.status}.')

    data = bytearray()
    while monotonic() < deadline:
        chunk = response.read1(min(65536, _MAX_PAGE_BYTES + 1 - len(data)))
        if not chunk:
            return json.loads(data)
        data.extend(chunk)
        if len(data) > _MAX_PAGE_BYTES:
            raise ProviderUnavailable('The Airflow DAG API response exceeded the connector size limit.')
    raise ProviderUnavailable('The Airflow DAG inventory request timed out.')


def _normalized_dag(row):
    if not isinstance(row, dict):
        raise ValueError
    identity = row.get('dag_id')
    if not isinstance(identity, str) or not identity or len(identity) > 250 or not identity.isprintable():
        raise ValueError
    paused, stale = row.get('is_paused'), row.get('is_stale')
    if type(paused) is not bool or type(stale) is not bool:
        raise ValueError
    name, description, owners = row.get('dag_display_name'), row.get('description'), row.get('owners')
    return {
        'id': identity,
        'name': _display_text(name, 250) or identity,
        'state': 'inactive' if stale else 'paused' if paused else 'active',
        'owners': [text for owner in owners[:20] if (text := _display_text(owner, 128))] if isinstance(owners, list) else [],
        'description': _display_text(description, 1000),
    }


def _display_text(value, limit):
    if not isinstance(value, str):
        return ''
    return ''.join(character if character.isprintable() else ' ' for character in value[:limit]).strip()


def airflow_inventory(endpoint: str, token: str, *, allowed_origins: Iterable[str]) -> list[dict]:
    try:
        target = urlsplit(validate_airflow_endpoint(endpoint, allowed_origins=allowed_origins or ()))
        token = validate_airflow_token(token)
    except ValueError as error:
        raise ProviderUnavailable(str(error)) from None

    headers = {'Accept': 'application/json', 'Authorization': f'Bearer {token}'}
    rows = {}
    deadline = monotonic() + 20
    offset = 0
    try:
        # HTTPSConnection validates TLS and makes no redirects or proxy requests.
        with closing(HTTPSConnection(target.hostname, target.port, timeout=5, context=ssl.create_default_context())) as connection:
            for _ in range(_MAX_PAGES):
                if monotonic() >= deadline:
                    raise ProviderUnavailable('The Airflow DAG inventory request timed out.')
                query = urlencode({
                    'limit': min(_PAGE_SIZE, _MAX_DAGS - offset),
                    'offset': offset, 'order_by': 'dag_id', 'exclude_stale': 'false',
                })
                connection.request('GET', f'{target.path}/api/v2/dags?{query}', headers=headers)
                with closing(connection.getresponse()) as response:
                    page = _read_page(response, deadline)

                if not isinstance(page, dict):
                    raise ValueError
                items, total = page.get('dags'), page.get('total_entries')
                if not isinstance(items, list) or type(total) is not int or total < 0:
                    raise ValueError
                if total > _MAX_DAGS:
                    raise ProviderUnavailable(f'The Airflow token can read more than {_MAX_DAGS} DAGs. Use a narrower read scope.')
                if len(items) > _PAGE_SIZE or offset + len(items) > total or (not items and offset < total):
                    raise ValueError
                for item in items:
                    row = _normalized_dag(item)
                    if row['id'] in rows:
                        raise ProviderUnavailable('The Airflow DAG inventory changed during pagination. Refresh and try again.')
                    rows[row['id']] = row
                offset += len(items)
                if offset == total:
                    return list(rows.values())
    except ssl.SSLError:
        raise ProviderUnavailable('Could not verify the Airflow server TLS certificate.') from None
    except (OSError, HTTPException):
        raise ProviderUnavailable('Could not reach the Airflow HTTPS API. Check the endpoint and network route.') from None
    except (RecursionError, ValueError):
        raise ProviderUnavailable('Airflow returned an invalid DAG inventory response.') from None
    raise ProviderUnavailable('The Airflow DAG inventory exceeded the connector page limit.')
