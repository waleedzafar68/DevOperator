"""Build a directed service map from scoped, redacted observations."""

import json
import re
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import datetime, timezone
from functools import lru_cache
from http.client import HTTPException, HTTPSConnection
from time import monotonic
from urllib.parse import urlsplit

from urllib3 import HTTPSConnectionPool
from urllib3.exceptions import HTTPError

from .public_endpoint import public_address
from .docker import LOG_TIMESTAMP
from .topology import layout, render_svg


SERVICE_NAME = re.compile(r'[a-zA-Z0-9][a-zA-Z0-9_-]{0,62}')
ENDPOINT_KEY = re.compile(r'[A-Z][A-Z0-9_]{1,48}_(?:URL|HOST|ENDPOINT|ADDR)')
ENVIRONMENT_KEY = re.compile(r'(?=[A-Za-z0-9_]*_)[A-Za-z][A-Za-z0-9_]{0,94}')
MAX_DISCOVERY_SIGNALS = 512
ENDPOINT_HINT = re.compile(
    r'\b(?P<key>[A-Z][A-Z0-9_]{1,48}_(?:URL|HOST|ENDPOINT|ADDR))\b'
    r'|https?://(?P<host>[a-zA-Z][a-zA-Z0-9.-]{1,61}\.[a-zA-Z]{2,16})(?=[:/\s"\x27?#]|$)'
)
MAX_EDGES = 50
SHOPIFY_STATUS_HOST = 'www.shopifystatus.com'
SHOPIFY_API_COMPONENT = '3yw249mdwsnm'
STATUS_VALUES = {'operational', 'degraded_performance', 'partial_outage', 'major_outage', 'under_maintenance'}


# Provider names are hints for operator review. A configured endpoint alone does not establish a call.
PROVIDER_HINTS = {
    'shopify', 'plaid', 'stripe', 'sendgrid', 'twilio', 'sentry', 'datadog', 'auth0', 'okta',
    'openai', 'anthropic', 'slack', 'github', 'gitlab', 'salesforce', 'hubspot', 'paypal',
}
LOCAL_NAMES = {'localhost', 'db', 'database', 'postgres', 'postgresql', 'redis', 'backend', 'frontend',
               'worker', 'internal', 'local', 'app', 'api', 'server', 'web', 'cache', 'queue'}


def external_suggestions(candidates, services, entries, links, approved=()):
    catalog = {entry['provider'] for entry in entries}
    stack = {name.lower() for name in services}
    internal = stack | LOCAL_NAMES
    known = (catalog | PROVIDER_HINTS | {name.lower() for name in approved}) - internal
    reviewed = {(row['caller'], row['signal']) for row in links}
    hosts = {}
    for item in candidates:
        if item['kind'] != 'hostname':
            continue
        host = item['signal'].lower()
        labels = host.split('.')
        if (len(labels) < 2 or host.endswith(('.local', '.internal', '.localhost', '.svc', '.test', '.invalid'))
                or any(label in {'internal', 'intranet', 'localhost'} for label in labels)
                or host in internal):
            continue
        # Keep unknown domains distinct, including tenants on shared hosting domains.
        provider = next((name for name in known if host == name + '.com' or host.endswith('.' + name + '.com')), None)
        if host == 'myshopify.com' or host.endswith('.myshopify.com'):
            provider = 'shopify'
        if provider or labels[0] not in stack or labels[0] in {'api', 'web'}:
            hosts[host] = provider or host
    groups = {}
    for item in candidates:
        caller, signal = item['caller'], item['signal']
        if (caller, signal) in reviewed:
            continue
        value = signal.lower()
        if item.get('scope') == 'internal':
            continue
        if item.get('peer'):
            provider = item['peer']
        elif item['kind'] == 'hostname':
            provider = hosts.get(value)
        elif item['kind'] == 'peer alias':
            # Unregistered application aliases may refer to another internal service.
            provider = value if value in known else hosts.get(value)
        else:
            # Require a recognized vendor or an endpoint hostname to corroborate a config key.
            prefix = value.split('_', 1)[0]
            matches = [name for name in known if value.startswith(name.replace('-', '_') + '_')]
            provider = max(matches, key=len, default=None)
            if not provider and prefix not in internal:
                matches = {vendor for host, vendor in hosts.items() if prefix in host.split('.')}
                provider = next(iter(matches)) if len(matches) == 1 else None
        if not provider or provider in internal:
            continue
        group = groups.setdefault(provider, {'id': item['id'], 'provider': provider, 'match': provider if provider in catalog else '',
                                             'observations': [], 'name': provider.replace('.', '-')[:63],
                                             'status_url': f'https://{SHOPIFY_STATUS_HOST}/' if provider == 'shopify' else ''})
        if not any((obs['caller'], obs['signal']) == (caller, signal) for obs in group['observations']):
            group['observations'].append(item)
    return list(groups.values())


def inferred_connections(signals, brief, services, entries=(), approved=()):
    """Attach each proposed target to a collected signal and its actual calling service."""
    stack = {name.lower(): name for name in services}
    classified = {item['id']: item for item in (brief or {}).get('dependency_candidates', [])}
    candidates = []
    links = []
    for signal in signals:
        if signal['kind'] == 'application URL mapping':
            if signal.get('peer') in services and signal['peer'] != signal['caller']:
                links.append({**signal, 'provider': signal['peer'], 'scope': 'internal',
                              'relationship': 'API request', 'inferred': True})
            continue
        item = classified.get(signal['id'], signal)
        key = item['signal'].lower()
        is_key = item['kind'] in ('environment key', 'container environment key')
        prefix = key.split('_', 1)[0]
        local = next((stack[name] for name in sorted(stack, key=len, reverse=True)
                      if key == name or is_key and key.startswith(name.replace('-', '_') + '_')), None)
        if not local and is_key and key in ('database_url', 'db_host', 'database_host') and not item.get('scope'):
            databases = [stack[name] for name in ('db', 'database', 'postgres', 'postgresql', 'mysql', 'mariadb')
                         if name in stack]
            local = databases[0] if len(databases) == 1 else None
        if item.get('scope') == 'internal':
            local = stack.get(item.get('peer'), local)
        if local:
            if local != item['caller']:
                links.append({**item, 'provider': local, 'scope': 'internal', 'inferred': True})
            continue
        if item.get('scope') == 'internal':
            continue
        if is_key and prefix in ('smtp', 'smtps'):
            if item.get('scope') != 'external' or item.get('peer') == 'smtp' or not item.get('vendor_evidence'):
                item = {**item, 'peer': 'smtp', 'scope': 'unresolved'}
        candidates.append(item)
    for group in external_suggestions(candidates, services, entries, [], approved):
        for item in group['observations']:
            links.append({**item, 'provider': group['provider'], 'scope': item.get('scope', 'external'),
                          'inferred': True})
    return links


def planner_signals(signals):
    # Share the request budget across services so a noisy container cannot crowd out its peers.
    by_caller = {}
    for item in signals:
        by_caller.setdefault(item['caller'], []).append(item)
    return [items[index] for index in range(max(map(len, by_caller.values()), default=0))
            for items in by_caller.values() if index < len(items)][:192]


def catalog_url(value):
    value = value.strip()
    if not value:
        return ''
    parsed = urlsplit(value)
    if (len(value) > 500 or parsed.scheme != 'https' or not parsed.hostname or parsed.username is not None
            or parsed.password is not None or parsed.query or parsed.fragment or chr(92) in value
            or any(c.isspace() or ord(c) < 32 for c in value)):
        raise ValueError('Use an HTTPS status page without credentials, query parameters or a fragment.')
    return value


def _timestamp(value):
    try:
        parsed = datetime.fromisoformat(value)
        return parsed.astimezone(timezone.utc) if parsed.utcoffset() is not None else None
    except (TypeError, ValueError, OverflowError):
        return None


def shopify_status(peer):
    result = {'peer': peer, 'provider': 'Shopify', 'component': 'API & Mobile',
              'source': f'https://{SHOPIFY_STATUS_HOST}/', 'evidence_id': 'provider-status-shopify',
              'component_status': 'unavailable'}
    deadline = monotonic() + 6
    try:
        with closing(HTTPSConnection(SHOPIFY_STATUS_HOST, timeout=3)) as connection:
            connection.request('GET', '/api/v2/summary.json', headers={'Accept': 'application/json'})
            response = connection.getresponse()
            if response.status != 200:
                raise ValueError
            body = bytearray()
            while monotonic() < deadline:
                chunk = response.read1(8192)
                if not chunk:
                    break
                body.extend(chunk)
                if len(body) > 131072:
                    raise ValueError
            else:
                raise TimeoutError
        payload = json.loads(body)
        component = next(item for item in payload['components'] if item['id'] == SHOPIFY_API_COMPONENT)
        if component['status'] in STATUS_VALUES:
            result['component_status'] = component['status']
            updated = _timestamp(component.get('updated_at'))
            if updated:
                result['provider_updated_at'] = updated.isoformat()
    except (OSError, HTTPException, ValueError, AttributeError, KeyError, TypeError, StopIteration, RecursionError):
        pass
    result['checked_at'] = datetime.now(timezone.utc).isoformat(timespec='seconds')
    return result


GMAIL_PRODUCT = 'prPt2Yra2CbGsbEm9cpC'
GMAIL_PAGE = f'https://www.google.com/appsstatus/dashboard/products/{GMAIL_PRODUCT}/history'


def gmail_indicator(document):
    if not isinstance(document, list):
        raise ValueError('Invalid Google Workspace incident feed')
    severity = ['operational', 'service_information', 'degraded_performance', 'major_outage']
    rank = 0
    for incident in document:
        if incident.get('end'):
            continue
        products = incident['affected_products']
        if not isinstance(products, list) or not products:
            raise ValueError('Missing Google Workspace product identifiers')
        if any(product['id'] == GMAIL_PRODUCT for product in products):
            rank = max(rank, {'SERVICE_INFORMATION': 1, 'SERVICE_DISRUPTION': 2,
                              'SERVICE_OUTAGE': 3}[incident['status_impact']])
    return severity[rank]


def read_status_indicator(url):
    target = urlsplit(catalog_url(url))
    if target.port not in (443, None):
        raise ValueError('Unsupported status port')
    address = public_address(target.hostname, 443)
    path = target.path.rstrip('/')
    gmail = url.rstrip('/') == GMAIL_PAGE
    if gmail:
        path = '/appsstatus/dashboard/incidents.json'
    elif not path.endswith('.json'):
        path += '/api/v2/status.json'
    with HTTPSConnectionPool(address, 443, assert_hostname=target.hostname,
                             server_hostname=target.hostname, cert_reqs='CERT_REQUIRED') as pool:
        with closing(pool.request('GET', path, headers={'Host': target.hostname, 'Accept': 'application/json'},
                                  retries=False, redirect=False, timeout=3, preload_content=False)) as response:
            if response.status != 200:
                raise ValueError('Status feed unavailable')
            body = bytearray()
            deadline = monotonic() + 6
            for chunk in response.stream(8192, decode_content=False):
                body.extend(chunk)
                if len(body) > (1048576 if gmail else 131072) or monotonic() > deadline:
                    raise ValueError('Status response exceeded limits')
    document = json.loads(body)
    if gmail:
        return gmail_indicator(document)
    indicator = document['status']['indicator']
    return {'none': 'operational', 'minor': 'degraded_performance', 'major': 'partial_outage',
            'critical': 'major_outage', 'maintenance': 'under_maintenance'}[indicator]


def flow_provider_status(targets, legacy_peer):
    targets = dict(targets)
    if legacy_peer:
        targets.setdefault(legacy_peer, 'https://www.shopifystatus.com/')

    def check(item):
        peer, url = item
        if url and url.rstrip('/') in ('https://www.shopifystatus.com', 'https://shopifystatus.com'):
            row = shopify_status(peer)
            if row['component_status'] != 'unavailable':
                if peer != legacy_peer or peer != 'shopify' and 'shopify' in targets:
                    row['evidence_id'] = 'provider-status-' + peer
                return row
        status = 'unavailable'
        if url:
            try:
                status = read_status_indicator(url)
            except (HTTPError, OSError, ValueError, TypeError, AttributeError, KeyError, RecursionError):
                pass
        return dict(peer=peer, provider='Google Workspace' if url == GMAIL_PAGE else peer,
                    component='Gmail' if url == GMAIL_PAGE else 'Overall status', source=url,
                    evidence_id='provider-status-' + peer, component_status=status,
                    checked_at=datetime.now(timezone.utc).isoformat(timespec='seconds'))

    with ThreadPoolExecutor(max_workers=6) as pool:
        return list(pool.map(check, sorted(targets.items())))


def service_dependencies(context, logs, approved_peers, *, discover=False, flow_services=()):
    services = {row['name']: row['service'] for row in context['containers'] if row.get('service') and row.get('name')}
    internal = set(services.values()) | set(flow_services)
    external = set(approved_peers) - internal
    allowed = internal | external
    linked = {(link['caller'], alias): link['provider'] for link in context.get('catalog_connections', [])
              for alias in (link['signal'], link['provider'])}
    edges = {}
    signals = {}
    limited = False
    for log in logs:
        caller = services.get(log['container'])
        start, end = _timestamp(log.get('since')), _timestamp(log.get('until'))
        if not caller or log['status'] != 'collected' or not start or not end:
            continue
        if discover:
            for key, target in log.get('url_targets', {}).items():
                source = caller
                if key.startswith(('VITE_', 'NEXT_PUBLIC_', 'REACT_APP_')):
                    clients = [s for s in internal if s.lower() in ('frontend', 'web', 'client', 'ui')]
                    if caller not in clients:
                        if len(clients) != 1:
                            continue
                        source = clients[0]
                if source != target and target in internal and ENVIRONMENT_KEY.fullmatch(key):
                    label = f'{key} on {caller}'
                    signals[source, 'application URL mapping', label] = dict(
                        id=f'signal-{len(signals)+1}', caller=source, kind='application URL mapping',
                        signal=label, peer=target, scope='internal', evidence_id=log['evidence_id'], line=None)
            for key in log.get('environment_keys', []):
                if len(signals) < MAX_DISCOVERY_SIGNALS and ENVIRONMENT_KEY.fullmatch(key):
                    signals.setdefault((caller, 'container environment key', key), {
                        'id': f'signal-{len(signals) + 1}', 'caller': caller, 'kind': 'container environment key',
                        'signal': key, 'evidence_id': log['evidence_id'], 'line': None,
                    })
        for index, line in enumerate(log['lines'], 1):
            stamp = LOG_TIMESTAMP.match(line)
            observed = _timestamp(stamp[0].strip()) if stamp else None
            if observed is None or not start <= observed <= end:
                continue
            body = line[stamp.end():]
            try:
                event = json.loads(body)
            except (ValueError, RecursionError):
                event = {}
            if not isinstance(event, dict):
                event = {}
            event_type = event.get('event')
            peer, outcome = event.get('peer_service'), event.get('outcome')
            env_key = event.get('env_key')
            candidates = []
            if (discover and event_type == 'dependency_call' and isinstance(peer, str)
                    and SERVICE_NAME.fullmatch(peer) and peer != caller and outcome in ('success', 'failure')):
                candidates.append(('peer alias', peer))
            elif discover and event_type == 'dependency_config' and isinstance(env_key, str) and ENVIRONMENT_KEY.fullmatch(env_key):
                candidates.append(('environment key', env_key))
            elif discover and len(signals) < MAX_DISCOVERY_SIGNALS:
                candidates.extend(('environment key', item['key']) if item['key'] else ('hostname', item['host'].lower())
                                  for item in ENDPOINT_HINT.finditer(body))
            for kind, value in candidates[:MAX_DISCOVERY_SIGNALS - len(signals)]:
                signals.setdefault((caller, kind, value), {
                    'id': f'signal-{len(signals) + 1}', 'caller': caller, 'kind': kind, 'signal': value,
                    'evidence_id': log['evidence_id'], 'line': index,
                })
            if event_type != 'dependency_call':
                continue
            if not isinstance(peer, str) or peer == caller or (peer not in allowed and (caller, peer) not in linked):
                continue
            if outcome not in ('success', 'failure'):
                continue
            peer = linked.get((caller, peer), peer)
            key = (caller, peer, log['evidence_id'])
            if key not in edges:
                if len(edges) >= MAX_EDGES:
                    limited = True
                    continue
                edges[key] = {'caller': caller, 'peer': peer, 'external': peer not in internal,
                              'evidence_id': log['evidence_id'], 'calls': 0, 'failures': 0}
            edge = edges[key]
            edge['calls'] += 1
            sample_time = observed.isoformat()
            if not edge['failures'] or outcome == 'failure':
                if outcome == 'failure' and not edge['failures'] or sample_time >= edge.get('observed_at', ''):
                    edge.update(line=index, observed_at=sample_time)
            edge['failures'] += int(outcome == 'failure')
    return {'services': sorted(set(services.values())), 'edges': [edges[key] for key in sorted(edges)], 'limited': limited,
            'signals': list(signals.values())}


def dependency_map(connections, observations=(), services=(), inferred=()):
    """Lay out one node per service/provider and one directed edge per connection."""
    pairs = {}
    for link in connections or ():
        if link.get('provider'):
            pair = (link['caller'], link['provider'], True)
            pairs.setdefault(pair, {'signals': [], 'samples': []})['signals'].append(link)
    reviewed = {(link['caller'], link['signal']) for link in connections or ()}
    for link in inferred or ():
        if (link['caller'], link['signal']) in reviewed:
            continue
        pair = (link['caller'], link['provider'], link['scope'] != 'internal')
        pairs.setdefault(pair, {'signals': [], 'samples': []})['signals'].append(link)
    for edge in observations or ():
        pair = (edge['caller'], edge['peer'], edge['external'])
        pairs.setdefault(pair, {'signals': [], 'samples': []})['samples'].append(edge)
    services = sorted(set(services) | {caller for caller, _, _ in pairs} | {peer for _, peer, external in pairs if not external})
    if not services:
        return None
    providers = sorted({peer for _, peer, external in pairs if external})
    edges = []
    for (caller, peer, external), detail in sorted(pairs.items()):
        failures = sum(sample['failures'] for sample in detail['samples'])
        calls = sum(sample['calls'] for sample in detail['samples'])
        state = 'failed' if failures else 'observed' if calls else 'configured'
        if not calls and all(link.get('inferred') for link in detail['signals']):
            state = 'inferred'
        edges.append(dict(caller=caller, peer=peer, external=external, state=state,
                          calls=calls, failures=failures, **detail))
    unresolved = {link['provider'] for link in inferred or () if link['scope'] == 'unresolved'
                  and (link['caller'], link['signal']) not in reviewed}
    return layout(dict(services=services, providers=providers, unresolved=sorted(unresolved), edges=edges))


def with_service_links(graph, links, services=None, roles=None):
    """Overlay operator-declared internal connections on the saved discovery result."""
    if not links and not roles:
        return graph
    names = set(services if services is not None else (graph or {}).get('services', []))
    pairs = [(caller, peer) for caller, peer in links if {caller, peer} <= names]
    role_keys = names | {'provider:' + name for name in (graph or {}).get('providers', [])}
    scoped_roles = {k: v for k, v in (roles or {}).items() if k in role_keys}
    if not pairs and not scoped_roles:
        return graph
    graph = dict(graph or dependency_map([], services=names))
    graph['service_roles'] = scoped_roles
    if graph.pop('svg', None):
        return _cached_configured_map(json.dumps(graph), tuple(pairs))
    return _configured_map(graph, pairs)


@lru_cache(maxsize=32)
def _cached_configured_map(snapshot, pairs):
    graph = _configured_map(json.loads(snapshot), pairs)
    graph['svg'] = render_svg(graph)
    return graph


def _configured_map(graph, pairs):
    graph['services'] = sorted(set(graph['services']) | {name for pair in pairs for name in pair})
    edges = [dict(edge, signals=list(edge['signals'])) for edge in graph['edges']]
    internal = {(edge['caller'], edge['peer']): edge for edge in edges if not edge['external']}
    for caller, peer in pairs:
        edge = internal.get((caller, peer))
        if edge is None:
            edge = dict(caller=caller, peer=peer, external=False, state='configured',
                        calls=0, failures=0, signals=[], samples=[], label='Service call')
            edges.append(edge)
        elif edge['state'] == 'inferred':
            edge['state'] = 'configured'
        edge['signals'].append(dict(caller=caller, provider=peer, signal='Operator-configured connection'))
    graph['edges'] = edges
    return layout(graph)
