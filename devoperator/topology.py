"""Flow topology layout and rendering. Only validated names and labels reach the SVG."""
import hashlib
import json
from collections import defaultdict
from functools import lru_cache

from jinja2 import Environment, PackageLoader, select_autoescape


RELATIONS = ('API request', 'SQL connection', 'Cache access', 'Email delivery', 'Webhook',
             'Authentication', 'Object storage', 'Message queue', 'Telemetry', 'Service call')

SERVICE_ROLES = {
    'Frontend': ('frontend', 'web', 'ui', 'client'),
    'Backend': ('backend', 'api', 'server'),
    'Database': ('database', 'postgres', 'postgresql', 'mysql', 'db'),
    'Cache': ('cache', 'redis', 'memcached'),
    'Worker': ('worker', 'consumer', 'scheduler'),
    'Queue': ('queue', 'rabbitmq', 'kafka'),
    'Email': ('smtp', 'mail'),
    'Payments': (),
    'Authentication': (),
    'Storage': (),
    'Service': (),
}


def service_role(name):
    tokens = name.lower().replace('_', '-').split('-')
    return next((role for role, aliases in SERVICE_ROLES.items() if any(t in aliases for t in tokens)), 'Service')


def diagram_signature(services, signals):
    # Container identity and the values of variables are deliberately absent.
    keys = [[s['caller'], s['signal']] for s in signals if s['kind'] == 'container environment key']
    targets = {'url:' + json.dumps([s['caller'], s['signal'], s['peer']]) for s in signals
               if s['kind'] == 'application URL mapping'}
    return sorted({'service:' + name for name in services} | {'env:' + json.dumps(key) for key in keys} | targets)


def diagram_boundary(metadata, workflow):
    values = [metadata['revision'], metadata['team'], workflow['flow_id'], workflow['project'],
              workflow['environment'], sorted(workflow['log_containers']), workflow.get('log_connection'),
              sorted(workflow.get('excluded_projects', []))]
    return hashlib.sha256(json.dumps(values).encode()).hexdigest()


def relation(edge):
    for link in edge.get('signals', []):
        if link.get('relationship') in RELATIONS:
            return link['relationship']
    words = edge['peer'].lower().replace('-', '_').split('_')
    for names, label in [(('postgres', 'postgresql', 'mysql', 'db', 'database'), 'SQL connection'),
                         (('redis', 'memcached'), 'Cache access'), (('smtp', 'sendgrid'), 'Email delivery')]:
        if any(name in words for name in names):
            return label
    return 'Service call' if edge.get('calls') else 'Integration'


def layout(graph):
    """Arrange connected components separately and rank dependencies downstream of their callers."""
    internal = [('service', name) for name in graph['services']]
    external = [('provider', name) for name in graph['providers']]
    adjacency = {node: set() for node in internal + external}
    incoming = defaultdict(set)
    for edge in graph['edges']:
        source = ('service', edge['caller'])
        target = ('provider' if edge['external'] else 'service', edge['peer'])
        adjacency[source].add(target)
        incoming[target].add(source)
    positions = {}
    top, widest = 35, 0
    for root in sorted(adjacency, key=lambda n: (bool(incoming[n]), n)):
        if root in positions:
            continue
        component, stack = set(), [root]
        while stack:
            node = stack.pop()
            if node not in component:
                component.add(node)
                stack.extend((adjacency[node] | incoming[node]) - component)
        # Rank using a topological traversal. Break a cycle for layout only; keep every arrow.
        remaining = {n: len(incoming[n]) for n in component}
        ranks = dict.fromkeys(component, 0)
        while remaining:
            ready = sorted(n for n, count in remaining.items() if count == 0)
            if not ready:
                ready = [min(remaining, key=lambda n: (remaining[n], n))]
            for node in ready:
                del remaining[node]
                for child in adjacency[node]:
                    if child in remaining:
                        ranks[child] = max(ranks[child], ranks[node] + 1)
                        remaining[child] -= 1
        columns = defaultdict(list)
        for node in sorted(component):
            columns[ranks[node]].append(node)
        count = max(map(len, columns.values()))
        for col, nodes in columns.items():
            for i, node in enumerate(nodes):
                positions[node] = (24 + 322 * col, top + 76 * i + (count - len(nodes)) * 38)
        widest = max(widest, max(columns))
        top += 76 * count + 20
    graph['nodes'] = [dict(kind=kind, name=name, x=x, y=y,
                           caption=('No connection identified' if not (adjacency[(kind, name)] or incoming[(kind, name)]) else
                                    'Internal service' if kind == 'service' else
                                    'Provider unknown' if name in graph['unresolved'] else 'External provider'))
                      for (kind, name), (x, y) in positions.items()]
    graph.update(width=max(520, widest * 322 + 226), height=top + 6)
    for edge in graph['edges']:
        x, y = positions[('service', edge['caller'])]
        tx, ty = positions[('provider' if edge['external'] else 'service', edge['peer'])]
        x, y, ty = x + 174, y + 24, ty + 24
        edge['label'] = edge.get('label') or relation(edge)
        if tx > x:
            bend = x + 24
            edge.update(path=f'M{x} {y} H{bend} V{ty} H{tx-4}', lx=(bend+tx)//2, ly=ty-7)
        else:
            lane = min(y, ty) - 38
            edge.update(path=f'M{x} {y} H{x+15} V{lane} H{tx-14} V{ty} H{tx-4}',
                        lx=(x+tx)//2, ly=lane-4)
    for node in graph['nodes']:
        node['role'] = (graph.get('service_roles', {}).get(node['name']) or service_role(node['name'])
                        if node['kind'] == 'service' else graph.get('service_roles', {}).get('provider:' + node['name'], 'Provider'))
    graph['layout_version'] = 3
    return graph


@lru_cache(maxsize=1)
def svg_template():
    return Environment(loader=PackageLoader('devoperator'), autoescape=select_autoescape()).get_template('dependency_svg.html')


def render_svg(graph):
    return svg_template().render(topology=graph)


@lru_cache(maxsize=32)
def _upgrade_svg(serialized):
    return render_svg(layout(json.loads(serialized)))


def saved_svg(graph):
    if graph.get('layout_version') == 3:
        return graph['svg']
    geometry = {k: graph[k] for k in ('services', 'providers', 'unresolved', 'edges')}
    return _upgrade_svg(json.dumps(geometry))
