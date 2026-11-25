import re

from markdown_it import MarkdownIt
from markupsafe import Markup


# Findings come from an external model. Only the parser may create markup.
_renderer = MarkdownIt("commonmark", {"html": False}).enable("table").disable("image")


def findings_html(text):
    return Markup(_renderer.render(text or ""))


def incident_report(summary, context):
    """Persist report fields separately from short-lived source evidence."""
    context = context or {}
    sources = {context.get('evidence_id'), *(log['evidence_id'] for log in context.get('logs', [])
                                            if log['status'] == 'collected')}
    statuses = context.get('provider_status', [])
    sources.update(status['evidence_id'] for status in statuses if status['component_status'] != 'unavailable')
    sections = {}
    section = ''
    for line in summary.splitlines():
        heading = re.fullmatch(r'#{1,6}\s+(.+?)\s*', line)
        if heading:
            section = heading[1].strip().casefold()
        elif section:
            sections.setdefault(section, []).append(line)

    def cited(name):
        text = '\n'.join(sections.get(name, [])).strip()
        references = set(re.findall(r'\[([\w-]+)\]', text))
        if not references or not references <= sources:
            return ''
        for status in statuses:
            if status['evidence_id'] not in references:
                continue
            if not any(edge['peer'] == status['peer'] and edge['external'] and edge['failures']
                       and edge['evidence_id'] in references for edge in graph.get('edges', [])):
                return ''
        return text

    graph = context.get('dependencies', {})
    failed = {}
    for edge in graph.get('edges', []):
        if edge['failures']:
            failed.setdefault(edge['caller'], edge)
    confirmed = {service: dict(service=service, path=[service, edge['peer']], evidence_id=edge['evidence_id'],
                               reason='Failed call observed') for service, edge in failed.items()}
    stopped = set()
    for row in context.get('containers', []):
        service = row.get('service')
        state = row.get('state')
        if service and (state in ('exited', 'dead') or row.get('health') == 'unhealthy'):
            confirmed[service] = dict(service=service, path=[service], evidence_id=context['evidence_id'],
                                      reason='Container ' + (state if state in ('exited', 'dead') else 'unhealthy'))
            if state in ('exited', 'dead'):
                stopped.add(service)
    verified_links = {tuple(pair) for pair in context.get('service_links', [])}
    verified_links.update((edge['caller'], edge['peer']) for edge in graph.get('edges', []))
    verified_links.update(tuple(pair) for pair in context.get('observed_graph_links', []))
    links = verified_links | {tuple(pair) for pair in context.get('graph_links', [])}
    links.update((edge['caller'], edge['provider']) for edge in graph.get('inferred', []))
    links.update((edge['caller'], edge['provider']) for edge in context.get('catalog_connections', []))
    paths = {service: (row['path'], row['evidence_id']) for service, row in confirmed.items()}
    for row in statuses:
        if row['component_status'] in ('partial_outage', 'major_outage', 'degraded_performance'):
            paths[row['peer']] = ([row['peer']], row['evidence_id'])
    possible = {}
    # Traverse callers from each failure, retaining one shortest path and bounding cycles.
    frontier = sorted(paths, key=lambda service: service not in stopped)
    while frontier:
        following = []
        for peer in frontier:
            path, evidence = paths[peer]
            for caller, target in sorted(links):
                if target != peer or caller in paths:
                    continue
                chain = [caller, *path]
                paths[caller] = (chain, evidence)
                record = dict(service=caller, path=chain, evidence_id=evidence)
                if peer in stopped:
                    confirmed[caller] = dict(**record, reason='Mapped dependency container exited')
                else:
                    possible[caller] = dict(**record, reason='Depends on affected service')
                following.append(caller)
        frontier = following
    impacted = {'confirmed': [confirmed[key] for key in sorted(confirmed)],
                'possible': [possible[key] for key in sorted(possible)]}
    issue = cited('issue')
    if not issue and failed:
        edge = next(iter(failed.values()))
        issue = f"Observed a failed call from {edge['caller']} to {edge['peer']} [{edge['evidence_id']}]."
    if not issue:
        abnormal = next((row for row in context.get('containers', []) if row.get('service') and
                         (row['state'] in ('exited', 'dead') or row['health'] == 'unhealthy')), None)
        if abnormal:
            status = abnormal['state'] if abnormal['state'] in ('exited', 'dead') else 'unhealthy'
            issue = f"Docker inventory observed {abnormal['service']} as {status} [{context['evidence_id']}]."
    cause = cited('potential cause')
    uncertainty = '\n'.join(sections.get('potential cause', [])).strip()
    if not cause and len(uncertainty) <= 260 and uncertainty.startswith('Unknown.'):
        cause = uncertainty
    remediation = '\n'.join(sections.get('remediation suggestions', [])).strip()
    return {
        'issue': issue or 'No cited issue summary is available. Review the findings and source evidence.',
        'cause': cause or 'Unknown. The collected evidence does not establish a cause.',
        'remediation': remediation or 'Review the evidence. Verify recovery with a service-level check.',
        'structured_findings': bool(cited('issue') or cause or remediation),
        'impact': impacted,
        'provider_status': statuses,
        'priority': 'Unassigned',
    }


def cause_bullets(report):
    cause = report['cause']
    statuses = report.get('provider_status', [])
    # Older runs may include the entire provider roll call in a single bracket.
    if statuses:
        cause = re.sub(r'\[(?:provider-status-[\w-]+\s*,\s*)+provider-status-[\w-]+\]', '(see External provider status)', cause)
    bullets = []
    for line in cause.splitlines():
        line = re.sub(r'^\s*(?:[-*•]|\d+[.)])\s+', '', line).strip()
        for sentence in re.split(r'(?<=[.!?])\s+(?=[A-Z])', line):
            if sentence.startswith('Provider snapshots all showed operational') and '(see External provider status)' in sentence:
                continue
            if sentence:
                bullets.append('- ' + sentence)
    return '\n'.join(bullets)


def incident_report_sections(report):
    impacts = []
    for key, label in [('confirmed', 'Verified'), ('possible', 'Potential')]:
        for item in report['impact'].get(key, []):
            path = item.get('path') or [item['service'], item.get('peer', '')]
            impacts.append([label, ' → '.join(filter(None, path)), item.get('reason', 'Failed call observed'
                           if key == 'confirmed' else 'Dependent service'), item.get('evidence_id', '')])
    def table(headers, rows):
        return '\n'.join('| ' + ' | '.join(str(value).replace('|', '\\|').replace('\n', ' ')
                                            for value in row) + ' |' for row in
                         [headers, ['---'] * len(headers), *rows])
    sections = [('Issue', report['issue']), ('Impacted Services',
                table(['Impact', 'Dependency path', 'Observation', 'Evidence'], impacts) if impacts else
                'No service impact established by the collected evidence.'), ('Potential Cause', cause_bullets(report))]
    statuses = report.get('provider_status', [])
    if statuses:
        rows = [[row['peer'], row['component_status'].replace('_', ' ').capitalize(),
                 row.get('source') or 'No page configured', row['checked_at']] for row in statuses]
        sections.append(('External provider status', table(['Provider', 'Page status', 'Configured source', 'Checked at'], rows)))
    sections.append(('Remediation Suggestions', report['remediation']))
    return tuple(sections)


def workflow_steps(run):
    labels = ('Queue', 'Collect evidence', 'Analyze', 'Publish findings')
    stages = {'queue': 0, 'inventory': 1, 'logs': 1, 'holmes': 2, 'findings': 3}
    if run.get('discover_dependencies') or run.get('planning') or any(event['stage'] == 'planning' for event in run['activity']):
        labels = ('Queue', 'Collect evidence', 'Prepare investigation brief', 'Analyze', 'Publish findings')
        if run.get('discover_dependencies'):
            labels = ('Queue', 'Collect evidence', 'Brief and dependency discovery', 'Analyze', 'Publish findings')
        stages.update(planning=2, holmes=3, findings=4)
    current = max((stages.get(event['stage'], 0) for event in run['activity']), default=0)
    steps = []
    for index, label in enumerate(labels):
        if run['status'] == 'succeeded' or index < current:
            state = 'Complete'
        elif index > current:
            state = 'Pending'
        elif run['status'] == 'failed':
            state = 'Failed'
        else:
            state = 'Queued' if run['status'] == 'queued' else 'In progress'
        steps.append({'label': label, 'state': state})
    return steps
