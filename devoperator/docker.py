import json
import re
import shlex
import subprocess
import unicodedata


INVENTORY_COMMAND = (
    "docker container ls --all --no-trunc --format '{"
    '"ID":{{json .ID}},"Names":{{json .Names}},"Image":{{json .Image}},'
    '"State":{{json .State}},"Status":{{json .Status}},"Ports":{{json .Ports}},'
    '"Project":{{json (.Label "com.docker.compose.project")}},'
    """"Service":{{json (.Label "com.docker.compose.service")}}}'"""
)
MAX_LOG_OUTPUT = 512 * 1024
MAX_RETAINED_LOG_BYTES = 128 * 1024
MAX_LOG_LINE_BYTES = 2048
LOG_CONTAINER_NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}')
SENSITIVE_LOG_LINE = re.compile(
    r'(?i)(?<![A-Za-z0-9])(?:[A-Za-z0-9]{1,40}[_-]){0,8}(?:password|passwd|secret|(?:api|access|private|client)[ _-]?key|'
    r'(?:access|refresh|auth|session)[ _-]?token|token|authorization|cookie|'
    r'database[ _-]?url|dsn|connection[ _-]?string|webhook(?:[ _-]?url)?)["\x27]?\s*[:=]'
    r'|\b(?:bearer|basic)\s+\S+|[a-z][a-z0-9+.-]*://[^/\s@]+@'
    r'|\b(?:sk-[A-Za-z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9_]{12,}|github_pat_[A-Za-z0-9_]{20,}|(?:AKIA|ASIA)[A-Z0-9]{16}|'
    r'xox[baprs]-[A-Za-z0-9-]{10,}|eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)\b'
    r'|https://hooks\.slack\.com/services/|[?&](?:sig|token|api[_-]?key|signature)='
)
KEY_BLOCK = re.compile(r'-----BEGIN [^-]*PRIVATE KEY-----[\s\S]*?(?:-----END [^-]*PRIVATE KEY-----|\Z)')
PII_FIELD = re.compile(
    r'(?i)(\b(?:[a-z0-9]+[_-])*(?:email(?:[_-]?address)?|phone(?:[_-]?number)?|ssn|'
    r'(?:first|last|full)[_-]?name|date[_-]?of[_-]?birth|customer[_-]?id|postal[_-]?address)'
    r'["\x27]?\s*[:=]\s*)(?:"(?:[^"\\]|\\.)*"|\x27(?:[^\x27\\]|\\.)*\x27|[^,;}]+)'
)
PII_VALUE = re.compile(
    r'(?i)(?<![\w@])[\w.!#$%&\x27*+/=?^`{|}~-]+@[\w-]+(?:\.[\w-]+)+'
    r'|(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])'
    r'|(?<![\w:])(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?![\w:])'
    r'|(?<!\d)(?:\+\d{1,3}[ .-]?)?(?:\(\d{3}\)|\d{3})[ .-]\d{3}[ .-]\d{4}(?!\d)'
    r'|(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)'
)
LOG_TIMESTAMP = re.compile(r'^\d{4}-\d\d-\d\dT[0-9:.+-]+Z? ')


def redact_pii(text):
    return PII_VALUE.sub('[redacted]', PII_FIELD.sub(r'\1"[redacted]"', text))


def _dependency_log_fields(body):
    if not body.startswith('{') or 'dependency_' not in body:
        return body
    try:
        event = json.loads(body)
    except (ValueError, RecursionError):
        return body
    if not isinstance(event, dict):
        return body
    if event.get('event') == 'dependency_config':
        keys = ('event', 'env_key')
    elif event.get('event') == 'dependency_call':
        keys = ('event', 'peer_service', 'outcome')
    else:
        return body
    return json.dumps({key: event[key] for key in keys if isinstance(event.get(key), str)})


class InventoryUnavailable(Exception):
    pass


DIAGNOSTICS = {
    'events': 'Container lifecycle events',
    'runtime': 'Restart policy, timestamps and Compose service',
    'startup': 'First retained container logs (up to 20 lines)',
    'project': 'Current Compose project containers',
    'host': 'Docker service lifecycle and host boot time',
    'audit': 'Docker command audit login IDs',
}
READ_CATALOG_VERSION = 1
READ_COMMANDS = {'recent': 'Timestamped logs in the incident window', **DIAGNOSTICS}
READ_FAMILIES = {
    'Docker get / inspect': ('runtime',), 'Docker list': ('project',),
    'Docker logs': ('recent', 'startup'), 'Docker events': ('events',),
    'Host diagnostics': ('host',), 'Audit records': ('audit',),
}
HOST_DIAGNOSTICS = {'host', 'audit'}


def diagnostic_command(identity, name, project, start, end, checks):
    evidence_command(identity, name, start, end, 1)
    if project and not re.fullmatch(r'[a-z0-9][a-z0-9_-]*', project):
        raise ValueError('Invalid Compose project.')
    if not set(checks) <= DIAGNOSTICS.keys():
        raise ValueError('Unknown diagnostic check.')
    # Match EXECVE and SYSCALL records by the audit event ID. Emit only login
    # IDs for Docker invocations referencing this exact container ID.
    audit_filter = (
        '{key=$2; for(i=3;i<=NF;i++){'
        'if($1=="type=SYSCALL" && $i~/^auid=[0-9]+$/) uid[key]=$i;'
        f'if($1=="type=EXECVE" && $i~/^a[0-9]+="({identity}|{identity[:12]})"$/) target[key]=1'
        '}} END{for(k in target) if(k in uid) print k,uid[k]}'
    )
    commands = {
        'events': f"docker events --since {start} --until {end} --filter container={identity} "
                  "--filter event=start --filter event=stop --filter event=kill --filter event=die "
                  "--filter event=oom --filter event=restart --filter event=destroy "
                  "--format '{{.Time}} {{.Action}}' | tail -20",
        'runtime': "docker inspect --format 'exit={{.State.ExitCode}} oom={{.State.OOMKilled}} restarts={{.RestartCount}} "
                   "policy={{.HostConfig.RestartPolicy.Name}} started={{.State.StartedAt}} "
                   '{{.State.FinishedAt}} {{index .Config.Labels "com.docker.compose.service"}}\' ' + identity,
        'startup': f'docker logs --timestamps --until {end} {identity} 2>&1 | head -20; '
                   's=( "${PIPESTATUS[@]}" ); [[ ${s[0]} == 0 || ${s[0]} == 141 ]]',
        'project': (f'docker ps -a --filter label=com.docker.compose.project={project} '
                    "--format '{{.Names}} {{.State}}' | head -40") if project else 'false',
        'host': f"journalctl --utc -q -u docker.service --since @{start} --until @{end} "
                'MESSAGE_ID=39f53479d3a045ac8e11786248231fbf '
                'MESSAGE_ID=9d1aaa27d60140bd96365438aad20286 -n 10 -o json '
                '--output-fields=MESSAGE_ID && TZ=UTC uptime -s',
        'audit': f'LC_ALL=C TZ=UTC ausearch -c docker --raw '
                 f'-ts $(date -u -d @{start} "+%m/%d/%Y %T") -te $(date -u -d @{end} "+%m/%d/%Y %T") '
                 f'| awk {shlex.quote(audit_filter)} | tail -10',
    }
    # Only fixed check IDs are accepted. Assert the live name/project binding
    # before reading any data, including when a container has been renamed.
    binding = '{{.Name}}|{{with index .Config.Labels "com.docker.compose.project"}}{{.}}{{end}}'
    script = [f'test "$(docker inspect --format {shlex.quote(binding)} {identity})" = '
              f'{shlex.quote("/" + name + "|" + project)} || exit 1', 'set -o pipefail']
    for check in checks:
        script.extend([f'echo "CHECK {check}"', f'( {commands[check]} ) || echo "Check unavailable"'])
    return 'bash -c ' + shlex.quote('\n'.join(script))


def evidence_command(identity, name, start, end, limit):
    if (not re.fullmatch(r'[a-f0-9]{64}', identity) or not LOG_CONTAINER_NAME.fullmatch(name)
            or not all(type(value) is int for value in (start, end, limit))
            or not 0 < end - start <= 3600 or start < 0 or not 1 <= limit <= 500):
        raise ValueError('Invalid Docker evidence scope.')
    return (
        f"""test "$(docker container inspect --format '{{{{.Name}}}}' {identity})" = '/{name}' && """
        "docker container inspect --format '{{.RestartCount}} {{.State.ExitCode}} {{.State.OOMKilled}}' "
        f"{identity} && docker container logs --since {start} --until {end} --tail {limit} --timestamps {identity} 2>&1"
    )


def parse_evidence(output, limit, credential=b''):
    header, _, body = output.partition(b'\n')
    counts = re.fullmatch(rb'(\d{1,10}) (\d{1,10}) (true|false)\r?', header)
    if not counts:
        raise InventoryUnavailable('Docker did not return valid runtime evidence.')
    if credential:
        body = body.replace(credential, b'[redacted]')
    source = body.decode('utf-8', errors='replace')
    source = ''.join(char for char in source if char in '\n\t' or unicodedata.category(char)[0] != 'C')
    source = KEY_BLOCK.sub('[private key redacted]', source)
    lines = []
    remaining = MAX_RETAINED_LOG_BYTES
    source_lines = source.splitlines()
    truncated = len(source_lines) > limit
    for raw in reversed(source_lines[-limit:]):
        if not raw.strip():
            continue
        timestamp = LOG_TIMESTAMP.match(raw)
        prefix = timestamp[0] if timestamp else ''
        body = _dependency_log_fields(raw[len(prefix):])
        if SENSITIVE_LOG_LINE.search(body):
            body = '[sensitive log line redacted]'
        else:
            body = redact_pii(body)
        raw = prefix + body
        encoded = raw.encode('utf-8')
        if len(encoded) > MAX_LOG_LINE_BYTES:
            truncated = True
            encoded = encoded[:MAX_LOG_LINE_BYTES]
        if len(encoded) + 1 > remaining:
            truncated = True
            break
        lines.append(encoded.decode('utf-8', errors='ignore'))
        remaining -= len(encoded) + 1
    return {
        'status': 'collected', 'restart_count': int(counts[1]), 'exit_code': int(counts[2]),
        'oom_killed': counts[3] == b'true', 'lines': list(reversed(lines)),
        'truncated': truncated, 'tail_limit_reached': len(source_lines) >= limit,
    }


class SshDocker:
    def __init__(self, target):
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}', target):
            raise ValueError('Configure a valid OpenSSH host alias.')
        self.target = target

    def inventory(self):
        command = [
            'ssh', '-n', '-T', '-o', 'BatchMode=yes',
            '-o', 'StrictHostKeyChecking=yes', '-o', 'ConnectTimeout=5',
            '-o', 'ClearAllForwardings=yes', '-o', 'ForwardAgent=no',
            self.target, INVENTORY_COMMAND,
        ]
        try:
            result = subprocess.run(command, capture_output=True, timeout=10, check=True)
            return parse_inventory(result.stdout)
        except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError) as error:
            raise InventoryUnavailable('Docker inventory is unavailable. Check the SSH host and Docker access.') from error


def parse_inventory(output):
    return [container(json.loads(line)) for line in output.splitlines() if line.strip()]


def container(row):
    container_id, name, image, state, status = (
        row[field] for field in ('ID', 'Names', 'Image', 'State', 'Status')
    )
    ports = row.get('Ports', '')
    project, service = row.get('Project', ''), row.get('Service', '')
    if not all(isinstance(value, str) for value in (container_id, name, image, state, status, ports, project, service)):
        raise ValueError('Invalid Docker inventory row.')
    health = re.search(r'\((healthy|unhealthy|health: starting)\)', status)
    return {
        'id': container_id, 'name': name, 'image': image, 'state': state.lower(),
        'status': status, 'ports': ports, 'health': health[1] if health else None,
        'project': project, 'service': service,
    }


class DemoDocker:
    target = 'demo-vm-01'

    def inventory(self):
        return [
            container({'ID': identity, 'Names': name, 'Image': image, 'State': state,
                       'Status': status, 'Ports': ports})
            for identity, name, image, state, status, ports in (
                ('b7f3248c901e', 'storefront-web', 'nginx:1.27-alpine', 'running', 'Up 3 days (healthy)', '443/tcp'),
                ('e2b9dea4835f', 'orders-api', 'storefront/orders:2.4.1', 'running', 'Up 3 days (healthy)', '8080/tcp'),
                ('13afcae6d290', 'checkout-worker', 'storefront/worker:2.4.1', 'running', 'Up 12 minutes (unhealthy)', ''),
                ('94ad0c3582b1', 'cache', 'redis:7-alpine', 'running', 'Up 3 days (healthy)', '6379/tcp'),
                ('077eabcc9910', 'db-migrate', 'storefront/migrations:2.4.1', 'exited', 'Exited (0) 3 days ago', ''),
            )
        ]
