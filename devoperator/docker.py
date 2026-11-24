import json
import re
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
    r'database[ _-]?url|dsn|connection[ _-]?string)["\x27]?\s*[:=]'
    r'|\b(?:bearer|basic)\s+\S+|[a-z][a-z0-9+.-]*://[^/\s@]+@'
    r'|\b(?:sk-[A-Za-z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9_]{12,}|eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)\b'
)
KEY_BLOCK = re.compile(r'-----BEGIN [^-]*PRIVATE KEY-----[\s\S]*?(?:-----END [^-]*PRIVATE KEY-----|\Z)')


class InventoryUnavailable(Exception):
    pass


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
        if SENSITIVE_LOG_LINE.search(raw):
            timestamp = re.match(r'^\d{4}-\d\d-\d\dT[0-9:.+-]+Z? ', raw)
            raw = (timestamp[0] if timestamp else '') + '[sensitive log line redacted]'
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
