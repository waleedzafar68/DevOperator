import json
import re
import subprocess


INVENTORY_COMMAND = (
    "docker container ls --all --format '{"
    '"ID":{{json .ID}},"Names":{{json .Names}},"Image":{{json .Image}},'
    '"State":{{json .State}},"Status":{{json .Status}},"Ports":{{json .Ports}},'
    '"Project":{{json (.Label "com.docker.compose.project")}},'
    """"Service":{{json (.Label "com.docker.compose.service")}}}'"""
)


class InventoryUnavailable(Exception):
    pass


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
