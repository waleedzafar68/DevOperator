import base64
import binascii
import hashlib
import ipaddress
import json
import os
import re
import subprocess
import shlex
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Timer
from time import monotonic, sleep
from uuid import uuid4

import paramiko
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .docker import INVENTORY_COMMAND, MAX_LOG_OUTPUT, InventoryUnavailable, evidence_command, parse_evidence, parse_inventory
from .docker import diagnostic_command
from .dependencies import ENVIRONMENT_KEY


IDENTITY_FIELDS = ('host', 'port', 'username')
FIELDS = (*IDENTITY_FIELDS, 'fingerprint', 'auth_method')
HOST_LABEL = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?')
KEY_ALIAS = 'devoperator-connector'
MAX_INVENTORY_BYTES = 4 * 1024 * 1024


def validate_settings(form):
    host = form.get('host', '').strip().lower()
    username = form.get('username', '').strip()
    fingerprint = form.get('fingerprint', '').strip()
    auth_method = form.get('auth_method') or 'key'
    if auth_method not in ('key', 'password'):
        raise ValueError('Choose a supported SSH authentication method.')
    if not (host or username or fingerprint):
        if auth_method == 'password':
            raise ValueError('Enter a VM hostname or IP address and SSH username.')
        return None
    try:
        host = str(ipaddress.ip_address(host))
        if '%' in host:
            raise ValueError('IPv6 scope IDs are unsupported.')
    except ValueError:
        if len(host) > 253 or not all(HOST_LABEL.fullmatch(label) for label in host.removesuffix('.').split('.')):
            raise ValueError('Enter one VM hostname or IP address.') from None
    if not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_.-]{0,63}', username):
        raise ValueError('Enter a valid SSH username.')
    port_text = form.get('port', '22').strip() or '22'
    if not re.fullmatch(r'[0-9]{1,5}', port_text) or not 1 <= int(port_text) <= 65535:
        raise ValueError('Enter an SSH port from 1 to 65535.')
    if fingerprint and not re.fullmatch(r'SHA256:[A-Za-z0-9+/]{43}', fingerprint):
        raise ValueError('Enter the SHA256 fingerprint from the VM owner or console.')
    return dict(host=host, port=int(port_text), username=username, fingerprint=fingerprint, auth_method=auth_method)


def authorized_key(public_key):
    command = '/usr/bin/' + INVENTORY_COMMAND
    escaped = command.replace('\\', '\\\\').replace('"', r'\"')
    return f'restrict,command="{escaped}" {public_key} devoperator'


def cipher(key_path):
    path = Path(key_path)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not path.exists():
        # Publish a fully written key without overwriting another process's key.
        with TemporaryDirectory(dir=path.parent) as work:
            candidate = Path(work) / 'master.key'
            write_private(candidate, Fernet.generate_key())
            try:
                os.link(candidate, path)
            except FileExistsError:
                pass
    return Fernet(path.read_bytes().strip())


def write_private(path, content):
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as stream:
        stream.write(content)


def prepare_record(settings, previous, key_path, password=''):
    method = settings.get('auth_method', 'key')
    changed_identity = previous is None or any(settings[field] != previous[field] for field in IDENTITY_FIELDS)
    reset_credential = changed_identity or method != previous['auth_method']
    password_changed = method == 'password' and bool(password)
    if not reset_credential and not password_changed and settings['fingerprint'] == previous['fingerprint']:
        return None
    sealed_password = None
    if method == 'password':
        if len(password) > 512:
            raise ValueError('Enter an SSH password of 512 characters or fewer.')
        if reset_credential and not password:
            raise ValueError('Enter the SSH password for this VM and username.')
        sealed_password = cipher(key_path).encrypt(password.encode()).decode() if password else previous['sealed_password']
        encrypted, public = '', ''
    elif reset_credential:
        key = Ed25519PrivateKey.generate()
        private = key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH, serialization.NoEncryption()
        )
        encrypted = cipher(key_path).encrypt(private).decode()
        public = key.public_key().public_bytes(
            serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
        ).decode()
    else:
        encrypted, public = previous['private_key'], previous['public_key']
    return {
        **settings, 'auth_method': method, 'revision': uuid4().hex, 'private_key': encrypted,
        'public_key': public, 'sealed_password': sealed_password,
    }


def discover_host_keys(settings):
    command = ['ssh-keyscan', '-T', '4', '-t', 'ed25519,ecdsa,rsa', '-p',
               str(settings['port']), settings['host']]
    try:
        result = subprocess.run(command, capture_output=True, timeout=7, check=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise InventoryUnavailable('Could not reach the VM over SSH. Check the hostname, port, and network route.') from error
    keys = {}
    for line in result.stdout.splitlines():
        fields = line.split()
        if len(fields) != 3 or line.startswith(b'#'):
            continue
        _, kind, encoded = fields
        if kind not in (b'ssh-ed25519', b'ssh-rsa', b'ecdsa-sha2-nistp256',
                        b'ecdsa-sha2-nistp384', b'ecdsa-sha2-nistp521'):
            continue
        try:
            blob = base64.b64decode(encoded, validate=True)
        except binascii.Error:
            continue
        fingerprint = 'SHA256:' + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip('=')
        algorithm = kind.decode()
        keys[fingerprint] = {
            'algorithm': algorithm, 'key': f'{algorithm} {encoded.decode()}', 'fingerprint': fingerprint,
        }
    if not keys:
        raise InventoryUnavailable('Could not read a supported SSH host key. Check the hostname, port, and network route.')
    return sorted(keys.values(), key=lambda key: key['algorithm'] != 'ssh-ed25519')


def discover_host_key(settings):
    for candidate in discover_host_keys(settings):
        if candidate['fingerprint'] == settings['fingerprint']:
            return candidate['key']
    raise InventoryUnavailable('The SSH host fingerprint did not match. Verify it with the VM owner.')


def inventory(settings, host_key, key_path):
    using_password = settings['auth_method'] == 'password'
    credential = _credential(settings, key_path, using_password)
    output = (
        password_inventory(settings, host_key, credential.decode())
        if using_password else key_inventory(settings, host_key, credential)
    )
    try:
        return parse_inventory(output)
    except (ValueError, TypeError, KeyError) as error:
        raise InventoryUnavailable('SSH authenticated, but the VM returned invalid Docker inventory data.') from error


def _credential(settings, key_path, using_password):
    field = 'sealed_password' if using_password else 'private_key'
    try:
        return cipher(key_path).decrypt(settings[field].encode())
    except (AttributeError, KeyError, OSError, ValueError, InvalidToken) as error:
        raise InventoryUnavailable('The SSH credential could not be read. Contact the DevOperator administrator.') from error


URL_KEYS = ('APP_URL', 'API_URL', 'VITE_URL', 'VITE_API_URL', 'VITE_API_BASE_URL', 'VITE_BACKEND_URL',
            'NEXT_PUBLIC_API_URL', 'REACT_APP_API_URL', 'BACKEND_URL', 'FRONTEND_URL')

# Executed on the VM. stdout can contain only an approved key and a known service.
URL_MATCH_SCRIPT = """
import json, re, sys
from urllib.parse import urlsplit
rows, vm = json.loads(sys.argv[1])
urls = {}
for line in sys.stdin:
    if not line.strip():
        continue
    key, _, value = json.loads(line).partition('=')
    try:
        u = urlsplit(value.strip())
        if u.username or u.password or (u.scheme and u.scheme not in ('http','https')):
            continue
        urls[key] = (u.hostname, u.port or (443 if u.scheme == 'https' else 80), u.path)
    except ValueError:
        continue
for key, (host, port, path) in urls.items():
    if key == 'APP_URL':
        continue  # The application's public origin provides context for a client API URL.
    targets = {r['service'] for r in rows if host and host in (r['service'].lower(), r['name'].lower())}
    if not targets and host == vm.lower():
        targets = {r['service'] for r in rows if re.search(r':' + str(port) + r'->', r['ports'])}
    if not targets and key.startswith(('VITE_', 'REACT_APP_', 'NEXT_PUBLIC_')) and (
            not host or (host, port) == urls.get('APP_URL', ())[:2]) and re.match(r'^/api(?:/|$)', path):
        targets = {r['service'] for r in rows if r['service'].lower() in ('api','backend')}
    if len(targets) == 1:
        print(key, targets.pop())
"""


def docker_evidence(settings, host_key, key_path, identity, name, start, end, limit, *, checks=(), project='',
                    recent_logs=True, legacy_inspect=True, trace=None, discover_env=False, url_inventory=()):
    command = evidence_command(identity, name, start, end, limit)
    if settings['auth_method'] != 'password':
        raise InventoryUnavailable('Scoped Docker logs require a managed SSH password connection.')
    credential = _credential(settings, key_path, True)
    def execute(command, cap):
        if not trace:
            return _pinned_command(settings, host_key, command, password=credential.decode(), max_bytes=cap)
        trace('$ ' + command)
        pending = b''
        private = False

        def stream(chunk):
            nonlocal pending, private
            pending += chunk
            lines = pending.split(b'\n')
            pending = lines.pop()
            visible = []
            for line in lines:
                if b'-----BEGIN ' in line:
                    private = True
                if private:
                    if b'-----END ' in line:
                        private = False
                    continue
                safe = parse_evidence(b'0 0 false\n' + line, 1, credential)['lines']
                visible.extend(safe)
            if visible:
                trace('\n'.join(visible))

        try:
            output = _pinned_command(settings, host_key, command, password=credential.decode(),
                                     max_bytes=cap, on_output=stream)
        except InventoryUnavailable:
            trace('Command unavailable.')
            raise
        stream(b'\n')
        trace('Command finished.')
        return output

    evidence = {'status': 'collected', 'lines': []}
    if recent_logs:
        if not legacy_inspect:
            guard, _, logs = command.split(' && ', 2)
            command = guard + ' && ' + logs
        output = execute(command, MAX_LOG_OUTPUT)
        if legacy_inspect:
            evidence = parse_evidence(output, limit, credential)
        else:
            parsed = parse_evidence(b'0 0 false\n' + output, limit, credential)
            evidence.update({key: parsed[key] for key in ('lines', 'truncated', 'tail_limit_reached')})
    if discover_env:
        # Split inside Docker's template so values never reach SSH, including multiline values.
        guard = diagnostic_command(identity, name, project, start, end, ())
        template = '{{range .Config.Env}}{{println (index (split . "=") 0)}}{{end}}'
        key_filter = "/^[A-Za-z][A-Za-z0-9_]*$/ && /_/ && length <= 95 && ++n <= 128"
        pipeline = f'docker inspect --format {shlex.quote(template)} {identity} | awk {shlex.quote(key_filter)}'
        key_command = f'{guard} && bash -o pipefail -c {shlex.quote(pipeline)}'
        try:
            keys = execute(key_command, 16384).decode('ascii').splitlines()
            evidence['environment_keys'] = [key for key in keys if ENVIRONMENT_KEY.fullmatch(key)][:128]
        except (InventoryUnavailable, UnicodeError):
            evidence['environment_keys_unavailable'] = True
        if url_inventory and set(evidence.get('environment_keys', ())).intersection(URL_KEYS):
            template = ('{{range .Config.Env}}{{$k := index (split . "=") 0}}{{if eq $k '
                        + ' '.join(json.dumps(k) for k in URL_KEYS) + '}}{{println (json .)}}{{end}}{{end}}')
            args = json.dumps([url_inventory, settings['host']])
            pipe = (f'docker inspect --format {shlex.quote(template)} {identity} | '
                    f'python3 -c {shlex.quote(URL_MATCH_SCRIPT)} {shlex.quote(args)}')
            try:
                # Keep the pipeline and its private inventory arguments out of the live console.
                result = _pinned_command(settings, host_key, f'{guard} && bash -o pipefail -c {shlex.quote(pipe)}',
                                         password=credential.decode(), max_bytes=4096)
                services = {row['service'] for row in url_inventory}
                evidence['url_targets'] = {key: peer for line in result.decode().splitlines()
                                           if len(parts := line.split()) == 2 for key, peer in [parts]
                                           if key in URL_KEYS and peer in services}
                if trace:
                    trace('Matched application URL settings to flow services: ' + str(evidence['url_targets']))
            except (InventoryUnavailable, UnicodeError):
                evidence['url_targets_unavailable'] = True
    if checks:
        command = diagnostic_command(identity, name, project, start, end, checks)
        try:
            raw = execute(command, 65536)
            lines = parse_evidence(b'0 0 false\n' + raw, 160, credential)['lines']
            evidence['diagnostic_lines'] = lines or ['No diagnostic observations returned.']
        except InventoryUnavailable:
            evidence['diagnostic_lines'] = ['Diagnostic checks unavailable.']
    return evidence


def key_inventory(settings, host_key, private):
    with TemporaryDirectory() as work:
        identity = Path(work) / 'identity'
        known_hosts = Path(work) / 'known_hosts'
        write_private(identity, private)
        known_hosts.write_text(f'{KEY_ALIAS} {host_key}\n', encoding='ascii')
        algorithm = host_key.split()[0]
        if algorithm == 'ssh-rsa':
            algorithm = 'rsa-sha2-512,rsa-sha2-256'
        command = [
            'ssh', '-F', 'none', '-n', '-T', '-o', 'BatchMode=yes',
            '-o', 'StrictHostKeyChecking=yes', '-o', 'UpdateHostKeys=no',
            '-o', 'GlobalKnownHostsFile=none', '-o', f'UserKnownHostsFile="{known_hosts.as_posix()}"',
            '-o', f'HostKeyAlias={KEY_ALIAS}', '-o', f'HostKeyAlgorithms={algorithm}',
            '-o', 'ConnectTimeout=5', '-o', 'ClearAllForwardings=yes', '-o', 'ForwardAgent=no',
            '-o', 'IdentitiesOnly=yes', '-o', 'IdentityAgent=none', '-o', 'PreferredAuthentications=publickey',
            '-i', str(identity), '-l', settings['username'], '-p', str(settings['port']),
            '--', settings['host'], INVENTORY_COMMAND,
        ]
        try:
            result = subprocess.run(command, capture_output=True, timeout=12, check=False)
        except (OSError, subprocess.TimeoutExpired) as error:
            raise InventoryUnavailable('SSH or the Docker inventory command timed out.') from error
    if result.returncode == 255:
        stderr = result.stderr.lower()
        if b'host key verification' in stderr or b'remote host identification' in stderr:
            raise InventoryUnavailable('SSH host verification failed. Confirm the VM fingerprint before retrying.')
        if b'permission denied' in stderr:
            raise InventoryUnavailable('SSH rejected the access key. Check the username and authorized_keys on the VM.')
        raise InventoryUnavailable('SSH connection failed. Check the VM hostname, port, and network route.')
    if result.returncode:
        raise InventoryUnavailable('SSH authenticated, but the Docker inventory command failed. Check the VM wrapper and Docker permissions.')
    return result.stdout


def password_inventory(settings, host_key, password):
    return _pinned_command(settings, host_key, INVENTORY_COMMAND, password=password)


def _pinned_command(settings, host_key, command, *, password, max_bytes=MAX_INVENTORY_BYTES, on_output=None):
    host, port = settings['host'], settings['port']
    kind, encoded = host_key.split()
    with paramiko.SSHClient() as client:
        # Pin only the independently verified host key before password authentication.
        key = paramiko.PKey.from_type_string(kind, base64.b64decode(encoded, validate=True))
        client.get_host_keys().add(host if port == 22 else f'[{host}]:{port}', kind, key)
        try:
            client.connect(
                host, port=port, username=settings['username'], password=password,
                allow_agent=False, look_for_keys=False, timeout=5, banner_timeout=5,
                auth_timeout=5, channel_timeout=5,
            )
        except paramiko.BadHostKeyException as error:
            raise InventoryUnavailable('SSH host verification failed. Confirm the VM fingerprint before retrying.') from error
        except paramiko.AuthenticationException as error:
            raise InventoryUnavailable('SSH rejected the password. Check the username, password, and VM authentication settings.') from error
        except (OSError, EOFError, paramiko.SSHException) as error:
            raise InventoryUnavailable('SSH connection failed. Check the VM hostname, port, and network route.') from error

        timeout = Timer(10, client.close)
        timeout.start()
        try:
            _, stdout, _ = client.exec_command(command, timeout=5)
            stdout.channel.shutdown_write()
            return read_channel(stdout.channel, max_bytes, on_output=on_output)
        except (OSError, EOFError, paramiko.SSHException) as error:
            raise InventoryUnavailable('SSH authenticated, but the Docker inventory command did not complete.') from error
        finally:
            timeout.cancel()


def read_channel(channel, max_bytes=MAX_INVENTORY_BYTES, *, on_output=None):
    output = bytearray()
    size = 0
    deadline = monotonic() + 10
    while monotonic() < deadline:
        if channel.recv_ready():
            data = channel.recv(65536)
            output.extend(data)
            size += len(data)
            if on_output and size <= max_bytes:
                on_output(data)
        if channel.recv_stderr_ready():
            size += len(channel.recv_stderr(65536))
        if size > max_bytes:
            raise InventoryUnavailable('The VM returned more Docker output than this connector can read.')
        if channel.exit_status_ready() and not (channel.recv_ready() or channel.recv_stderr_ready()):
            if channel.recv_exit_status() != 0:
                raise InventoryUnavailable('SSH authenticated, but the Docker command failed. Check Docker access for the SSH user.')
            return bytes(output)
        sleep(0.01)
    raise InventoryUnavailable('SSH authenticated, but the Docker inventory command timed out.')
