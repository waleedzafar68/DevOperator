import ipaddress
import socket

from .docker import InventoryUnavailable


def approved_ssh(connection, networks):
    """Resolve once and let the SSH client use only the checked address."""
    if networks is None:
        return connection
    try:
        ranges = tuple(ipaddress.ip_network(value) for value in networks)
        addresses = socket.getaddrinfo(connection['host'], connection['port'], type=socket.SOCK_STREAM)
        for _, _, _, _, address in addresses:
            ip = ipaddress.ip_address(address[0])
            if any(ip in network for network in ranges):
                return {**connection, 'host': str(ip)}
    except (OSError, ValueError) as error:
        raise InventoryUnavailable('Could not resolve a permitted SSH address for this VM.') from error
    raise InventoryUnavailable('This VM is outside the approved SSH networks.')
