import ipaddress
import socket


def public_address(host, port):
    addresses = [ipaddress.ip_address(item[4][0]) for item in socket.getaddrinfo(
        host, port, type=socket.SOCK_STREAM
    )]
    if not addresses or any(
        not address.is_global or address.is_multicast or getattr(address, 'ipv4_mapped', None)
        or getattr(address, 'sixtofour', None) or getattr(address, 'teredo', None)
        or address in ipaddress.ip_network('64:ff9b::/96') or address in ipaddress.ip_network('64:ff9b:1::/48')
        for address in addresses
    ):
        raise ValueError('Endpoints must resolve to public IP addresses.')
    return str(next((address for address in addresses if address.version == 4), addresses[0]))
