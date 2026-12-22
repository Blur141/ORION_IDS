"""Small cached IP address helpers."""

import ipaddress
from functools import lru_cache

# Documentation ranges count as "private" in Python's ipaddress module, but the
# simulator uses them for its attackers, so locality is tested explicitly.
_LOCAL_NETS = [
    ipaddress.ip_network(n)
    for n in (
        "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
        "169.254.0.0/16", "100.64.0.0/10", "::1/128", "fe80::/10", "fc00::/7",
    )
]


@lru_cache(maxsize=16384)
def is_local(ip: str | None) -> bool:
    """True for private, loopback and link-local addresses."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr.version == n.version and addr in n for n in _LOCAL_NETS)


@lru_cache(maxsize=16384)
def is_group(ip: str | None) -> bool:
    """True for multicast, broadcast and unspecified addresses."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return addr.is_multicast or addr.is_unspecified or str(ip).endswith(".255")


def is_external(ip: str | None) -> bool:
    return bool(ip) and not is_local(ip) and not is_group(ip)
