"""IP address helpers shared by decoys and the manager.

A dual-stack socket reports IPv4 peers as IPv4-mapped IPv6 (``::ffff:192.168.1.10``). Every place that
classifies an address (internal / allow-listed / private / GeoIP) or stores it must see the plain IPv4
form, otherwise an internal host looks external and IPv4 allow-lists never match.
"""
import ipaddress
import re


def ip_obj(ip):
    """`ip` as an ipaddress object with IPv4-mapped IPv6 unwrapped to IPv4; None if it is not an address."""
    if isinstance(ip, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
        a = ip
    else:
        try:
            a = ipaddress.ip_address(str(ip).strip())
        except ValueError:
            return None
    if a.version == 6 and a.ipv4_mapped:
        return a.ipv4_mapped
    return a


def norm_ip(ip):
    """Normalised text form of an address (mapped IPv6 → IPv4); anything that is not an address is
    returned unchanged (callers keep their own validation)."""
    if ip is None:
        return None
    a = ip_obj(ip)
    return str(a) if a is not None else ip


_SCOPE = re.compile(r"[A-Za-z0-9._-]{1,15}")     # an IPv6 zone is an interface name (IFNAMSIZ - 1) or index


def strict_ip(ip):
    """Pentest re-test R-4: the normalised text of `ip` when it is exactly one IPv4/IPv6 address, else None.
    Stricter than ip_obj: a str only, at most 64 characters, no surrounding blanks, and an IPv6 zone (fe80::1%eth0,
    which ipaddress accepts with ANY text after the %) only when it looks like an interface name."""
    if not isinstance(ip, str) or not ip or len(ip) > 64 or ip != ip.strip():
        return None
    a = ip_obj(ip)
    if a is None:
        return None
    if a.version == 6 and a.scope_id is not None and not _SCOPE.fullmatch(a.scope_id):
        return None
    return str(a)
