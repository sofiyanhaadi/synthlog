"""Sender identity: is an address local, and how to make it local (text only).

`--identity bind` sends each device from its own `source_ip`. That works only when the address
belongs to this machine (an alias on a NIC, or 127.0.0.0/8). A UDP socket bound to `(ip, 0)`
succeeds exactly for such addresses and sends nothing, so it is the portable test. synthlog
never changes the network configuration; `setup_hints` only returns commands for the user.
"""

from __future__ import annotations

import ipaddress
import socket
import sys
from collections.abc import Iterable


def is_local_address(ip: str) -> bool:
    """True when `ip` is an address of this machine (a bind to it succeeds)."""
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if address.is_unspecified or address.is_multicast:
        return False
    family = socket.AF_INET6 if address.version == 6 else socket.AF_INET
    try:
        sock = socket.socket(family, socket.SOCK_DGRAM)
    except OSError:
        return False
    try:
        sock.bind((ip, 0))
    except OSError:
        return False
    finally:
        sock.close()
    return True


def missing_local(ips: Iterable[str]) -> list[str]:
    """The addresses of `ips` that are not local, without duplicates, in the given order."""
    return [ip for ip in dict.fromkeys(ips) if not is_local_address(ip)]


def setup_hints(ips: Iterable[str], platform: str | None = None) -> list[str]:
    """Commands that would add `ips` as aliases on this OS. Text only: synthlog never runs them.

    They need administrator rights. Replace `<nic>` with the adapter name (`lo0` for a
    loopback address on macOS) and `<prefix>` with the subnet prefix length of the network the
    aliases belong to.
    """
    platform = platform or sys.platform
    lines: list[str] = []
    for ip in dict.fromkeys(ips):
        if platform.startswith("win"):
            lines.append(
                f'PowerShell: New-NetIPAddress -InterfaceAlias "<nic>" -IPAddress {ip} '
                "-PrefixLength <prefix>"
            )
            if ":" not in ip:
                lines.append(f'cmd: netsh interface ipv4 add address "<nic>" {ip} <subnet-mask>')
        elif platform == "darwin":
            family = "inet6" if ":" in ip else "inet"
            lines.append(f"sudo ifconfig <nic> {family} {ip} alias")
        else:
            lines.append(f"sudo ip addr add {ip}/<prefix> dev <nic>")
    return lines
