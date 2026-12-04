import socket

import pytest

_LOOPBACK = {"127.0.0.1", "::1", "localhost"}


def _host_of(address) -> str | None:
    if isinstance(address, tuple) and address:
        return str(address[0])
    return None  # AF_UNIX paths and the like never leave the machine


def _guard(original):
    def wrapper(self, address, *args, **kwargs):
        host = _host_of(address)
        if host is not None and host not in _LOOPBACK:
            raise AssertionError(f"test tried to reach non-loopback address {host}")
        return original(self, address, *args, **kwargs)

    return wrapper


@pytest.fixture(autouse=True)
def no_external_network(request, monkeypatch):
    """Suite-wide egress guard: sockets may only talk to loopback (SC #1).

    Tests marked `wazuh` talk to a real manager on purpose and are excluded from the default run.
    """
    if request.node.get_closest_marker("wazuh"):
        return
    for name in ("connect", "connect_ex"):
        monkeypatch.setattr(socket.socket, name, _guard(getattr(socket.socket, name)))
    original_sendto = socket.socket.sendto

    def sendto(self, data, *args):
        host = _host_of(args[-1])
        if host is not None and host not in _LOOPBACK:
            raise AssertionError(f"test tried to send to non-loopback address {host}")
        return original_sendto(self, data, *args)

    monkeypatch.setattr(socket.socket, "sendto", sendto)

    original_getaddrinfo = socket.getaddrinfo

    def getaddrinfo(host, *args, **kwargs):
        if host not in _LOOPBACK and host is not None:
            raise AssertionError(f"test tried to resolve non-loopback host {host}")
        return original_getaddrinfo(host, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)


@pytest.fixture(autouse=True)
def synthlog_home(tmp_path, monkeypatch):
    """Never touch the real ~/.synthlog; run from a tmp cwd with a clean environment."""
    home = tmp_path / "home"
    work = tmp_path / "cwd"
    work.mkdir()
    monkeypatch.setenv("SYNTHLOG_HOME", str(home))
    monkeypatch.delenv("SYNTHLOG_WORKSPACE", raising=False)
    monkeypatch.chdir(work)
    return home
