"""Helpers for testing services that use certified's mTLS.

The pattern every service needs: an org, a server and clients enrolled in
it, a client from another org, a forked server, and a check of who gets in.

    from certified.testing import running_server, assert_refused

    def test_route(certified_server, certified_client, untrusted_certified_client):
        with running_server(certified_server, build_app()) as url:
            with certified_client.Client(url) as cl:
                assert cl.get("/route").status_code == 200
            assert_refused(url, certified_server, untrusted_certified_client)
            assert_refused(url, certified_server)          # no certificate

The fixtures (`org_signer`, `certified_server`, `certified_client`,
`untrusted_certified_client`, `enroll`) need pytest. Enable them in a
`conftest.py` with:

    pytest_plugins = ["certified.testing"]

`running_server` forks, so it works on Unix only.
"""
from __future__ import annotations

import os
import socket
import ssl
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable, Iterator, Optional, Sequence
from urllib.parse import urlparse

from . import encode
from .cert import Certified
from .cert_info import CertInfo
from .serial import cert_to_pem
from .test import child_process, stop_child
from .wrappers import ssl_context

__all__ = [
    "free_port", "make_identity", "join_org", "running_server",
    "assert_refused",
]

DEFAULT_HOSTS = ("127.0.0.1", "localhost")

def free_port(host: str = "127.0.0.1") -> int:
    """A TCP port on `host` that nothing is listening on right now."""
    with socket.socket() as s:
        s.bind((host, 0))
        return s.getsockname()[1]

def make_identity(config_dir: Path,
                  name: str,
                  hosts: Sequence[str] = DEFAULT_HOSTS,
                  key_type: encode.KeyType = encode.KeyType.ed25519,
                 ) -> Certified:
    """A new identity (own CA + id) for the person `name` at `config_dir`.

    `hosts` become the identity's SubjectAltNames; the default suits a
    server on loopback.
    """
    return Certified.new(encode.person_name(name),
                         encode.SAN(hosts=list(hosts)),
                         config_dir, key_type=key_type)

def join_org(org: Certified, member: Certified) -> None:
    """Enroll `member` into `org`, in-process.

    The same as `certified get-ident --csr` on the member, `certified
    introduce` on the org, and `certified set-org --overwrite` on the
    member: the member's own CA is removed and `org`'s CA becomes its
    only trust root, for both clients and servers.
    """
    csr = member.identity().create_csr()
    signer = org.signer()
    signed = signer.issue_cert(CertInfo.load(csr))
    member.set_org(signed, signer.certificate)

def _wait_listening(host: str, port: int, pid: int, timeout: float) -> None:
    deadline = time.monotonic() + timeout
    while True:
        try:
            with socket.create_connection((host, port), timeout=0.1):
                return
        except OSError:
            pass
        done, status = os.waitpid(pid, os.WNOHANG)
        if done == pid:
            raise RuntimeError(f"Server exited before listening on {host}:{port} "
                               f"(wait status {status}); see its traceback above.")
        if time.monotonic() >= deadline:
            raise TimeoutError(f"Server did not listen on {host}:{port} within {timeout} s")
        time.sleep(0.01)

@contextmanager
def running_server(cert: Certified,
                   app: Any,
                   port: Optional[int] = None,
                   *,
                   host: str = "127.0.0.1",
                   require_client_cert: bool = True,
                   ready_timeout: float = 10.0,
                  ) -> Iterator[str]:
    """Serve `app` as `cert` in a forked process; yield its base URL.

    `port` defaults to a free one.  The server is stopped (SIGTERM, then
    SIGKILL after 10 s) and reaped when the block exits.

    Raises:
      RuntimeError: the server exited before it was listening.
      TimeoutError: it was not listening within `ready_timeout` seconds.
    """
    if port is None:
        port = free_port(host)
    url = f"https://{host}:{port}"
    with child_process(cert.serve, app, url,
                       require_client_cert=require_client_cert,
                       timeout_graceful_shutdown=1) as pid:
        try:
            _wait_listening(host, port, pid, ready_timeout)
        except BaseException:
            stop_child(pid)
            raise
        yield url

def assert_refused(url: str,
                   server: Certified,
                   client: Optional[Certified] = None,
                   path: str = "/") -> ssl.SSLError:
    """Assert that the server at `url` refuses `client` during TLS.

    `client=None` presents no certificate.  The client trusts the
    server's own certificate, so the only side that can refuse is the
    server: this tests the server's `known_clients`, not the client's
    `known_servers`.

    Returns the error the client saw.

    Raises:
      AssertionError: the server answered the request.
    """
    u = urlparse(url)
    host = u.hostname or "127.0.0.1"
    port = u.port or 443
    ctx = ssl_context(True)
    # Trusting the server's own certificate works because certified's
    # contexts accept a partial chain.
    ctx.load_verify_locations(cadata=cert_to_pem(server.identity().certificate))
    if client is not None:
        client.identity().configure_cert(ctx)

    who = "a client with no certificate" if client is None else \
          f"{client.identity().certificate.subject.rfc4514_string()}"
    with socket.create_connection((host, port), timeout=10) as raw:
        try:
            with ctx.wrap_socket(raw, server_hostname=host) as s:
                # In TLS 1.3 the server checks the client's certificate
                # after the client's handshake completes: the refusal
                # arrives as an alert on the first read.
                s.sendall(f"GET {path} HTTP/1.1\r\nHost: {u.netloc}\r\n"
                          "Connection: close\r\n\r\n".encode())
                reply = s.recv(1024)
        except ssl.SSLCertVerificationError as e:
            raise AssertionError(
                f"The client refused the server's certificate ({e.verify_message}), "
                "so this says nothing about the server. Is `server` the "
                "identity serving this URL?") from e
        except ssl.SSLError as e:
            return e
        except (ConnectionResetError, BrokenPipeError) as e:
            return ssl.SSLError(f"connection closed by the server: {e}")
    if reply == b"":
        return ssl.SSLError("the server closed the connection without answering")
    raise AssertionError(f"The server answered {who}: {reply[:80]!r}")

try:
    import pytest
except ImportError: # fixtures are only defined when pytest is present
    pass
else:
    @pytest.fixture
    def org_signer(tmp_path: Path) -> Certified:
        """The org: its CA signs the other identities into its chain."""
        return make_identity(tmp_path / "org", "Test Org")

    @pytest.fixture
    def enroll(tmp_path: Path, org_signer: Certified) -> Callable[..., Certified]:
        """Make an identity enrolled into `org_signer`: enroll("Name", hosts=...)."""
        def _enroll(name: str, **kws: Any) -> Certified:
            member = make_identity(tmp_path / name.replace(" ", "-").lower(), name, **kws)
            join_org(org_signer, member)
            return member
        return _enroll

    @pytest.fixture
    def certified_server(enroll: Callable[..., Certified]) -> Certified:
        """A server identity in `org_signer`'s org."""
        return enroll("Test Server")

    @pytest.fixture
    def certified_client(enroll: Callable[..., Certified]) -> Certified:
        """A client identity in `org_signer`'s org: the server lets it in."""
        return enroll("Test Client")

    @pytest.fixture
    def untrusted_certified_client(tmp_path: Path) -> Certified:
        """A real identity enrolled in a different org: the server must refuse it."""
        other = make_identity(tmp_path / "other-org", "Other Org")
        client = make_identity(tmp_path / "other-client", "Other Client")
        join_org(other, client)
        return client
