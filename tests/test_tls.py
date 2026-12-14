"""TLS behaviour: partial chains, revocation, shutdown with open responses."""
import logging
import os
import signal
import socket
import ssl
import threading
import time
from pathlib import Path
from typing import Dict, Any

import pytest
from cryptography.hazmat.primitives.serialization import Encoding

from certified import encode, CA, Certified
from certified.ca import LeafCert
from certified.serial import cert_to_pem
from certified.wrappers import ssl_context, configure_capath

def handshake(server_ctx: ssl.SSLContext, client_ctx: ssl.SSLContext) -> Dict[str, Any]:
    """Run one TLS handshake over a socket pair; report each side's error."""
    a, b = socket.socketpair()
    a.settimeout(5); b.settimeout(5)
    out: Dict[str, Any] = {}
    def serve() -> None:
        try:
            with server_ctx.wrap_socket(a, server_side=True) as s:
                s.sendall(b"ok")
        except Exception as e:
            out["server"] = e
    t = threading.Thread(target=serve)
    t.start()
    try:
        with client_ctx.wrap_socket(b, server_hostname="localhost") as c:
            out["reply"] = c.recv(2)
    except Exception as e:
        out["client"] = e
    t.join(5)
    return out

def leaf(ca: CA, who: str) -> LeafCert:
    return ca.leaf_cert(encode.person_name(who), encode.SAN(hosts=["localhost"]))

def client_ctx(cert: LeafCert, trust: CA) -> ssl.SSLContext:
    ctx = ssl_context(True)
    cert.configure_cert(ctx)
    ctx.load_verify_locations(cadata=cert_to_pem(trust.certificate))
    return ctx

def server_ctx(cert: LeafCert, known_clients: Path) -> ssl.SSLContext:
    ctx = ssl_context(False)
    cert.configure_cert(ctx)
    configure_capath(ctx, known_clients)
    return ctx

def test_partial_chain_flag_is_a_verify_flag() -> None:
    ctx = ssl_context(True)
    assert ctx.verify_flags & ssl.VERIFY_X509_PARTIAL_CHAIN

def test_trusting_only_an_intermediate(tmp_path: Path) -> None:
    root = CA.new(encode.org_name("Root Org", "Root"), path_length=1)
    mid = CA.new(encode.org_name("Root Org", "Intermediate"), path_length=0, parent_cert=root)
    srv, cli = leaf(mid, "Server"), leaf(mid, "Client")
    (tmp_path / "mid.crt").write_text(cert_to_pem(mid.certificate))

    out = handshake(server_ctx(srv, tmp_path), client_ctx(cli, mid))
    assert out.get("reply") == b"ok", out

    # Without the flag the same client cannot verify the server.
    strict = client_ctx(cli, mid)
    strict.verify_flags &= ~ssl.VERIFY_X509_PARTIAL_CHAIN
    out = handshake(server_ctx(srv, tmp_path), strict)
    assert isinstance(out.get("client"), ssl.SSLCertVerificationError), out

def write_crl(ca: CA, path: Path, serials) -> None:
    path.write_bytes(ca.issue_crl(serials).public_bytes(Encoding.PEM))

def test_revoked_client_is_refused(tmp_path: Path) -> None:
    ca = CA.new(encode.org_name("Org", "Unit"))
    srv, good, bad = leaf(ca, "Server"), leaf(ca, "Good"), leaf(ca, "Bad")
    (tmp_path / "org.crt").write_text(cert_to_pem(ca.certificate))

    # Without a CRL both are accepted.
    assert handshake(server_ctx(srv, tmp_path), client_ctx(bad, ca)).get("reply") == b"ok"

    write_crl(ca, tmp_path / "org.crl", [bad.certificate.serial_number])
    ctx = server_ctx(srv, tmp_path)
    assert ctx.verify_flags & ssl.VERIFY_CRL_CHECK_LEAF
    assert handshake(ctx, client_ctx(good, ca)).get("reply") == b"ok"
    out = handshake(server_ctx(srv, tmp_path), client_ctx(bad, ca))
    assert "reply" not in out
    assert "revoked" in str(out.get("server")), out

def test_ca_without_crl_is_reported(tmp_path: Path, caplog) -> None:
    ca, other = CA.new(encode.org_name("Org", "Unit")), CA.new(encode.org_name("Other", "Unit"))
    (tmp_path / "org.crt").write_text(cert_to_pem(ca.certificate))
    (tmp_path / "other.crt").write_text(cert_to_pem(other.certificate))
    write_crl(ca, tmp_path / "org.crl", [])
    with caplog.at_level(logging.WARNING, logger="certified.wrappers"):
        ctx = server_ctx(leaf(ca, "Server"), tmp_path)
    assert "other.crt" in caplog.text and "org.crt" not in caplog.text
    # As warned: a client of the CA without a CRL is refused.
    out = handshake(ctx, client_ctx(leaf(other, "Client"), ca))
    assert "reply" not in out

async def stream_app(scope, receive, send):
    """Answers every request with an event stream that never ends."""
    if scope["type"] != "http":
        return
    await send({"type": "http.response.start", "status": 200,
                "headers": [[b"content-type", b"text/event-stream"]]})
    import asyncio
    while True:
        await send({"type": "http.response.body", "body": b"data: tick\n\n",
                    "more_body": True})
        await asyncio.sleep(0.2)

def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]

def test_serve_exits_with_a_response_open(tmp_path: Path) -> None:
    cert = Certified.new(encode.org_name("Org", "Unit"),
                         encode.SAN(hosts=["localhost", "127.0.0.1"]), tmp_path)
    port = free_port()
    pid = os.fork()
    if pid == 0:
        try:
            cert.serve(stream_app, f"https://127.0.0.1:{port}",
                       timeout_graceful_shutdown=1)
        finally:
            os._exit(0)
    try:
        ctx = cert.ssl_context(True)
        for _ in range(500):
            try:
                sock = socket.create_connection(("127.0.0.1", port), timeout=5)
                break
            except OSError:
                time.sleep(0.01)
        else:
            pytest.fail("server did not start")
        with ctx.wrap_socket(sock, server_hostname="127.0.0.1") as s:
            s.sendall(f"GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n".encode())
            assert b"200" in s.recv(4096)

            start = time.monotonic()
            os.kill(pid, signal.SIGTERM)
            while time.monotonic() - start < 15:
                if os.waitpid(pid, os.WNOHANG)[0] == pid:
                    pid = 0
                    break
                time.sleep(0.05)
            elapsed = time.monotonic() - start
        assert pid == 0, "server still running 15 s after SIGTERM"
        assert elapsed < 5, f"server took {elapsed:.1f} s to stop"
    finally:
        if pid:
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)
