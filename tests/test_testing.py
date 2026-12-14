"""certified.testing: the helpers other projects test their mTLS with."""
import json
import os
import socket
import ssl
import tempfile
import time

import pytest
from cryptography.hazmat.primitives.serialization import Encoding

from certified import Certified, encode
from certified.fast import name_from_cert, name_from_peer
from certified.serial import cert_to_pem
from certified.test import child_process
from certified.testing import (
    assert_refused, free_port, join_org, make_identity, running_server,
)

async def whoami(scope, receive, send):
    """Answers with the client's certificate subject."""
    if scope["type"] != "http":
        return
    peer = scope["transport"].get_extra_info("peercert") or {}
    await send({"type": "http.response.start", "status": 200,
                "headers": [[b"content-type", b"application/json"]]})
    await send({"type": "http.response.body",
                "body": json.dumps({"client": name_from_peer(peer)}).encode()})

def test_three_callers(certified_server, certified_client, untrusted_certified_client):
    with running_server(certified_server, whoami) as url:
        with certified_client.Client(url) as cl:
            r = cl.get("/")
        assert r.status_code == 200
        assert r.json()["client"] == name_from_cert(certified_client.identity().certificate)

        assert_refused(url, certified_server, untrusted_certified_client)
        assert_refused(url, certified_server)

def test_assert_refused_fails_when_the_server_lets_the_client_in(
        certified_server, untrusted_certified_client):
    # The server trusts the other org too: the client gets in, and
    # assert_refused must say so rather than pass.
    other_ca = (untrusted_certified_client.config / "known_clients" / "org.crt").read_text()
    (certified_server.config / "known_clients" / "other.crt").write_text(other_ca)
    with running_server(certified_server, whoami) as url:
        with pytest.raises(AssertionError, match="answered"):
            assert_refused(url, certified_server, untrusted_certified_client)

def test_assert_refused_detects_a_client_side_failure(
        certified_server, untrusted_certified_client):
    with running_server(certified_server, whoami) as url:
        with pytest.raises(AssertionError, match="client refused the server"):
            assert_refused(url, untrusted_certified_client, untrusted_certified_client)

def test_running_server_reports_a_server_that_cannot_start(certified_server):
    with socket.socket() as taken:
        taken.bind(("127.0.0.1", 0)) # bound, not listening: connects fail
        port = taken.getsockname()[1]
        start = time.monotonic()
        with pytest.raises(RuntimeError, match="exited before listening"):
            with running_server(certified_server, whoami, port):
                pass
        assert time.monotonic() - start < 10

def test_free_port_is_free() -> None:
    port = free_port()
    with socket.socket() as s:
        s.bind(("127.0.0.1", port))

def test_join_org(tmp_path, org_signer) -> None:
    member = make_identity(tmp_path / "member", "Member")
    key = member.identity().certificate.public_key()
    join_org(org_signer, member)

    cert = member.identity().certificate
    assert cert.public_key() == key
    cert.verify_directly_issued_by(org_signer.signer().certificate)
    org_pem = cert_to_pem(org_signer.signer().certificate)
    for d in ("known_clients", "known_servers"):
        assert [p.name for p in (member.config / d).iterdir()] == ["org.crt"]
        assert (member.config / d / "org.crt").read_text() == org_pem
    assert not (member.config / "CA.crt").exists()
    assert not (member.config / "CA.key").exists()

def test_set_org_refuses_a_certificate_for_another_key(tmp_path, org_signer) -> None:
    member = make_identity(tmp_path / "member", "Member")
    other = make_identity(tmp_path / "other", "Other")
    signer = org_signer.signer()
    from certified import CertInfo
    signed = signer.issue_cert(CertInfo.load(other.identity().create_csr()))
    with pytest.raises(ValueError, match="does not fit"):
        member.set_org(signed, signer.certificate)

def test_enroll_factory(enroll, org_signer) -> None:
    proxy = enroll("Proxy Identity", hosts=["127.0.0.1"])
    proxy.identity().certificate.verify_directly_issued_by(org_signer.signer().certificate)

@pytest.mark.parametrize("name", [
    encode.person_name("Pat Person"),
    encode.person_name("Pat Person", uname="pat"),
    encode.org_name("Some Org", "Some Unit"),
])
def test_name_from_cert_matches_name_from_peer(tmp_path, name) -> None:
    cert = Certified.new(name, encode.SAN(hosts=["localhost"]), tmp_path).identity().certificate
    with tempfile.NamedTemporaryFile(suffix=".pem") as f:
        f.write(cert.public_bytes(Encoding.PEM))
        f.flush()
        peer = ssl._ssl._test_decode_cert(f.name) # type: ignore[attr-defined]
    def outcome(f, arg):
        try:
            return f(arg)
        except KeyError:
            return KeyError
    assert outcome(name_from_cert, cert) == outcome(name_from_peer, peer)

def test_child_process_never_runs_the_parents_code() -> None:
    parent = os.getpid()
    def fail() -> None:
        raise RuntimeError("raised in the child")
    with child_process(fail) as pid:
        for _ in range(500):
            done, status = os.waitpid(pid, os.WNOHANG)
            if done == pid:
                break
            time.sleep(0.01)
        else:
            pytest.fail("the child did not exit")
    assert os.getpid() == parent
    assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 1
