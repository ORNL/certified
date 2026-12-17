"""Certificate issuance: validity, extended key usage, CSR checks."""
import datetime
import json
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID
from cryptography.hazmat.primitives.serialization import Encoding
from typer.testing import CliRunner

from certified import encode, CA, CertInfo, Certified
from certified.blob import PublicBlob, PrivateBlob
from certified.certified import app
from certified.serial import b64_to_cert

DAY = datetime.timedelta(days=1)
runner = CliRunner()

def utcnow() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)

def short_ca(lifetime: datetime.timedelta) -> CA:
    """A root CA that expires after `lifetime`."""
    key = encode.PrivIface(encode.KeyType.ed25519).generate()
    info = CertInfo(encode.org_name("Short Org", "Short Unit"), None,
                    key.public_key(), is_ca=True, not_after=lifetime)
    cert = info.build(None, path_length=1).sign(key, None) # type: ignore[arg-type]
    return CA(PublicBlob(cert).bytes(), PrivateBlob(key).bytes())

def leaf_info() -> CertInfo:
    key = encode.PrivIface(encode.KeyType.ed25519).generate()
    return CertInfo(encode.person_name("Leaf Person"),
                    encode.SAN(hosts=["localhost"]), key.public_key())

def lifetime(cert: x509.Certificate) -> datetime.timedelta:
    return cert.not_valid_after_utc - cert.not_valid_before_utc

def test_default_lifetime_is_clamped_to_issuer() -> None:
    ca = short_ca(30*DAY)
    cert = ca.issue_cert(leaf_info())
    assert cert.not_valid_after_utc <= ca.certificate.not_valid_after_utc
    assert lifetime(cert) < 31*DAY

def test_explicit_not_after_is_clamped_to_issuer() -> None:
    ca = short_ca(30*DAY)
    cert = ca.issue_cert(leaf_info(), not_after=utcnow() + 365*DAY)
    assert cert.not_valid_after_utc == ca.certificate.not_valid_after_utc

def test_default_lifetime_under_long_ca() -> None:
    ca = CA.new(encode.org_name("Long Org", "Long Unit"))
    cert = ca.issue_cert(leaf_info())
    assert abs(lifetime(cert) - 365*DAY) < DAY

def test_info_not_after_timedelta_is_used() -> None:
    # The pattern cert-manager uses: a lifetime set on the CertInfo.
    ca = CA.new(encode.org_name("Org", "Unit"))
    info = leaf_info()
    info.not_after = DAY
    cert = ca.issue_cert(info)
    assert abs(lifetime(cert) - DAY) < datetime.timedelta(minutes=1)

def test_argument_overrides_info() -> None:
    ca = CA.new(encode.org_name("Org", "Unit"))
    info = leaf_info()
    info.not_after = DAY
    cert = ca.issue_cert(info, not_after=utcnow() + 2*DAY)
    assert abs(lifetime(cert) - 2*DAY) < datetime.timedelta(minutes=1)

def test_naive_datetime_is_utc() -> None:
    ca = CA.new(encode.org_name("Org", "Unit"))
    end = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None) + 3*DAY
    cert = ca.issue_cert(leaf_info(), not_after=end)
    assert cert.not_valid_after_utc.replace(tzinfo=None) == end.replace(microsecond=0)

def test_validity_outside_issuer_raises() -> None:
    ca = short_ca(DAY)
    with pytest.raises(ValueError):
        ca.issue_cert(leaf_info(), not_before=2*DAY)

def eku(cert: x509.Certificate) -> set:
    return set(cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value)

def test_default_eku_has_no_code_signing() -> None:
    ca = CA.new(encode.org_name("Org", "Unit"))
    leaf = ca.leaf_cert(encode.person_name("P"), encode.SAN(hosts=["localhost"]))
    assert eku(leaf.certificate) == {ExtendedKeyUsageOID.CLIENT_AUTH,
                                     ExtendedKeyUsageOID.SERVER_AUTH}

def test_code_signing_on_request() -> None:
    ca = CA.new(encode.org_name("Org", "Unit"))
    want = x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CODE_SIGNING])
    leaf = ca.leaf_cert(encode.person_name("P"), encode.SAN(hosts=["localhost"]),
                        ext_key_usage=want)
    assert eku(leaf.certificate) == {ExtendedKeyUsageOID.CODE_SIGNING}

def tampered_csr_pem() -> bytes:
    """A CSR whose signature does not verify."""
    ca = CA.new(encode.org_name("Org", "Unit"))
    leaf = ca.leaf_cert(encode.person_name("P"), encode.SAN(hosts=["localhost"]))
    der = bytearray(leaf.create_csr().public_bytes(Encoding.DER))
    der[-1] ^= 1 # last byte of the signature
    csr = x509.load_der_x509_csr(bytes(der))
    assert not csr.is_signature_valid
    return csr.public_bytes(Encoding.PEM)

def test_bad_csr_signature_raises(tmp_path: Path) -> None:
    csr = x509.load_pem_x509_csr(tampered_csr_pem())
    with pytest.raises(ValueError):
        CertInfo.load(csr)

def test_bad_csr_signature_raises_under_O(tmp_path: Path) -> None:
    f = tmp_path / "bad.csr"
    f.write_bytes(tampered_csr_pem())
    probe = subprocess.run([sys.executable, "-O", "-c", "assert False"])
    assert probe.returncode == 0, "python -O did not strip asserts"
    code = ("import sys; from cryptography import x509; from certified import CertInfo\n"
            f"csr = x509.load_pem_x509_csr(open({str(f)!r}, 'rb').read())\n"
            "try:\n    CertInfo.load(csr)\nexcept ValueError:\n    sys.exit(0)\n"
            "sys.exit(3)\n")
    assert subprocess.run([sys.executable, "-O", "-c", code]).returncode == 0

def test_get_ident_csr_introduce(tmp_path: Path) -> None:
    subj, signer = tmp_path / "subject", tmp_path / "signer"
    Certified.new(encode.person_name("Subject"), encode.SAN(hosts=["localhost"]), subj)
    Certified.new(encode.org_name("Signer Org", "Unit"), encode.SAN(hosts=["localhost"]), signer)

    r = runner.invoke(app, ["get-ident", "--csr", "--config", str(subj)])
    assert r.exit_code == 0, r.output
    assert r.stdout.startswith("-----BEGIN CERTIFICATE REQUEST-----")
    (tmp_path / "id.csr").write_text(r.stdout)

    r = runner.invoke(app, ["introduce", str(tmp_path / "id.csr"), "--config", str(signer)])
    assert r.exit_code == 0, r.output
    signed = b64_to_cert(json.loads(r.stdout)["signed_cert"])
    assert signed.public_key() == Certified(subj).identity().certificate.public_key()

def test_get_ident_certificate_still_introduced(tmp_path: Path) -> None:
    subj, signer = tmp_path / "subject", tmp_path / "signer"
    Certified.new(encode.person_name("Subject"), encode.SAN(hosts=["localhost"]), subj)
    Certified.new(encode.org_name("Signer Org", "Unit"), encode.SAN(hosts=["localhost"]), signer)
    r = runner.invoke(app, ["get-ident", "--config", str(subj)])
    assert r.exit_code == 0
    (tmp_path / "id.b64").write_text(r.stdout)
    r = runner.invoke(app, ["introduce", str(tmp_path / "id.b64"), "--config", str(signer)])
    assert r.exit_code == 0, r.output

def test_introduce_refuses_tampered_csr(tmp_path: Path) -> None:
    signer = tmp_path / "signer"
    Certified.new(encode.org_name("Signer Org", "Unit"), encode.SAN(hosts=["localhost"]), signer)
    (tmp_path / "bad.csr").write_bytes(tampered_csr_pem())
    r = runner.invoke(app, ["introduce", str(tmp_path / "bad.csr"), "--config", str(signer)])
    assert r.exit_code == 1
    assert isinstance(r.exception, ValueError)
