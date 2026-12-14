# TODO

Cross-reference of code issues found during docs audit and open roadmap items.

---

## Code TODOs / incomplete features

- **`cert.py:237`** — `lookup_public_key()` FIXME: ignores `kid` and always returns the
  signer's key. Will silently break when multiple signing keys are present. Fix: index by
  key serial number from the biscuit token root block.

- **`certified.py:173`** — TODO: validate that the cert passed to `add_client` is a CA
  cert (self-signed end-entities cannot be TLS clients; currently any cert is accepted).

- **`certified.py:215`** — TODO: validate that the `name` argument to `add_service` is a
  valid `host[:port]` string. Currently any string is accepted silently.

- **`certified.py:461`** — TODO: add `list` subcommands to show known clients and servers
  with their key types and fingerprints. (Related roadmap item: v1.2.0 "interface for
  showing configuration contents".)

- **`models.py`** — `TrustedClient.cert` is typed `str` with no validator enforcing
  base64-DER format. A pydantic validator would catch misconfigured YAML early.

- **`cert.py:293-300`** — comment cites a 2012 CPython bug requiring a temp file for
  `load_cert_chain`. Worth checking whether this workaround is still needed in Python 3.10+.

- **`ca.py:126-155`** — docstring example for `sign_biscuit` is not valid Python: missing
  imports for `BiscuitBuilder`, `datetime`, `timezone`, `timedelta`. Fix or replace with a
  pointer to `tests/test_biscuit_bridge.py`.

---

## Roadmap

### v1.3.1 — fixes, backward-compatible (done)
- [x] `fixes.md` 1–9 and the `formatter.py` items (headers, query capture, `install`).
  #10 waits for 1.6.0: it needs a new dependency.
- [x] fixes #1: `not_before`/`not_after` are `CertInfo` fields (datetime or timedelta);
  cert-manager's `info.not_after = timedelta(...)` is now honoured. `__slots__` waits for 1.4.0.
- [x] fixes #3: `introduce` accepts `get-ident`'s certificate as before; `get-ident --csr`
  emits a CSR whose signature `introduce` checks.
- [x] fixes #8: key-type guidance in `docs/howto/init.md` and `--key-type` help.

### v1.3.2 — test helpers (done)
- [x] `certified.testing`: `running_server`, `assert_refused`, `make_identity`, `join_org`,
  `free_port`, and the fixtures from `/src/cert-pattern` (opt in with
  `pytest_plugins = ["certified.testing"]`). `docs/howto/testing.md`.
- [x] `Certified.set_org` (the CLI's `set-org` calls it); `fast.name_from_cert`.
- [x] `certified.test.child_process`: the child exits when `fn` raises, and is reaped.

### v1.4.0 — x509 authn only
- [ ] Drop biscuit. biscuit-python 0.4.0, the latest, has wheels only up to cp313. On 3.14
  its Rust build from source fails (on other Linux hosts and in GitHub CI). Remove: `ca.sign_biscuit`,
  `cert.lookup_public_key` (and its FIXME above),
  the biscuit helpers in `encode.py`, `BiscuitAuthz`/`Critic` in `fast.py`, the biscuit
  fields in `models.py`, `tests/test_biscuit_bridge.py`, and docs (`concepts/authz.md`,
  `keys.md`, `howto/a2a.md`, `add-client.md`, `reference/fast.md`, README). Keep
  `fast.name_from_peer`, which cert-manager uses. Point to token libraries for authz.
- [ ] `__slots__` on `CertInfo`
- [ ] Default key type P-384 (`secp384r1`) for CA, leaf and the CLI (`certified.py:102`,
  `ca.py:170/209`), decided 2026-12-14. This waits for 1.4.0 because biscuit signing accepts
  only Ed25519 and P-256 CA keys (`ca.py:155-160`). Before it ships, sign with a hash matched
  to the curve: SHA-384 for P-384, SHA-512 for P-521. Today `encode.py:72-93` uses SHA-256
  for every EC key.
- [ ] CI and test coverage of the core: issue, introduce/add-intro, mTLS serve and client
  (`cross_chain.py` is a start)
- [ ] Better documentation for `known_servers` config format
- [ ] Show the algorithms in use, with no new packages and no system configuration:
  - access log: TLS version, cipher suite, and the peer certificate's key type and
    signature algorithm, read from the transport's `ssl_object`
    (`getpeercert(binary_form=True)`); `formatter.py:102` logs only the cipher today
  - `serve` startup and client connect: own and CA key types, `ssl.OPENSSL_VERSION`,
    cryptography's OpenSSL version, and `OPENSSL_CONF` when it is set
  - the key-exchange group is not available from Python 3.13: log it as unknown rather
    than leave it out
  - tests: report the same fields for every handshake, and run them for each key type

### v1.5.0 — post-quantum (target 2027-01-01)
Follow CNSA 2.0 where possible, without being bound by it. The evidence and the open
questions are in `~/src/tls-profiles/README.md`; settle them there before changing certified.
- [ ] ML-DSA key types (`mldsa44/65/87`) in `KeyType`, `PrivIface`, `CertInfo.load`
  (`cert_info.py:92`) and `cert_base.py:75`; ML-DSA signs with `hash=None`
- [ ] Supported key-exchange groups: `SecP384r1MLKEM1024` (transitional) and `MLKEM1024`.
  They can only be set through an OpenSSL config (`tls-profiles/conf/transition.cnf`):
  Python has no per-context API for groups. A peer on default settings cannot connect to
  either one, in either direction, so a group of hosts adopts them together. Decide whether
  certified ships the profile and how `serve` and the clients load it.

### v1.6.0
- [ ] `fixes.md` #10 / `inbox/advertise_cas.md`: advertise client CAs. Python `ssl` has
  no call for it, so this needs pyOpenSSL or ctypes. Decide on the dependency first.
- [ ] Interface for showing configuration contents (`certified list clients`, `certified list services`)
- [ ] Warn if `id.crt` SAN does not contain the service's hostname (SSL will fail at
  connect time with a confusing error; catching it at `certified init` or `add-intro` time
  is much friendlier)
- [ ] More helpful error messages throughout (especially SSL handshake failures — surface
  which cert was rejected and why)
- [ ] Log all certificates signed and revoked; evaluate CSR workflow
- [ ] Support nng TLS sockets
- [ ] Support gRPC library
- [ ] Demo presentations / lessons learned docs

### v1.7.0
- [ ] Key rotation features and docs

---

## Already resolved (this session)

- `ca.py:149` — hard-coded `Ed25519` assertion in `sign_biscuit()` replaced with
  `cert_key_to_biscuit_alg()` / `cert_privkey_to_biscuit_bytes()` (authz branch).
- `cert.py` — `lookup_public_key()` updated to use translation functions for secp256r1
  support (authz branch).
- All cert-level scope references removed from models, cert.py, certified.py, docs (authz branch).
