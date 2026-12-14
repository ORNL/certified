# Test an mTLS service

An mTLS route is only proven when three callers are tried against it:

1. a client enrolled in the server's org gets in;
2. a real certified client from **another** org is refused;
3. a client with no certificate is refused.

`certified.testing` provides the identities, a forked server and the
refusal check for this. It needs the `http` extra and pytest, and works on
Unix only (the server is forked).

## Enable the fixtures

In your `tests/conftest.py`:

```python
pytest_plugins = ["certified.testing"]
```

| Fixture | What it is |
|---|---|
| `org_signer` | The org. Its CA signs the other identities. |
| `certified_server` | A server identity enrolled in `org_signer`. |
| `certified_client` | A client identity enrolled in `org_signer`. |
| `untrusted_certified_client` | A real identity enrolled in a different org. |
| `enroll` | A factory: `enroll("Name", hosts=[...])` makes one more identity in `org_signer`. |

Each is a `Certified` whose config directory lives under the test's
`tmp_path`, so tests never touch a real identity.

## The three-way test

```python
from certified.testing import running_server, assert_refused
from myservice import build_app

def test_route(certified_server, certified_client, untrusted_certified_client):
    with running_server(certified_server, build_app()) as url:
        with certified_client.Client(url) as cl:
            assert cl.get("/my-route").status_code == 200
        assert_refused(url, certified_server, untrusted_certified_client)
        assert_refused(url, certified_server)        # no certificate
```

`running_server(cert, app)` serves the ASGI app as `cert` on a free
port, in a forked process, and yields the base URL once it is listening.
When the block ends it stops and reaps the server. If the server dies
before listening (a bad app, a port in use), it raises `RuntimeError` at
once rather than waiting out a timeout; the child's traceback is printed.

## Why `assert_refused` and not `pytest.raises`

The tempting version of check 2 is:

```python
with untrusted_certified_client.Client(url) as cl:
    with pytest.raises(httpx.ConnectError):
        cl.get("/my-route")
```

It passes even if the server lets everyone in. The untrusted client does
not trust the server's org either, so the *client* aborts the handshake
before the server is asked anything.

`assert_refused(url, server, client)` connects with a client that trusts
the server's own certificate, so only the server can refuse. It returns
the error the client saw, and raises `AssertionError` in two cases:

- the server answered: the route is open to that client;
- the client refused the server: the test is set up wrong, usually
  because `server` is not the identity behind `url`.

The refusal is reported as the connection closing: uvicorn drops it
without a TLS alert.

## Identities without fixtures

```python
from certified.testing import make_identity, join_org

org = make_identity(tmp_path / "org", "My Org")
svc = make_identity(tmp_path / "svc", "My Service", hosts=["127.0.0.1"])
join_org(org, svc)
```

`join_org(org, member)` does in-process what the CLI does across two
machines: `get-ident --csr` on the member, `introduce` on the org, and
`set-org --overwrite` on the member. Afterwards the member's own CA is
gone and the org's CA is its only trust root.

## Naming a client in tests

Services that admit clients by name (`uid:…` or `cn:…`, as
`certified.fast.get_clientname` reports it) can compute the name a test
client will have:

```python
from certified.fast import name_from_cert
name = name_from_cert(certified_client.identity().certificate)
```

## Other helpers

- `free_port()`: a port nothing is listening on, for servers you start
  yourself.
- `certified.test.child_process(fn, ...)`: run any function in a forked
  child for the duration of a `with` block; the child is stopped and
  reaped afterwards.
