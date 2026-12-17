# Trust a client

Add a certificate to `known_clients/` so the server accepts connections from
that identity (or any identity signed by that CA).

## Trust a CA (recommended)

Adding a CA certificate trusts all end-entity certificates it signs, including
future ones.  This is the typical choice for granting access to an org's users:

```bash
# Copy the client org's CA cert to your known_clients
cp /path/to/client_ca.pem \
   $VIRTUAL_ENV/etc/certified/known_clients/client-org.crt
```

Or via the CLI:

```bash
certified add-client client-org /path/to/client_ca.pem \
    --config $VIRTUAL_ENV/etc/certified
```

## Trust a specific end-entity

!!! warning
    TLS validation does not permit trusting self-signed end-entity certificates
    directly.  To trust a specific person, add their CA cert instead.

## Using the introduction workflow instead

For cross-org access, the [`introduce` / `add-intro`](introduce.md) workflow
is easier: the signer runs `introduce` and the subject runs `add-intro`, which
installs the signed cert on the subject's side.  On the *server* side, the
server already trusts all certs signed by its own CA; to additionally trust
an external client, add that client's CA:

```bash
certified add-client external-org external_ca.pem \
    --config $VIRTUAL_ENV/etc/certified
```

## Revoke a client

A server checks revocation when its `known_clients/` holds certificate
revocation lists: PEM files named `*.crl`. A CA signs one with
`CA.issue_crl`:

```python
from cryptography.hazmat.primitives.serialization import Encoding
crl = ca.issue_crl([revoked_serial], next_update=timedelta(days=7))
(known_clients / "client-org.crl").write_bytes(crl.public_bytes(Encoding.PEM))
```

Once any `*.crl` is present, every client certificate is checked, and a
client is refused unless its issuer has a current CRL here. Give every CA
in `known_clients/` a CRL, and replace each before its `next_update`.
The server logs a warning naming the CAs without one. Restart the server
to load new lists.

## Authorisation

`add-client` controls *authentication* — who is allowed to connect.
What a connected client is *permitted to do* is handled separately by the
biscuit layer.  See [Authorization Model](../concepts/authz.md).
