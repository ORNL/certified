import os
import asyncio
from typing import Union, Optional, Tuple, List, Any, Dict
from urllib.parse import urlparse, urlunparse
from urllib.parse import ParseResult as URL
from contextlib import contextmanager, asynccontextmanager
from pathlib import Path, PurePosixPath
from datetime import datetime, timedelta, timezone
import ssl
import shutil
import logging
_logger = logging.getLogger(__name__)

import yaml # type: ignore[import-untyped]
from cryptography import x509
from cryptography.hazmat.primitives.serialization import load_pem_private_key
import biscuit_auth as bis

import certified.layout as layout
from .encode import (
    append_pseudonym,
    rfc4514name,
    get_is_ca,
    cert_key_to_biscuit_alg,
    cert_pubkey_to_biscuit_bytes,
    KeyType,
)
from .ca import CA, LeafCert
from .wrappers import ssl_context, configure_capath
from .blob import Pstr, PWCallback, Blob
from .models import TrustedService
from .serial import pem_to_cert, cert_to_pem, b64_to_cert, cert_to_b64
from .loki import capture_logs

try:
    import uvicorn
    # https://github.com/encode/uvicorn/discussions/2307
    from uvicorn.protocols.http.h11_impl import RequestResponseCycle
    responseCycleInit = RequestResponseCycle.__init__
    def monkey_patch_response_cycle(self,*k,**kw):
        responseCycleInit(self,*k,**kw)
        self.scope['transport'] = self.transport
    RequestResponseCycle.__init__ = monkey_patch_response_cycle # type: ignore[method-assign]
except ImportError:
    uvicorn = None # type: ignore[assignment]

try:
    import aiohttp
except ImportError:
    aiohttp = None # type: ignore[assignment]
try:
    import httpx # type: ignore[import-not-found]
except ImportError:
    httpx = None # type: ignore[assignment]

def replace_baseurl(url : URL, new_base : str) -> URL:
    """ Replace url's netloc with new_base,
        and prepend the path from new_base to url.path.

        Leaves all other parts of url unchanged.
    """
    new = urlparse(new_base)
    if new.scheme not in ("", url.scheme):
        raise ValueError("Cannot change protocol scheme.")
    if new.params != "":
        raise ValueError("URL must not contain params")
    if new.query != "":
        raise ValueError("URL must not contain query")
    if new.fragment != "":
        raise ValueError("URL must not contain fragment")

    # find host:port combination.
    host = new.hostname
    if host is None:
        raise ValueError("URL must define a hostname.")
    port = new.port
    if port is None:
        if new.netloc != new.hostname:
            raise ValueError("URL's netloc must define only a hostname and optional port.")
        port = url.port # keep any url port, if defined
    else:
        if new.netloc != f"{new.hostname}:{new.port}":
            raise ValueError("URL's netloc must define only a hostname and optional port.")
        if url.port is not None:
            raise ValueError("Cannot define port in both the server's url field and the server name.")

    # join the two paths with new at the left.
    if new.path == "":
        new_path = url.path
    else:
        new_path = str(PurePosixPath(new.path) / url.path.lstrip("/"))
    return URL(scheme   = url.scheme,
               netloc   = f"{host}:{port}" if port else host,
               path     = new_path,
               params   = url.params,
               query    = url.query,
               fragment = url.fragment)


class Certified:
    def __init__(self, certified_config : Optional[Pstr] = None):
        self.config = layout.config(certified_config)

    def signer(self):
        return CA.load(self.config / "CA")

    def identity(self):
        return LeafCert.load(self.config / "id")

    def lookup_server(self, name) -> Optional[TrustedService]:
        """ Check if the server is known.

            If so, return the service's config.
        """
        server = self.config / "known_servers" / f"{name}.yaml"
        if not server.exists():
            return None
        with open(server, "r", encoding="utf-8") as f:
            cfg = yaml.safe_load(f)
        return TrustedService.model_validate(cfg)

    def get_chain_from(self, auths : List[str]) -> Tuple[bytes, bytes]:
        """ Get a certificate chain from
            any of the signers to either "id.crt" (preferred)
            or "CA.crt" -> "id.crt" (second choice).

            Returns the appropriate end-entity certificate
            along with a concatenation of all the certificates
            in the chain.
        """
        signers = set(auths)
        if (self.config / "id").is_dir():
            for fname in (self.config / "id").iterdir():
                if fname.suffix != ".crt":
                    continue
                if fname.stem in signers:
                    # ee-cert signed directly by a signer, just return it.
                    _logger.debug("Found end-entity signature from %s", fname.name)
                    return fname.read_bytes(), b""

        if (self.config / "CA").is_dir():
            for fname in (self.config / "CA").iterdir():
                if fname.suffix != ".crt":
                    continue
                if fname.stem in signers:
                    # CA was signed by signer. Return my id.crt and the CA chain.
                    crt = (self.config / "id.crt").read_bytes()
                    _logger.debug("Found CA signature from %s", fname.name)
                    return crt, fname.read_bytes()

        # set-org writes the org-signed cert directly to id.crt (flat file) and
        # removes id/ and CA/.  Check whether id.crt's issuer matches a signer.
        id_crt_path = self.config / "id.crt"
        if id_crt_path.exists():
            id_cert = x509.load_pem_x509_certificate(id_crt_path.read_bytes())
            issuer_name = rfc4514name(id_cert.issuer)
            if issuer_name in signers:
                _logger.debug("Found org-signed id.crt issued by %s", issuer_name)
                return id_crt_path.read_bytes(), b""

        raise KeyError(f"Unable to find any certificate signed from any authorizers in ({signers}).")

    def ssl_context(self,
                    is_client : bool,
                    srv : Optional[TrustedService] = None,
                    require_client_cert : bool = True,
                   ) -> ssl.SSLContext:
        if srv is not None:
            if not is_client:
                raise ValueError("Must be client to use TrustedService cfg.")
        ctx = ssl_context(is_client, require_client_cert=False if not is_client and not require_client_cert else True)
        if not srv or len(srv.auths) == 0:
            _logger.debug("Will authenticate using id.crt")
            self.identity().configure_cert(ctx)
        else: # prefer a cert signed by an authority the server trusts
            try:
                crt, chain = self.get_chain_from(srv.auths)
                keyfile = self.config / "id.key"
                key  = Blob.read(keyfile)
                if not key.is_secret:
                    raise ValueError(f"{keyfile} has compromised file permissions.")
                LeafCert(crt, key.bytes(), chain_to_ca=[chain]).configure_cert(ctx)
            except KeyError:
                # No org-signed cert yet (e.g. during initial enrollment).
                # Present no client cert — Python ssl.CERT_OPTIONAL still
                # validates any cert the client sends, so sending an untrusted
                # self-signed cert would cause the server to abort the handshake.
                _logger.debug("No cert signed by %s found; connecting without client cert", srv.auths)
            
        if is_client:
            if srv is None or srv.cert is None:
                configure_capath(ctx, self.config/"known_servers")
            else:
                # Use the server's specific certificate.
                _logger.debug("Requiring specific certificate for known service at %s", srv.url)
                pem = cert_to_pem( b64_to_cert(srv.cert) )
                ctx.load_verify_locations(cadata=pem)
        else:
            configure_capath(ctx, self.config/"known_clients")
        return ctx

    def add_client(self,
                   name: Pstr,
                   cert: x509.Certificate,
                   overwrite: bool = False) -> None:
        """ Add the certificate to `known_clients`
            with the given name.
        """
        fname = self.config / "known_clients" / f"{str(name)}.crt"
        if not overwrite and fname.exists():
            raise FileExistsError(fname)
        fname.write_text(cert_to_pem(cert))

    def add_service(self,
                    name : Pstr,
                    srv  : TrustedService,
                    overwrite:bool = False) -> None:
        """ Add the certificate to `known_servers`
            with the given info.  See `TrustedService`
            for documentation on the attributes.
        """
        parse = urlparse(srv.url)
        if parse.netloc == "":
            raise ValueError("Service URL must define a hostname!")
        if parse.params != "":
            raise ValueError("Service URL must not use params.")
        if parse.query != "":
            raise ValueError("Service URL must not use query.")
        if parse.fragment != "":
            raise ValueError("Service URL must not use fragment.")

        fname = self.config / "known_servers" / f"{str(name)}.yaml"
        if not overwrite and fname.exists():
            raise FileExistsError(fname)
        fname.write_text( yaml.dump( srv.model_dump() ) )

    def add_identity(self,
                     signed_cert: x509.Certificate,
                     ca_cert: x509.Certificate,
                     overwrite: bool = False) -> None:
        """ Add the signed certificate to the `id/` subdirectory.
        Params:
            signed_cert: identity to add (to send to servers who recognize it)
            ca_cert: certificate that signed this identity
                     (will be used to name the signed identity)

        Returns: None

        Raises:
            ValueError: If the issuer name on the certificate does not match
                        the subject name of the issuer or the signature
                        algorithm is unsupported.
            TypeError: If the issuer does not have a supported public key
                       type.
            cryptography.exceptions.InvalidSignature: If the signature fails
                       to verify.
        """
        if get_is_ca(signed_cert):
            raise ValueError("Cannot use this ca certificate as a client identity.")

        # check that the ca_cert actually issued this certificate
        signed_cert.verify_directly_issued_by(ca_cert)

        xname = rfc4514name(ca_cert.subject)

        (self.config / "id").mkdir(exist_ok=True, parents=True)
        fname = self.config / "id" / f"{xname}.crt"
        if not overwrite and fname.exists():
            raise FileExistsError(fname)
        fname.write_text(cert_to_pem(signed_cert))

    def set_org(self,
                signed_cert: x509.Certificate,
                ca_cert: x509.Certificate) -> None:
        """ Become a member of the org whose CA is `ca_cert`.

        `signed_cert` (this identity's key, signed by `ca_cert`) replaces
        `id.crt`, and the org's CA becomes the only trust root for both
        clients and servers.  Removes this identity's own CA (`CA.crt`,
        `CA.key`, `CA/`), the `id/` directory and `known_*/self.crt`.

        Raises:
            ValueError: if `signed_cert` is not for this identity's key.
            cryptography.exceptions.InvalidSignature: if `ca_cert` did not
                       sign `signed_cert`.
        """
        cfg = self.config
        key = load_pem_private_key((cfg/"id.key").read_bytes(), None)
        if signed_cert.public_key() != key.public_key():
            raise ValueError("The signed certificate does not fit this identity's id.key.")
        signed_cert.verify_directly_issued_by(ca_cert)

        (cfg/"known_clients"/"org.crt").write_text(cert_to_pem(ca_cert))
        (cfg/"known_servers"/"org.crt").write_text(cert_to_pem(ca_cert))
        (cfg/"id.crt").write_text(cert_to_pem(signed_cert))
        if (cfg/"id").is_dir():
            shutil.rmtree(cfg/"id")
        for n in ["CA.key", "CA.crt"]:
            try:
                os.remove(cfg/n)
            except FileNotFoundError:
                pass
        if (cfg/"CA").is_dir():
            shutil.rmtree(cfg/"CA")
        for n in ["known_servers", "known_clients"]:
            try:
                os.remove(cfg/n/"self.crt")
            except FileNotFoundError:
                pass

    def lookup_public_key(self, kid: int) -> bis.PublicKey:
        # FIXME: use key serial numbers
        pub = self.signer().pubkey
        alg = cert_key_to_biscuit_alg(pub)
        raw = cert_pubkey_to_biscuit_bytes(pub)
        if alg is None or raw is None:
            raise TypeError(
                f"Key type {type(pub).__name__} is not supported "
                "for biscuit verification (supported: ed25519, secp256r1)"
            )
        return bis.PublicKey.from_bytes(raw, alg=alg)  # type: ignore

    #def biscuit(self, token : str) -> bis.Biscuit:
    #    return bis.Biscuit.from_base64(token, self.lookup_public_key)

    @classmethod
    def new(cls,
            name : x509.Name,
            san : x509.SubjectAlternativeName,
            certified_config : Optional[Pstr] = None,
            key_type : KeyType = KeyType.ed25519,
            overwrite : bool = False,
           ) -> "Certified":
        """ Create a new CA and identity certificate
        
        Args:
          name: the distinguished name for the signing key
          san:   subject alternate name fields for the entity certificate
          certified_config: base directory to output the new identity
          overwrite: if True, any existing files will be deleted first
        """
        ca    = CA.new(append_pseudonym(name, "Signing Certificate"), key_type=key_type)
        ident = ca.leaf_cert(name, san, key_type=key_type)

        cfg = layout.config(certified_config, False)
        if overwrite: # remove existing config!
            try:
                shutil.rmtree(cfg)
            except FileNotFoundError:
                pass
        else:
            try:
                cfg.rmdir() # only succeeds if dir. is empty
            except FileNotFoundError: # not created yet - OK
                pass
            except OSError:
                if any(cfg.iterdir()): # has files.
                    raise FileExistsError(cfg)
        cfg.mkdir(exist_ok=True, parents=True)

        ca.save(cfg / "CA", False)
        ident.save(cfg / "id", False)

        (cfg/"known_servers").mkdir()
        (cfg/"known_clients").mkdir()
        shutil.copy(cfg/"CA.crt", cfg/"known_servers"/"self.crt")
        shutil.copy(cfg/"CA.crt", cfg/"known_clients"/"self.crt")
        return cls(cfg)

    @asynccontextmanager
    async def ClientSession(self, base_url: str = "", **kws):
        """ Create an aiohttp.ClientSession context
            that includes the current identity within
            its ssl context (connector=...).
        """
        if aiohttp is None:
            raise ImportError("aiohttp is not available.")

        # Check whether this server corresponds to a known host.
        url = urlparse(base_url)
        if url.port is not None and url.netloc != f"{url.hostname}:{url.port}":
            raise ValueError("URL's netloc must define only a hostname and port.")

        srv = self.lookup_server(url.hostname)
        if srv:
            url = replace_baseurl(url, srv.url)

        new_base = urlunparse(url)
        if srv:
            _logger.debug("Replaced %s with %s", base_url, new_base)

        ssl_ctx = self.ssl_context(True, srv)
        #conn = aiohttp.TCPConnector(ssl_context=ssl_ctx)
        conn = aiohttp.TCPConnector(ssl=ssl_ctx)
        async with aiohttp.ClientSession(base_url = new_base,
                                         connector = conn,
                                         **kws) as client:
            yield client

    @contextmanager
    def Client(self, base_url : str = "", headers : Dict[str,str] = {}):
        """ Create an httpx.Client context
            that includes the current identity within
            its ssl context.

            Use this for synchronous code. For async code see
            [`AsyncClient`][certified.cert.Certified.AsyncClient] (httpx) or
            [`ClientSession`][certified.cert.Certified.ClientSession] (aiohttp).
        """
        if httpx is None:
            raise ImportError("httpx is not available.")

        # Check whether this server corresponds to
        # a known host.
        url = urlparse(base_url)
        if url.port is not None and url.netloc != f"{url.hostname}:{url.port}":
            raise ValueError("URL's netloc must define only a hostname and port.")

        srv = self.lookup_server(url.hostname)
        if srv:
            url = replace_baseurl(url, srv.url)

        new_base = urlunparse(url)
        if srv:
            _logger.debug("Replaced %s with %s", base_url, new_base)

        ssl_ctx = self.ssl_context(True, srv)
        with httpx.Client(base_url = new_base,
                          headers = headers,
                          verify = ssl_ctx) as client:
            yield client

    @asynccontextmanager
    async def AsyncClient(self, base_url : str = "", headers : Dict[str,str] = {}):
        """ Create an httpx.AsyncClient context
            that includes the current identity within
            its ssl context.

            Use this for async code when you need an `httpx.AsyncClient` —
            for example when integrating with frameworks such as A2A, LangChain,
            or any library that accepts `httpx.AsyncClient` directly.

            For aiohttp-based async code (e.g. existing tests or WebSocket
            support) use [`ClientSession`][certified.cert.Certified.ClientSession]
            instead.

            Example:
            ```python
            cert = Certified()
            async with cert.AsyncClient("https://my-api:8443") as http:
                r = await http.get("/notes")
                r.raise_for_status()
                print(r.json())
            ```
        """
        if httpx is None:
            raise ImportError("httpx is not available.")

        url = urlparse(base_url)
        if url.port is not None and url.netloc != f"{url.hostname}:{url.port}":
            raise ValueError("URL's netloc must define only a hostname and port.")

        srv = self.lookup_server(url.hostname)
        if srv:
            url = replace_baseurl(url, srv.url)

        new_base = urlunparse(url)
        if srv:
            _logger.debug("Replaced %s with %s", base_url, new_base)

        ssl_ctx = self.ssl_context(True, srv)
        async with httpx.AsyncClient(base_url = new_base,
                                     headers = headers,
                                     verify = ssl_ctx) as client:
            yield client

    def serve(self,
              app : Any,
              url_str : str,
              loki : Optional[Pstr] = None,
              get_passwd : PWCallback = None,
              require_client_cert : bool = True,
              timeout_graceful_shutdown : Optional[int] = 5) -> None:
        """Serve an ASGI app over mTLS until SIGINT or SIGTERM.

        On shutdown, open responses (such as event streams) get
        `timeout_graceful_shutdown` seconds to finish before they are
        cancelled.  None waits for them indefinitely.
        """
        cfg = self.config
        url = urlparse(url_str)

        if url.scheme == "https":
            if url.hostname is None:
                raise ValueError("URL must define a hostname.")
            if url.port is None:
                raise ValueError("URL must define a port.")
            if url.netloc != f"{url.hostname}:{url.port}":
                raise ValueError("URL's netloc must define only a hostname and port.")
            if url.path != "":
                raise ValueError("Cannot serve a sub-path.")
            if url.params != "":
                raise ValueError("Cannot handle URL parameters.")
            if url.query != "":
                raise ValueError("Cannot serve specific query.")
            if url.fragment != "":
                raise ValueError("Cannot serve specific fragment")

            if uvicorn is None:
                raise ImportError("uvicorn is not available.")

            config = uvicorn.Config(
                        app,
                        host = url.hostname,
                        port = url.port,
                        log_level = "info",
                        #ssl_cert_reqs = ssl.VerifyMode.CERT_REQUIRED,
                        #ssl_ca_certs  = cfg/"known_clients", # type: ignore[arg-type]
                        #ssl_certfile  = cfg/"id.crt",
                        #ssl_keyfile   = cfg/"id.key", # type: ignore[arg-type]
                        #ssl_keyfile_password = get_passwd, # type: ignore[arg-type]
                        http = "h11",
                        timeout_graceful_shutdown = timeout_graceful_shutdown)


            config.load() # https://github.com/encode/uvicorn/discussions/2339
            _logger.debug("Using Certified's custom ssl context.")
            config.ssl = self.ssl_context(False, require_client_cert=require_client_cert)

            capture_logs(str(app), loki)
            server = uvicorn.Server(config)
            asyncio.run( server.serve() )
        else:
            raise ValueError(f"Unsupported URL scheme: {url.scheme}")
