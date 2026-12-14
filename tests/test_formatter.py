"""Access logging: missing headers, query capture, install()."""
import io
import json
import logging

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from certified import formatter
from certified.formatter import access_logger, filter_query, log_request

def make_client(middleware) -> TestClient:
    app = FastAPI()
    app.middleware("http")(middleware)
    @app.get("/x")
    def x():
        return {"ok": True}
    return TestClient(app)

def access_records(caplog):
    return [r.extra_info for r in caplog.records if r.name == "certified.access"]

def test_missing_headers_do_not_fail_the_request(caplog) -> None:
    client = make_client(log_request)
    del client.headers["user-agent"]
    del client.headers["accept"]
    with caplog.at_level(logging.INFO, logger="certified.access"):
        r = client.get("/x")
    assert r.status_code == 200
    info = access_records(caplog)[-1]
    assert info["user-agent"] == "" and info["accept"] == ""

def test_default_logs_full_query(caplog) -> None:
    client = make_client(log_request)
    with caplog.at_level(logging.INFO, logger="certified.access"):
        client.get("/x?token=s3cret&after=2")
    info = access_records(caplog)[-1]
    assert info["query"] == "token=s3cret&after=2"
    assert "fragment" in info

def test_redact(caplog) -> None:
    client = make_client(access_logger(redact={"token"}))
    with caplog.at_level(logging.INFO, logger="certified.access"):
        client.get("/x?TOKEN=s3cret&after=2")
    assert access_records(caplog)[-1]["query"] == "TOKEN=…&after=2"

def test_keys_only(caplog) -> None:
    client = make_client(access_logger(query="keys"))
    with caplog.at_level(logging.INFO, logger="certified.access"):
        client.get("/x?token=s3cret&after=2")
    info = access_records(caplog)[-1]
    assert info["query"] == "token&after"
    assert "fragment" not in info

def test_no_query(caplog) -> None:
    client = make_client(access_logger(query="none"))
    with caplog.at_level(logging.INFO, logger="certified.access"):
        client.get("/x?token=s3cret")
    info = access_records(caplog)[-1]
    assert "query" not in info and "fragment" not in info

def test_unknown_mode_raises_at_setup() -> None:
    with pytest.raises(ValueError):
        access_logger(query="some") # type: ignore[arg-type]

def test_filter_query_edges() -> None:
    assert filter_query("", "keys") == ""
    assert filter_query("flag&token", "full", {"token"}) == "flag&token"
    assert filter_query("a%20b=1", "full", {"a b"}) == "a%20b=…"

def test_credentials_are_never_logged(caplog) -> None:
    client = make_client(log_request)
    with caplog.at_level(logging.INFO, logger="certified.access"):
        client.get("/x", headers={"Authorization": "Bearer AUTHSECRET",
                                  "Cookie": "session=COOKIESECRET"})
    text = json.dumps(access_records(caplog)[-1])
    assert "AUTHSECRET" not in text and "COOKIESECRET" not in text

def test_install_prints_each_record_once() -> None:
    root = io.StringIO()
    root_handler = logging.StreamHandler(root)
    logging.getLogger().addHandler(root_handler)
    log = logging.getLogger("certified.test_install")
    try:
        first, out = io.StringIO(), io.StringIO()
        formatter.install("certified.test_install", stream=first)
        formatter.install("certified.test_install", stream=out)
        log.info("hello")
        lines = out.getvalue().splitlines()
        assert len(lines) == 1
        assert json.loads(lines[0])["message"] == "hello"
        assert first.getvalue() == "" and root.getvalue() == ""
    finally:
        logging.getLogger().removeHandler(root_handler)
        log.handlers.clear()
        log.propagate = True
