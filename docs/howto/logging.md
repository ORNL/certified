# Rich JSON logging

`certified serve` runs your application through uvicorn, which provides basic
access logs.  To get structured JSON logs that include the client's certificate
common name, response time, and request details, add the `certified` logging
middleware.

## Add the middleware

```python
import logging
_logger = logging.getLogger(__name__)

from fastapi import FastAPI
app = FastAPI()

try:
    from certified.formatter import log_request
    app.middleware("http")(log_request)
except ImportError:
    pass  # certified not installed, skip rich logging
```

The `try/except` keeps the application importable without `certified` installed
(useful for local development without mTLS).

## Keep secrets out of the log

`log_request` logs the whole query string. If secrets travel in the URL, as a
`?token=…` link does, build the middleware with `access_logger` instead:

```python
from certified.formatter import access_logger
app.middleware("http")(access_logger(query="keys"))                 # names only
app.middleware("http")(access_logger(redact={"token"}))             # token=…
app.middleware("http")(access_logger(query="none"))                 # no query
```

`redact` names are matched case-insensitively. The URL fragment is logged only in
the default `"full"` mode. Of the request headers, only `Host`, `User-Agent` and
`Accept` are logged; `Authorization` and `Cookie` never are.

## Apps that start uvicorn themselves

`certified serve` prints access records as JSON. An app that builds its own
`uvicorn.Config` gets the same output with:

```python
from certified import formatter
formatter.install()   # certified.access → stderr, one JSON object per line
```

`install` stops the logger from propagating, so a root handler does not print
each record twice.

## Forward logs to Loki

Pass a Loki config file when starting the server:

```bash
certified serve --loki loki.json my_api.server:app
```

`loki.json`:
```json
{
  "url":    "https://logs-prod-00x.grafana.net/loki/api/v1/push",
  "user":   "1111",
  "passwd": "long-b64-password"
}
```

The `url`, `user`, and `passwd` fields correspond to the
[`LokiConfig`](../reference/models.md#lokiconfig) model.

## What gets logged

Each request produces a structured JSON log entry containing:

- Client certificate common name / UID
- Remote address
- HTTP method and path
- Response status code
- Response time

For more on Loki setup see the
[Grafana Loki documentation](https://grafana.com/docs/loki/latest/setup/).
