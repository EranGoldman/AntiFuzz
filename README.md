# AntiFuzz

[![CI](https://github.com/EranGoldman/AntiFuzz/actions/workflows/ci.yml/badge.svg)](https://github.com/EranGoldman/AntiFuzz/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

A three-layer 404 handler and anti-scanner fuzzer for Flask.

Bots and browsers both get a 404. They should not get the same one. AntiFuzz
decides in a fixed order: machines first, humans second, repeat offenders last.

> **Scope, stated plainly:** AntiFuzz is a noise-reduction layer for automated
> path probes. It is **not** a WAF, **not** a rate limiter, and **not** a
> substitute for either. It does not stop a determined attacker; it makes mass,
> low-effort probing unrewarding. Your origin application still has to enforce
> its own authorisation and input validation.

**Status:** pre-1.0, not yet on PyPI, configuration names may still change.
Read [Known limitations](#known-limitations) before deploying — especially the
first two items.

## The three layers

| Order | Audience | Response |
| ----- | -------- | -------- |
| 1 | API clients (`/api`, `Accept: application/json`) | `404` and `{"error": "Not found"}` — never HTML, never a fuzzer |
| 2 | A human's first miss | Standalone HTML 404 with clear navigation and an optional joke |
| 3 | A client that keeps probing | `text/plain` noise or a random decoy page (see honeypots) |

Layer 1 always wins: JSON clients are answered before any counter is touched, so
`fetch()` callers never receive an HTML page or a redirect.

### Layer 3 honeypots

A repeat HTML probe gets one of four decoys, picked at random per response, so a
scanner that re-requests a path never sees the same body twice:

| Template | What the scanner sees | Status |
| -------- | --------------------- | ------ |
| `random_text` | Absurd sentence plus hex noise, `text/plain` | `200` / `403` / `404` |
| `admin_page` | Decoy operations console: fake metrics, dummy activity rows, disabled controls | `200` / `403` |
| `login_page` | Decoy sign-in form (username, password, remember me) | `200` / `401` |
| `file_upload` | Decoy upload utility with a file picker | `200` |

Constrain the set with `ANTIFUZZ_HONEYPOT_TEMPLATES=admin_page,login_page`.

**Every decoy is inert.** No uploaded file is written to disk, no submitted
credential is read or stored, no session or cookie is created, and no template
references an external host — CSS is inline and there is no `<script>` tag at
all. The login form posts to `/__antifuzz/decoy`, which ignores the body and
returns the same "session expired" page for everyone.

Malformed or unknown template names are ignored rather than raising, and a
generator that throws falls back to `random_text`, so layer 3 cannot 500.

## Install

Not on PyPI yet. Install from source:

```bash
git clone https://github.com/EranGoldman/AntiFuzz.git
cd AntiFuzz
pip install ".[server]"        # 'server' adds gunicorn
```

Or directly from Git:

```bash
pip install "antifuzz[server] @ git+https://github.com/EranGoldman/AntiFuzz.git"
```

`Flask`, `requests` and `redis` are installed as dependencies. Redis is only
*used* when `RATELIMIT_STORAGE_URI` is set.

## Quick start

AntiFuzz runs as its own WSGI application. Point gunicorn at the factory:

```bash
gunicorn "antifuzz:create_app()"
```

Configuration can also be passed programmatically:

```python
from antifuzz import create_app

app = create_app({"RATELIMIT_STORAGE_URI": "redis://127.0.0.1:6379/0"})
```

The app exposes one non-404 route, `GET /healthz`, returning
`{"status": "ok"}` for container and load-balancer probes.

> **Hosting inside an existing app:** there is no `init_app()` hook yet.
> `create_app()` returns a complete Flask app, so running AntiFuzz alongside
> another application today means either mounting it behind a path prefix
> (e.g. Werkzeug's `DispatcherMiddleware`) or wiring `NotFoundPageService` and
> the 404 handler yourself.

## Configuration

All configuration is environment-driven; see [`.env.example`](.env.example).

| Variable | Default | Purpose |
| -------- | ------- | ------- |
| `RATELIMIT_STORAGE_URI` | *(empty)* | Redis URL for counters. Empty means in-memory, which is single-process only. |
| `ANTIFUZZ_TTL_SECONDS` | `3600` | Lifetime of a client's counter. |
| `ANTIFUZZ_THRESHOLD` | `1` | Misses allowed per window before layer 3 starts. See the caveat below. |
| `ANTIFUZZ_ALLOWLIST` | *(empty)* | Comma/newline-separated paths never counted or fuzzed. |
| `ANTIFUZZ_ENABLE_JOKE` | `false` | Fetch a dad joke for first-time HTML 404s. Adds latency; see below. |
| `ANTIFUZZ_HONEYPOT_TEMPLATES` | *(all four)* | Comma-separated subset of `random_text`, `admin_page`, `login_page`, `file_upload`. |
| `ANTIFUZZ_TRUST_PROXY` | `false` | Enable `ProxyFix`. Requires a real proxy in front. |
| `ANTIFUZZ_HASH_SALT` | *(random)* | Shared salt so several workers agree on counter keys. |
| `ANTIFUZZ_KEY_PREFIX` | `antifuzz` | Namespace for counter keys in Redis. |

## Docker

```bash
cp .env.example .env      # optional
docker compose up -d --build
curl -i http://127.0.0.1:8000/healthz
```

The container runs as an unprivileged user, ships a health check on `/healthz`,
and publishes on **loopback only** (`127.0.0.1`). That is deliberate: put a
TLS-terminating proxy in front of it. To expose it directly instead, set
`ANTIFUZZ_BIND=0.0.0.0`.

With the Redis sidecar, needed for more than one worker:

```bash
docker compose --profile redis up -d --build
# then in .env:
# RATELIMIT_STORAGE_URI=redis://redis:6379/0
# ANTIFUZZ_HASH_SALT=<any long random string>
```

Requires Docker Compose **2.24 or newer** (the file uses the optional
`env_file.required` field). Compose 2.40 has been used to validate it with
`docker compose config`.

## Deploying on a VPS

1. Run the container next to your site (it stays on `127.0.0.1:8000`).
2. Terminate TLS in nginx or Caddy and proxy to that port.
3. Set `ANTIFUZZ_TRUST_PROXY=true` so `request.remote_addr` reflects the real
   client. Only do this when a trusted proxy is actually in front of the app —
   see [SECURITY.md](SECURITY.md).

```nginx
location / {
    proxy_pass http://127.0.0.1:8000;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
}
```

## Known limitations

These are measured, not theoretical. All were reproduced against this version.

**1. The default threshold is aggressive.** With `ANTIFUZZ_THRESHOLD=1` the
*second* miss from an address becomes noise. A real visitor who hits a typo and
then has the browser request a missing `favicon.ico` or stylesheet crosses that
line immediately:

```text
/typo-page         -> 404 text/html
/missing-style.css -> 200 text/plain   <-- browser asset request
/favicon.ico       -> 403 text/plain
```

(The specific statuses are randomized per request; the point is that they become
`text/plain` instead of HTML.) That looks like a broken site to a human. For
anything user-facing, raise
`ANTIFUZZ_THRESHOLD` to 3–5 and allowlist static paths (`/static`,
`/favicon.ico`, `/robots.txt`). Allowlisted paths are never counted, so they
also never trigger layer 3.

**2. The optional joke costs up to 2.5 seconds.** The fetch is synchronous and
inside the request path. Against an API that accepts the connection and never
answers, a full 404 measured **2.54s**. It fails closed — the page still renders
without a joke — but the latency is paid by the visitor. Keep
`ANTIFUZZ_ENABLE_JOKE=false` unless you accept that, and set a short upstream
timeout.

**3. The in-memory store is per-process.** The default storage lives inside one
process, so it is only accurate with a single worker. For multiple workers or
replicas, set `RATELIMIT_STORAGE_URI` **and** a shared `ANTIFUZZ_HASH_SALT`;
otherwise each worker hashes addresses with its own salt and the counts
fragment. In the container, `WEB_CONCURRENCY` is the worker count.

**4. Rotating `ANTIFUZZ_HASH_SALT` resets every counter.** Existing keys can no
longer be matched, so repeat probes start over as first-time misses.

**5. Access logs contain client addresses.** The package records only salted
hashes, but the bundled container runs gunicorn with `--access-logfile -`, which
writes request lines including IPs to stdout. That is standard web-server
behaviour, it is outside the package, and it is documented in
[PRIVACY.md](PRIVACY.md). Remove the flag if it is unacceptable for you.

**6. No PyPI release, no `init_app()`, pre-1.0.** Install from Git, run as its
own app, and expect configuration names to move.

## Privacy

AntiFuzz stores a salted SHA-256 hash of the client address, never the address
itself, and only for the life of the counter (3600s by default). No database, no
cookies on error pages, no analytics, no PII sent to third parties. The
exceptions that live outside this package (access logs, your proxy, an enabled
Redis) are spelled out in [PRIVACY.md](PRIVACY.md).

## Development

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

pytest
ruff check .
ruff format --check .
```

The suite mocks every external call and resets in-memory counters between tests.
Verified to pass with all socket connections disabled, so it never reaches the
network.

## Open core

This repository is the complete engine, MIT licensed, and stays that way. A
managed service is being built in a separate private repository
(`antifuzz-cloud`) that imports this package — locally via
`pip install -e ../antifuzz`, in production via Git tags. That service is
intended to add multi-region edge deployment, shared scanner intelligence,
dashboards and an SLA; **none of that exists in this repository**, and the cloud
repository is not public.

What is guaranteed here is the absence of gates: no feature flags, no telemetry,
no licence checks, and no code path that phones home. `grep` for it.

Contributions are welcome under a strict human-first policy — see
[CONTRIBUTING.md](CONTRIBUTING.md). Security reports: [SECURITY.md](SECURITY.md).

## License

MIT. See [LICENSE](LICENSE).
