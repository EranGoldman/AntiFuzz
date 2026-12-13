# GitHub Copilot Instructions — AntiFuzz

You are assisting a human developer on **AntiFuzz**, a three-layer 404 handler
and anti-scanner fuzzer for Flask. Keep every suggestion minimal, explicit, and
easy for a human to review, run, and test. Output that cannot be verified by a
human is not useful here.

## 1. Repository layout

Respect the separation of concerns:

- `antifuzz/__init__.py` — app factory `create_app()`,
  `_client_wants_json_response()`, environment parsing, `ProxyFix` opt-in, and
  the single global `@app.errorhandler(404)`.
- `antifuzz/services/not_found_page_service.py` — all 404 business logic: path
  normalisation, allowlist, counter storage (Redis with in-memory fallback),
  joke fetching, and fuzzer response generation.
- `antifuzz/blueprints/main/__init__.py` — the blueprint and the `/healthz`
  probe only.
- `antifuzz/blueprints/main/templates/main/404.html` — standalone template.
- `tests/test_not_found_page.py` — pytest suite with mocked external calls.

Never put tracking, Redis, or HTTP client logic in the app factory or in
blueprints. Business logic belongs in the service.

## 2. Architecture (three layers)

Evaluation order is fixed and must not be reordered:

1. **API / JSON clients** (`request.path.startswith("/api")` or `Accept` prefers
   `application/json` over `text/html`) receive `{"error": "Not found"}` with
   HTTP 404. They never receive HTML, never a redirect, and never touch a
   counter.
2. **A client's first miss** receives the friendly HTML 404 with an optional
   dad joke.
3. **Repeat probes** (more than `ANTIFUZZ_THRESHOLD` misses per client per TTL
   window) receive `text/plain` noise with a randomized `200`/`403`/`404`.

The allowlist is checked **before** counting: allowlisted paths must never
increment a counter and must never be fuzzed. Normalise paths first (strip query
and fragment, collapse trailing slashes except `/`).

## 3. Cybersecurity-first rules

- **Fail closed on external calls.** `fetch_dad_joke()` must enforce a short
  timeout (~2.5s), catch all exceptions, log at `DEBUG`, and return `None`.
  An external API failure must never delay or break a 404.
- **Fail safe on Redis.** If Redis is unreachable at startup, or raises later,
  log a `WARNING` and degrade to the thread-safe in-memory store. Never raise
  into the request path.
- **Proxy handling is opt-in.** `ProxyFix` is enabled only by
  `ANTIFUZZ_TRUST_PROXY=true`. Never read `X-Forwarded-For` directly in
  application code, and never enable `ProxyFix` by default.
- **Scope boundary.** Do not market or implement AntiFuzz as a WAF, a rate
  limiter, or an access control system. Say so when relevant.

## 4. Privacy-by-design rules

- **Ephemeral counters only.** Clients are keyed by a salted SHA-256 hash. Raw
  addresses must never be stored, logged, or included in exceptions.
- **TTL is mandatory.** 3600 seconds by default for both Redis (`EXPIRE`) and
  the in-memory store. Never introduce an unbounded counter.
- **No persistence.** No database, no disk writes, no analytics, no telemetry.
- **No cookies.** The 404 handler and `404.html` must not set cookies or load
  third-party scripts, fonts, or images.
- **No PII outbound.** Nothing about the client may be sent to a third-party API.

## 5. Open-core boundary

This repository is the complete public engine: single-tenant, MIT, no accounts.
Do not add multi-tenancy, user auth, admin dashboards, billing, or telemetry.
Reusable seams (`allowlist`, `key_prefix`, `storage_uri`, `hash_salt`) exist so
the separate managed service can import this package; keep them generic and free
of SaaS-specific assumptions.

## 6. Coding and testing standards

- **Python 3.11+**, type hints on new functions, `ruff check` and
  `ruff format` clean (line length 100).
- **Configuration is environment-driven.** New settings are environment
  variables documented in `.env.example` and the README table. No settings
  modules.
- **Tests (`pytest`):**
  - Mock all external HTTP calls (`requests`) — never hit a live API.
  - Call `reset_memory_tracking()` in fixtures to prevent cross-test leakage.
  - Cover every change to `not_found_page_service.py` or the 404 handler.
- **No new runtime dependencies** without an issue discussing the trade-off.

## 7. Human-in-the-loop governance

- Provide clear, concise diffs and briefly note security and privacy
  implications so the developer can verify each line.
- Do not generate issue reports, vulnerability reports, or pull request
  descriptions that claim verification you did not perform.
- Never alter `LICENSE`, `SECURITY.md`, `PRIVACY.md`, or `CODE_OF_CONDUCT.md`
  unless explicitly instructed.
