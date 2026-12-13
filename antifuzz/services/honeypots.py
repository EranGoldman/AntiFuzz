"""Layer 3 honeypot generators — the four core, MIT-licensed templates.

Every generator here is **inert**. It renders decoy content and nothing else:

- no file is written to disk,
- no submitted value is read, stored, or logged,
- no session or cookie is created,
- no external request is made,
- no asset is loaded from a CDN (inline CSS only).

The registry is extensible on purpose: ``build_fuzzer_response()`` accepts
``custom_generators`` so a downstream deployment can register additional
generators without touching the tracking logic in
``not_found_page_service.py``.

Selection is random per response, which is the point: an automated scanner that
re-requests a path should not receive the same decoy twice.
"""

from __future__ import annotations

import logging
import random
import secrets
from collections.abc import Callable, Iterable, Mapping
from typing import Any

from flask import Response, jsonify, render_template

logger = logging.getLogger(__name__)

#: Decoy endpoint that the login form posts to. It is inert: see
#: ``antifuzz.blueprints.main.decoy_login``.
DECOY_ACTION = "/__antifuzz/decoy"

#: The four core templates shipped with the open-source engine.
CORE_HONEYPOT_TEMPLATES: tuple[str, ...] = (
    "random_text",
    "admin_page",
    "login_page",
    "file_upload",
)

_NO_STORE = {"Cache-Control": "no-store", "X-Robots-Tag": "noindex"}

ABSURD_SENTENCES: tuple[str, ...] = (
    "the server has decided to be a garden hose",
    "please hold, your path is being politely ignored",
    "this endpoint is a rumour",
    "nothing to see, but the hedge is nice",
    "your scanner is doing great, keep going",
    "the route is on a coffee break",
    "we looked, then we looked away",
    "that path belongs to nobody",
    "the hedge has been consulted and declined",
    "404 percent of statistics are made up",
)

_FAKE_USERS = ("j.doe", "admin", "ops", "deploy", "svc_backup", "m.silva", "root")
_FAKE_ACTIONS = ("login", "cache:flush", "db:export", "user:create", "deploy", "cron:run")
_FAKE_STATUSES = ("ok", "ok", "ok", "warn", "fail")
_METRIC_LABELS = ("CPU", "Memory", "Disk I/O", "Queue depth", "Workers", "Open sockets")

# Obviously-fake private addresses (RFC 1918) so decoy rows never look like a
# real client address to a human reading the page or to a grep.
_FAKE_IPS = ("10.0.{a}.{b}", "192.168.{a}.{b}", "172.16.{a}.{b}")


def fake_ip() -> str:
    template = random.choice(_FAKE_IPS)
    return template.format(a=random.randint(0, 255), b=random.randint(1, 254))


def hex_noise(length: int) -> str:
    """Return ``length`` hex characters, wrapped to look like a hex dump."""
    raw = secrets.token_hex((length // 2) + 1)[:length]
    return "\n".join(raw[i : i + 32] for i in range(0, len(raw), 32))


def fake_rows(count: int = 6) -> list[dict[str, str]]:
    return [
        {
            "id": secrets.token_hex(3),
            "user": random.choice(_FAKE_USERS),
            "action": random.choice(_FAKE_ACTIONS),
            "status": random.choice(_FAKE_STATUSES),
            "ip": fake_ip(),
        }
        for _ in range(count)
    ]


def fake_metrics() -> list[dict[str, Any]]:
    return [
        {"label": label, "pct": random.randint(4, 97)}
        for label in random.sample(_METRIC_LABELS, k=4)
    ]


def _random_text(req: Any = None) -> Response:
    """Layer 3 baseline: plain text plus hex noise."""
    body = f"{random.choice(ABSURD_SENTENCES)}\n\n{hex_noise(192)}\n"
    return Response(
        body,
        status=random.choice((200, 403, 404)),
        mimetype="text/plain",
        headers=dict(_NO_STORE),
    )


def _html(content: str, status: int) -> Response:
    return Response(content, status=status, mimetype="text/html", headers=dict(_NO_STORE))


def _admin_page(req: Any = None) -> Response:
    """Decoy admin panel with fake metrics and inert controls."""
    content = render_template(
        "main/honeypots/admin.html",
        rows=fake_rows(),
        metrics=fake_metrics(),
        host=f"{random.choice(('prod', 'edge', 'staging'))}-{secrets.token_hex(2)}",
        build=secrets.token_hex(4),
        uptime=f"{random.randint(2, 240)}d {random.randint(0, 23)}h",
    )
    return _html(content, random.choice((200, 403)))


def _login_page(req: Any = None) -> Response:
    """Decoy login portal. Posts to an inert handler, sets no session."""
    content = render_template(
        "main/honeypots/login.html",
        action=DECOY_ACTION,
        realm=random.choice(("staff", "internal", "admin")),
        error=False,
    )
    return _html(content, random.choice((200, 401)))


def _upload_page(req: Any = None) -> Response:
    """Decoy upload utility. The picker is real; the submit is inert."""
    content = render_template(
        "main/honeypots/upload.html",
        action=DECOY_ACTION,
        quota=f"{random.randint(64, 2048)} MB",
        used=f"{random.randint(1, 60)}%",
    )
    return _html(content, 200)


#: name -> generator for the four core templates.
CORE_GENERATORS: dict[str, Callable[..., Response]] = {
    "random_text": _random_text,
    "admin_page": _admin_page,
    "login_page": _login_page,
    "file_upload": _upload_page,
}


def _normalise_custom(
    custom_generators: Mapping[str, Callable[..., Response]]
    | Iterable[Callable[..., Response]]
    | None,
) -> dict[str, Callable[..., Response]]:
    """Accept a mapping or a plain iterable of callables."""
    if not custom_generators:
        return {}
    if isinstance(custom_generators, Mapping):
        return {str(name): fn for name, fn in custom_generators.items() if callable(fn)}

    resolved: dict[str, Callable[..., Response]] = {}
    for fn in custom_generators:
        if callable(fn):
            resolved[getattr(fn, "__name__", repr(fn))] = fn
    return resolved


def resolve_generators(
    templates: Iterable[str] | str | None = None,
    custom_generators: Mapping[str, Callable[..., Response]]
    | Iterable[Callable[..., Response]]
    | None = None,
) -> dict[str, Callable[..., Response]]:
    """Build the registry for one deployment.

    ``templates`` selects which core templates are enabled; ``None`` means all
    four. Unknown names are ignored with a warning rather than raising, so a
    stale environment variable cannot take the 404 handler down. Custom
    generators are merged on top and may carry names the core does not define.
    """
    if isinstance(templates, str):
        templates = [part.strip() for part in templates.split(",") if part.strip()]

    custom = _normalise_custom(custom_generators)

    enabled = (
        CORE_GENERATORS
        if templates is None
        else {name: CORE_GENERATORS[name] for name in templates if name in CORE_GENERATORS}
    )
    for name in templates or ():
        # A name supplied by a downstream generator is not unknown: that is the
        # whole extension contract. Only warn on genuinely unregistered names.
        if name not in CORE_GENERATORS and name not in custom:
            logger.warning("ignoring unknown honeypot template %r", name)

    registry = dict(enabled)
    registry.update(custom)

    if not registry:
        # Never leave layer 3 without a response. Fall back to the baseline.
        logger.warning("no usable honeypot generators, falling back to random_text")
        registry = {"random_text": _random_text}
    return registry


def build_fuzzer_response(
    req: Any = None,
    client_wants_json: bool = False,
    templates: Iterable[str] | str | None = None,
    custom_generators: Mapping[str, Callable[..., Response]]
    | Iterable[Callable[..., Response]]
    | None = None,
) -> Response:
    """Return a decoy response for a client that keeps probing.

    A random generator is picked per call from the enabled set. Status codes are
    intentionally inconsistent so that scraping the responses yields nothing
    worth parsing.

    JSON clients never receive a honeypot: they get the same predictable body as
    layer 1, which is the guarantee the API contract makes.
    """
    if client_wants_json:
        response = jsonify(error="Not found")
        response.status_code = 404
        response.headers.update(_NO_STORE)
        return response

    registry = resolve_generators(templates, custom_generators)
    generator = registry[random.choice(sorted(registry))]

    try:
        return generator(req)
    except Exception:  # noqa: BLE001 - a honeypot must never 500
        logger.warning("honeypot generator failed, using baseline", exc_info=True)
        return _random_text(req)
