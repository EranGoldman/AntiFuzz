"""AntiFuzz — a three-layer 404 handler and anti-scanner fuzzer for Flask.

The package is deliberately thin: one app factory, one blueprint and one
service object. All configuration comes from the environment so the same build
runs self-hosted (pip, Docker, VPS) or embedded inside a larger application.

Typical use::

    from antifuzz import create_app

    app = create_app()

or, from the command line::

    gunicorn "antifuzz:create_app()"

Scope: this is a noise-reduction layer for path probes. It is not a WAF and it
is not a rate limiter replacement.
"""

from __future__ import annotations

import logging
import os
from collections.abc import Iterable, Mapping
from typing import Any

from flask import Flask, jsonify, render_template, request
from werkzeug.middleware.proxy_fix import ProxyFix

from antifuzz.blueprints.main import bp as main_bp
from antifuzz.services.not_found_page_service import NotFoundPageService

__all__ = ["create_app", "__version__"]

__version__ = "0.1.0"

logger = logging.getLogger(__name__)

_FALSY = {"", "0", "false", "no", "off"}
_TRUTHY = {"1", "true", "yes", "on"}


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    value = raw.strip().lower()
    if value in _TRUTHY:
        return True
    if value in _FALSY:
        return False
    return default


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        return int(raw)
    except ValueError:
        logger.warning("ignoring non-integer %s=%r", name, raw)
        return default


def parse_list(raw: str | None) -> tuple[str, ...]:
    """Turn a comma- or newline-separated string into a tuple of entries."""
    if not raw:
        return ()
    parts = raw.replace(",", "\n").splitlines()
    return tuple(entry.strip() for entry in parts if entry.strip())


#: Backwards-compatible name used before the honeypot templates were added.
parse_allowlist = parse_list


def _client_wants_json_response() -> bool:
    """Return ``True`` when the caller is an API client, not a browser.

    ``/api`` prefixes always win. Otherwise the ``Accept`` header decides, and
    an absent or unparsable header falls through to HTML.
    """
    if request.path.startswith("/api"):
        return True
    accept = request.accept_mimetypes
    return accept["application/json"] > accept["text/html"]


def _honeypot_templates_from_env() -> tuple[str, ...] | None:
    """Parse ``ANTIFUZZ_HONEYPOT_TEMPLATES``.

    Unset **or blank** means "all core templates", which is what a commented-out
    or empty line in a ``.env`` file should mean. Only an explicit list narrows
    the set.
    """
    raw = os.environ.get("ANTIFUZZ_HONEYPOT_TEMPLATES")
    if raw is None or not raw.strip():
        return None
    return parse_list(raw)


def create_app(config: Mapping[str, Any] | None = None) -> Flask:
    """Build a configured Flask application.

    ``config`` is applied on top of the environment, which makes tests and
    embedding straightforward without introducing a settings module.
    """
    app = Flask(__name__)

    app.config.from_mapping(
        # Environment-driven defaults; see .env.example for documentation.
        ANTIFUZZ_ALLOWLIST=parse_list(os.environ.get("ANTIFUZZ_ALLOWLIST")),
        ANTIFUZZ_ENABLE_JOKE=_env_bool("ANTIFUZZ_ENABLE_JOKE"),
        ANTIFUZZ_TRUST_PROXY=_env_bool("ANTIFUZZ_TRUST_PROXY"),
        ANTIFUZZ_TTL_SECONDS=_env_int("ANTIFUZZ_TTL_SECONDS", 3600),
        ANTIFUZZ_THRESHOLD=_env_int("ANTIFUZZ_THRESHOLD", 1),
        ANTIFUZZ_HASH_SALT=os.environ.get("ANTIFUZZ_HASH_SALT"),
        ANTIFUZZ_KEY_PREFIX=os.environ.get("ANTIFUZZ_KEY_PREFIX", "antifuzz"),
        RATELIMIT_STORAGE_URI=os.environ.get("RATELIMIT_STORAGE_URI"),
        # None means "all core templates"; an explicit list narrows the set.
        ANTIFUZZ_HONEYPOT_TEMPLATES=_honeypot_templates_from_env(),
        # Extension point for downstream generators (e.g. a commercial build).
        ANTIFUZZ_CUSTOM_HONEYPOTS=None,
    )
    if config:
        app.config.update(config)

    # ProxyFix is opt-in: trusting forwarded headers when no proxy is in front
    # of the app lets any client spoof its address.
    if app.config["ANTIFUZZ_TRUST_PROXY"]:
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)  # type: ignore[method-assign]

    service = NotFoundPageService(
        allowlist=_as_sequence(app.config["ANTIFUZZ_ALLOWLIST"]),
        key_prefix=str(app.config["ANTIFUZZ_KEY_PREFIX"]),
        ttl=int(app.config["ANTIFUZZ_TTL_SECONDS"]),
        threshold=int(app.config["ANTIFUZZ_THRESHOLD"]),
        storage_uri=app.config["RATELIMIT_STORAGE_URI"] or None,
        enable_joke=bool(app.config["ANTIFUZZ_ENABLE_JOKE"]),
        hash_salt=app.config["ANTIFUZZ_HASH_SALT"],
        honeypot_templates=app.config["ANTIFUZZ_HONEYPOT_TEMPLATES"],
        custom_generators=app.config["ANTIFUZZ_CUSTOM_HONEYPOTS"],
    )
    app.extensions["not_found_service"] = service

    app.register_blueprint(main_bp)

    # Registered after the blueprint so it is the single global 404 handler.
    @app.errorhandler(404)
    def _handle_not_found(_error: Exception):
        if _client_wants_json_response():
            return jsonify(error="Not found"), 404

        result = service.handle(request.path, request.remote_addr or "")
        if result.layer == 3:
            return service.fuzzer_response(request, client_wants_json=False)

        return (
            render_template("main/404.html", layer=result.layer, joke=result.joke),
            404,
            {"Cache-Control": "no-store"},
        )

    return app


def _as_sequence(value: Any) -> Iterable[str]:
    if isinstance(value, str):
        return parse_allowlist(value)
    if value is None:
        return ()
    return value
