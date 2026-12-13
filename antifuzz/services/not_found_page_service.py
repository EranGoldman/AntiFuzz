"""Three-layer 404 handling shared by the open-source and cloud deployments.

Layer 1 — ordinary missing page: a friendly, standalone HTML 404.
Layer 2 — path matches a known scanner probe: the same page, less information.
Layer 3 — the client keeps probing: cheap, inconsistent noise instead of answers.

Privacy: clients are identified only by a salted SHA-256 hash of their address.
The raw address never leaves the request scope, counters expire after ``ttl``
seconds (3600 by default), and nothing is written to disk.

The public engine is single-tenant, but ``allowlist``, ``key_prefix``,
``storage_uri`` and ``hash_salt`` are injectable so a managed deployment can
reuse this exact logic per tenant without forking it.
"""

from __future__ import annotations

import hashlib
import logging
import os
import threading
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import Any

import requests

from antifuzz.services.honeypots import (
    ABSURD_SENTENCES,
    CORE_HONEYPOT_TEMPLATES,
    build_fuzzer_response,
    resolve_generators,
)

logger = logging.getLogger(__name__)

__all__ = [
    "ABSURD_SENTENCES",
    "CORE_HONEYPOT_TEMPLATES",
    "NotFoundPageService",
    "NotFoundResult",
    "build_fuzzer_response",
    "fetch_dad_joke",
    "reset_memory_tracking",
    "resolve_generators",
]

JOKE_URL = "https://icanhazdadjoke.com/"
JOKE_TIMEOUT_SECONDS = 2.5
DEFAULT_TTL_SECONDS = 3600
DEFAULT_THRESHOLD = 1

SCANNER_PATTERNS: tuple[str, ...] = (
    "wp-admin",
    "wp-login",
    ".env",
    ".git",
    "phpmyadmin",
    "xmlrpc.php",
    "admin",
)


@dataclass(frozen=True)
class NotFoundResult:
    """Outcome of evaluating one 404."""

    layer: int
    joke: str | None = None
    allowlisted: bool = False


def fetch_dad_joke(timeout: float = JOKE_TIMEOUT_SECONDS) -> str | None:
    """Return a joke, or ``None``. Never raises.

    Fail-closed by design: a broken third-party API must not delay or break a
    404. Only an ``Accept`` header is sent — no address, path or user data
    leaves the process.
    """
    try:
        response = requests.get(
            JOKE_URL,
            headers={
                "Accept": "application/json",
                "User-Agent": "AntiFuzz (+https://github.com/EranGoldman/AntiFuzz)",
            },
            timeout=timeout,
        )
        response.raise_for_status()
        payload = response.json()
        joke = payload.get("joke") if isinstance(payload, dict) else None
        return str(joke).strip() if joke else None
    except Exception:  # noqa: BLE001 - a 404 must never fail on a joke
        logger.debug("dad joke fetch failed", exc_info=True)
        return None


class _MemoryCounter:
    """Thread-safe TTL counter used when Redis is not configured."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._entries: dict[str, tuple[int, float]] = {}

    def increment(self, key: str, ttl: int) -> int:
        now = time.monotonic()
        with self._lock:
            count, expires_at = self._entries.get(key, (0, now + ttl))
            if now >= expires_at:
                count, expires_at = 0, now + ttl
            count += 1
            self._entries[key] = (count, expires_at)
            if len(self._entries) > 10_000:
                self._purge(now)
            return count

    def _purge(self, now: float) -> None:
        expired = [key for key, (_, expires_at) in self._entries.items() if expires_at <= now]
        for key in expired:
            self._entries.pop(key, None)

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()


class _RedisCounter:
    """Redis-backed counter with a fixed window anchored at the first hit.

    ``EXPIRE`` is set once, on the first increment, so later hits do not extend
    the window. A client that keeps probing therefore starts over every ``ttl``.
    """

    def __init__(self, client) -> None:
        self._client = client

    def increment(self, key: str, ttl: int) -> int:
        count = int(self._client.incr(key))
        if count == 1:
            # Anchor the window at the first hit, then let it expire on its own.
            self._client.expire(key, ttl)
        return count


# Process-wide so that every app instance in one process shares (and can reset)
# the in-memory state. Keys are namespaced by ``key_prefix``.
_memory_counter = _MemoryCounter()


def reset_memory_tracking() -> None:
    """Drop every in-memory counter. Used by tests and on shutdown."""
    _memory_counter.clear()


def _sanitise_prefix(prefix: str) -> str:
    cleaned = "".join(char for char in prefix if char.isalnum() or char in "-_:")
    return cleaned or "antifuzz"


class NotFoundPageService:
    """Evaluate 404s for one deployment.

    ``storage_uri`` may be a Redis URL; if Redis is unreachable the service logs
    a warning and degrades to in-memory tracking rather than failing requests.
    """

    def __init__(
        self,
        *,
        allowlist: Iterable[str] | None = None,
        key_prefix: str = "antifuzz",
        ttl: int = DEFAULT_TTL_SECONDS,
        threshold: int = DEFAULT_THRESHOLD,
        storage_uri: str | None = None,
        enable_joke: bool = False,
        hash_salt: str | bytes | None = None,
        joke_fetcher: Callable[[], str | None] = fetch_dad_joke,
        honeypot_templates: Iterable[str] | str | None = None,
        custom_generators: Mapping[str, Callable[..., Any]]
        | Iterable[Callable[..., Any]]
        | None = None,
    ) -> None:
        self.allowlist = frozenset(self._normalise_path(entry) for entry in (allowlist or ()))
        self.bucket = _sanitise_prefix(key_prefix)
        self.ttl = max(1, int(ttl))
        self.threshold = max(0, int(threshold))
        self.enable_joke = enable_joke
        self._joke_fetcher = joke_fetcher
        # Resolved once at construction so a bad environment variable cannot
        # surprise a live request, and so the same generator set is reused.
        self.honeypot_generators = resolve_generators(honeypot_templates, custom_generators)
        self.honeypot_templates = tuple(sorted(self.honeypot_generators))
        if isinstance(hash_salt, str):
            hash_salt = hash_salt.encode("utf-8")
        # A per-process salt is the safest default; set ANTIFUZZ_HASH_SALT when
        # several workers share one Redis so that their keys agree.
        self._salt = hash_salt or os.urandom(16)
        self._store: _MemoryCounter | _RedisCounter = self._build_store(storage_uri)

    def fuzzer_response(self, req: Any = None, client_wants_json: bool = False):
        """Build a layer-3 response using this deployment's generators."""
        return build_fuzzer_response(
            req,
            client_wants_json,
            templates=self.honeypot_templates,
            custom_generators=self.honeypot_generators,
        )

    def handle(self, path: str, address: str) -> NotFoundResult:
        """Evaluate one 404 and return the layer to answer with."""
        normalised = self._normalise_path(path)
        if normalised in self.allowlist:
            # Marketing pages are never counted and never fuzzed.
            return NotFoundResult(layer=1, allowlisted=True)

        if self._increment(self._counter_key(address)) > self.threshold:
            return NotFoundResult(layer=3)

        if self._looks_like_probe(normalised):
            return NotFoundResult(layer=2)

        joke = self._joke_fetcher() if self.enable_joke else None
        return NotFoundResult(layer=1, joke=joke)

    # -- internals ---------------------------------------------------------

    def _build_store(self, storage_uri: str | None) -> _MemoryCounter | _RedisCounter:
        if not storage_uri:
            return _memory_counter
        try:
            import redis

            client = redis.Redis.from_url(
                storage_uri,
                socket_connect_timeout=1,
                socket_timeout=1,
                decode_responses=True,
            )
            client.ping()
            logger.info("using redis counter store")
            return _RedisCounter(client)
        except Exception as exc:  # noqa: BLE001 - degrade instead of failing closed
            # A concise warning: a full traceback here is noise on every start.
            logger.warning("redis unavailable (%s), using in-memory tracking", exc)
            return _memory_counter

    def _increment(self, key: str) -> int:
        try:
            return self._store.increment(key, self.ttl)
        except Exception as exc:  # noqa: BLE001 - the store must never break a 404
            logger.warning("counter store failed (%s), degrading to memory", exc)
            self._store = _memory_counter
            return self._store.increment(key, self.ttl)

    def _counter_key(self, address: str) -> str:
        digest = hashlib.sha256(self._salt + address.encode("utf-8")).hexdigest()
        return f"{self.bucket}:404:{digest}"

    @staticmethod
    def _normalise_path(path: str) -> str:
        path = path.split("#", 1)[0].split("?", 1)[0]
        if not path.startswith("/"):
            path = f"/{path}"
        if len(path) > 1:
            path = path.rstrip("/") or "/"
        return path

    @staticmethod
    def _looks_like_probe(path: str) -> bool:
        lowered = path.lower()
        return any(pattern in lowered for pattern in SCANNER_PATTERNS)
