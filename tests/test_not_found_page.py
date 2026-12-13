"""Tests for the three-layer 404 engine.

Every external call is mocked: the suite must never touch a live API. The
``reset_memory_tracking`` fixture keeps in-memory counters from leaking between
tests.
"""

from __future__ import annotations

import pytest

from antifuzz import _client_wants_json_response, create_app, parse_allowlist
from antifuzz.services import not_found_page_service as service_module
from antifuzz.services.not_found_page_service import (
    NotFoundPageService,
    reset_memory_tracking,
)

CLIENT = "203.0.113.7"


@pytest.fixture(autouse=True)
def _clean_tracking():
    reset_memory_tracking()
    yield
    reset_memory_tracking()


@pytest.fixture
def app():
    return create_app({"TESTING": True, "ANTIFUZZ_ALLOWLIST": ["/pricing"]})


@pytest.fixture
def client(app):
    return app.test_client()


class _FakeJokeResponse:
    def __init__(self, payload: dict) -> None:
        self._payload = payload

    def raise_for_status(self) -> None:
        return None

    def json(self) -> dict:
        return self._payload


class _JokeAPI:
    """Stand-in for the ``requests`` module."""

    def __init__(self, payload: dict | None = None, error: Exception | None = None) -> None:
        self.payload = payload if payload is not None else {"joke": "Stop apologizing, 404."}
        self.error = error
        self.calls: list[tuple[str, dict]] = []

    def get(self, url: str, **kwargs):
        self.calls.append((url, kwargs))
        if self.error is not None:
            raise self.error
        return _FakeJokeResponse(self.payload)


# -- layer 1: API clients ---------------------------------------------------


def test_api_prefix_returns_json(client):
    response = client.get("/api/v1/missing")

    assert response.status_code == 404
    assert response.get_json() == {"error": "Not found"}
    assert response.mimetype == "application/json"


def test_json_accept_header_returns_json(client):
    response = client.get("/nope", headers={"Accept": "application/json"})

    assert response.status_code == 404
    assert response.get_json() == {"error": "Not found"}


def test_json_clients_are_never_counted(app):
    client = app.test_client()
    for _ in range(3):
        client.get("/api/v1/missing")

    response = client.get("/typo", headers={"Accept": "text/html"})

    assert response.status_code == 404
    assert b"does not exist" in response.data


def test_browser_accept_header_prefers_html(client):
    response = client.get("/nope", headers={"Accept": "text/html,application/xhtml+xml"})

    assert response.mimetype == "text/html"


def test_accept_header_helper_defaults_to_html(app):
    with app.test_request_context("/nope"):
        assert _client_wants_json_response() is False


# -- layer 2: first human miss ----------------------------------------------


def test_first_miss_renders_friendly_html(client):
    response = client.get("/typo-page")

    assert response.status_code == 404
    assert response.mimetype == "text/html"
    assert b"does not exist" in response.data
    assert b"Go home" in response.data
    assert b"Go back" in response.data


def test_scanner_probe_gets_layer_two(client):
    response = client.get("/.env")

    assert response.status_code == 404
    assert b"Nothing to see" in response.data


def test_all_layer_two_probes_match(client):
    # Distinct addresses: a single client would hit layer 3 on its second miss.
    for index, probe in enumerate(("/wp-admin", "/wp-login.php", "/phpmyadmin", "/xmlrpc.php")):
        response = client.get(probe, environ_base={"REMOTE_ADDR": f"198.51.100.{index + 1}"})
        assert response.status_code == 404, probe
        assert b"Nothing to see" in response.data, probe


def test_404_sets_no_cookies(client):
    response = client.get("/typo-page")

    assert "Set-Cookie" not in response.headers
    assert response.headers["Cache-Control"] == "no-store"


# -- layer 3: repeat probe --------------------------------------------------


def test_repeat_probe_gets_plain_text_noise(app):
    # Pinned to the baseline generator; the default set is randomized.
    app.config["ANTIFUZZ_HONEYPOT_TEMPLATES"] = ["random_text"]
    client = create_app(app.config).test_client()
    client.get("/typo-page", headers={"Accept": "text/html"})
    response = client.get("/wp-admin.php")

    assert response.status_code in {200, 403, 404}
    assert response.mimetype == "text/plain"
    assert len(response.data.strip()) > 50


def test_repeat_probe_never_reuses_the_friendly_page(client):
    client.get("/one")
    response = client.get("/two")

    assert response.status_code in {200, 401, 403, 404}
    assert b"does not exist" not in response.data
    assert b"Go home" not in response.data


def test_repeat_probe_rejects_json_clients_from_honeypots(client):
    # Layer 1 wins before layer 3 is ever reached, for every honeypot setting.
    client.get("/api/one")
    client.get("/api/two")

    assert client.get("/api/three").mimetype == "application/json"


def test_counts_are_per_client(client):
    client.get("/a", environ_base={"REMOTE_ADDR": CLIENT})
    response = client.get("/b", environ_base={"REMOTE_ADDR": "198.51.100.9"})

    assert response.status_code == 404
    assert b"does not exist" in response.data


# -- privacy ----------------------------------------------------------------


def test_raw_address_is_never_used_as_a_key():
    service = NotFoundPageService()
    key = service._counter_key(CLIENT)

    assert CLIENT not in key
    assert key.startswith("antifuzz:404:")


def test_counters_expire_after_ttl(monkeypatch):
    class _Clock:
        now = 1_000.0

        def monotonic(self) -> float:
            return self.now

    clock = _Clock()
    monkeypatch.setattr(service_module, "time", clock)
    service = NotFoundPageService(ttl=3600)

    assert service.handle("/first", CLIENT).layer == 1
    assert service.handle("/second", CLIENT).layer == 3

    clock.now += 3601

    assert service.handle("/third", CLIENT).layer == 1


# -- allowlist --------------------------------------------------------------


def test_allowlisted_paths_are_never_counted(client):
    for _ in range(5):
        response = client.get("/pricing/")
        assert response.status_code == 404

    response = client.get("/typo")

    assert b"does not exist" in response.data


def test_allowlist_ignores_query_and_trailing_slash():
    service = NotFoundPageService(allowlist=["/pricing/"])

    result = service.handle("/pricing/?utm_source=newsletter", CLIENT)

    assert result.layer == 1
    assert result.allowlisted is True


def test_parse_allowlist_accepts_commas_and_newlines():
    assert parse_allowlist("/a, /b\n/c") == ("/a", "/b", "/c")
    assert parse_allowlist("") == ()


# -- dad joke ---------------------------------------------------------------


def test_joke_is_rendered_when_enabled(monkeypatch):
    api = _JokeAPI()
    monkeypatch.setattr(service_module, "requests", api)
    app = create_app({"TESTING": True, "ANTIFUZZ_ENABLE_JOKE": True})

    response = app.test_client().get("/typo")

    assert b"Stop apologizing" in response.data


def test_joke_failure_is_fail_closed(monkeypatch):
    monkeypatch.setattr(service_module, "requests", _JokeAPI(error=RuntimeError("boom")))
    app = create_app({"TESTING": True, "ANTIFUZZ_ENABLE_JOKE": True})

    response = app.test_client().get("/typo")

    assert response.status_code == 404
    assert b"does not exist" in response.data


def test_joke_request_sends_no_client_data(monkeypatch):
    api = _JokeAPI()
    monkeypatch.setattr(service_module, "requests", api)

    service_module.fetch_dad_joke()

    _, kwargs = api.calls[0]
    assert set(kwargs) == {"headers", "timeout"}
    assert kwargs["headers"]["Accept"] == "application/json"
    assert kwargs["timeout"] == service_module.JOKE_TIMEOUT_SECONDS


def test_joke_is_opt_in_by_default(app):
    response = app.test_client().get("/typo")

    assert b"Stop apologizing" not in response.data


# -- service reuse (SaaS) ---------------------------------------------------


def test_key_prefix_namespaces_counters():
    tenant_a = NotFoundPageService(key_prefix="tenant-a")
    tenant_b = NotFoundPageService(key_prefix="tenant-b")

    tenant_a.handle("/probe", CLIENT)

    assert tenant_a.handle("/probe", CLIENT).layer == 3
    assert tenant_b.handle("/probe", CLIENT).layer == 1


def test_prefix_is_sanitised():
    service = NotFoundPageService(key_prefix="tenant a/../x")

    assert service.bucket == "tenantax"


def test_health_probe_is_available(client):
    response = client.get("/healthz")

    assert response.status_code == 200
    assert response.get_json() == {"status": "ok"}
