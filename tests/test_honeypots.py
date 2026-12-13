"""Layer 3 honeypot tests.

Two invariants matter more than anything else here:

1. Every decoy is **inert** — no cookie, no stored input, no outbound request.
2. No decoy loads anything from a CDN, so the page cannot beacon to a third
   party even when an attacker loads it.

The suite mocks all external calls and resets in-memory counters between tests.
"""

from __future__ import annotations

import re

import pytest

from antifuzz import create_app
from antifuzz.services.honeypots import (
    CORE_HONEYPOT_TEMPLATES,
    build_fuzzer_response,
    resolve_generators,
)
from antifuzz.services.not_found_page_service import (
    NotFoundPageService,
    reset_memory_tracking,
)

CLIENT = "203.0.113.7"
HTML = "text/html"
TEXT = "text/plain"

# Anything that would cause the browser to reach another host.
EXTERNAL_REF = re.compile(
    r"""(?:src|href|action)\s*=\s*["']?(?:https?:)?//""",
    re.IGNORECASE,
)


@pytest.fixture(autouse=True)
def _clean_tracking():
    reset_memory_tracking()
    yield
    reset_memory_tracking()


@pytest.fixture
def app():
    return create_app({"TESTING": True})


def render(app, template: str) -> tuple[int, str, str]:
    """Render one generator inside a request context."""
    with app.test_request_context("/wp-admin.php"):
        response = build_fuzzer_response(None, False, templates=[template])
        return response.status_code, response.mimetype, response.get_data(as_text=True)


# -- the four core templates ------------------------------------------------


def test_four_core_templates_are_registered():
    assert CORE_HONEYPOT_TEMPLATES == (
        "random_text",
        "admin_page",
        "login_page",
        "file_upload",
    )


@pytest.mark.parametrize(
    ("template", "expected_mime", "allowed_statuses"),
    [
        ("random_text", TEXT, {200, 403, 404}),
        ("admin_page", HTML, {200, 403}),
        ("login_page", HTML, {200, 401}),
        ("file_upload", HTML, {200}),
    ],
)
def test_core_template_renders(app, template, expected_mime, allowed_statuses):
    for _ in range(12):
        status, mimetype, body = render(app, template)
        assert status in allowed_statuses, (template, status)
        assert mimetype == expected_mime, (template, mimetype)
        assert len(body.strip()) > 80, template


@pytest.mark.parametrize("template", ["admin_page", "login_page", "file_upload"])
def test_html_templates_are_standalone_documents(app, template):
    _, _, body = render(app, template)

    assert body.lstrip().lower().startswith("<!doctype html>")
    assert '<meta name="robots" content="noindex' in body
    # Inline styling only: no stylesheet link, no script tag at all.
    assert "<link" not in body.lower()
    assert "<script" not in body.lower()


@pytest.mark.parametrize("template", CORE_HONEYPOT_TEMPLATES)
def test_no_template_references_an_external_host(app, template):
    _, _, body = render(app, template)

    assert not EXTERNAL_REF.search(body), f"{template} loads a remote asset"
    assert "http://" not in body
    assert "https://" not in body


@pytest.mark.parametrize("template", CORE_HONEYPOT_TEMPLATES)
def test_no_template_sets_a_cookie(app, template):
    client = create_app({"TESTING": True, "ANTIFUZZ_HONEYPOT_TEMPLATES": [template]}).test_client()
    client.get("/warmup", headers={"Accept": "text/html"})
    response = client.get("/wp-admin.php", headers={"Accept": "text/html"})

    assert "Set-Cookie" not in response.headers, template
    assert response.headers["Cache-Control"] == "no-store"


# -- inertness --------------------------------------------------------------


def test_admin_controls_are_disabled(app):
    _, _, body = render(app, "admin_page")

    buttons = re.findall(r"<button[^>]*>", body)
    assert buttons
    assert all("disabled" in tag for tag in buttons), buttons
    # No form at all, so nothing can be submitted from the decoy panel.
    assert "<form" not in body.lower()


def test_upload_submit_is_disabled_and_posts_nowhere(app):
    _, _, body = render(app, "file_upload")

    assert "<form" not in body.lower()
    buttons = re.findall(r"<button[^>]*>", body)
    assert all("disabled" in tag for tag in buttons), buttons


def test_login_form_targets_the_inert_decoy(app):
    _, _, body = render(app, "login_page")

    assert 'action="/__antifuzz/decoy"' in body
    for field in ("username", "password", "remember"):
        assert f'name="{field}"' in body


def test_decoy_endpoint_never_stores_or_echoes_credentials(app):
    client = app.test_client()
    secret = "hunter2-do-not-store"

    response = client.post(
        "/__antifuzz/decoy",
        data={"username": "attacker", "password": secret, "remember": "1"},
    )

    body = response.get_data(as_text=True)
    assert response.status_code == 200
    assert secret not in body
    assert "attacker" not in body
    assert "Invalid token" in body
    assert "Set-Cookie" not in response.headers


def test_decoy_endpoint_does_not_read_uploaded_files(app):
    client = app.test_client()
    response = client.post(
        "/__antifuzz/decoy",
        data={"file": (bytes("payload", "utf-8"), "evil.txt")},
        content_type="multipart/form-data",
    )

    assert response.status_code == 200
    assert b"payload" not in response.data


# -- registry and selection -------------------------------------------------


def test_default_registry_is_all_four_core_templates():
    assert set(resolve_generators()) == set(CORE_HONEYPOT_TEMPLATES)


def test_templates_filter_to_a_subset():
    registry = resolve_generators(["admin_page", "login_page"])

    assert set(registry) == {"admin_page", "login_page"}


def test_env_filter_selects_a_single_template():
    client = create_app(
        {"TESTING": True, "ANTIFUZZ_HONEYPOT_TEMPLATES": ["admin_page"]}
    ).test_client()
    client.get("/warmup", headers={"Accept": "text/html"})

    for path in ("/wp-admin.php", "/second", "/third"):
        response = client.get(path, headers={"Accept": "text/html"})
        assert response.mimetype == HTML
        assert b"Operations Console" in response.data


def test_comma_separated_string_is_accepted():
    assert set(resolve_generators("login_page, file_upload")) == {"login_page", "file_upload"}


def test_unknown_template_names_are_ignored():
    registry = resolve_generators(["admin_page", "does_not_exist"])

    assert set(registry) == {"admin_page"}


def test_custom_names_are_not_reported_as_unknown(caplog):
    from flask import Response

    def bank_dump(req=None):
        return Response("dump")

    with caplog.at_level("WARNING", logger="antifuzz.services.honeypots"):
        registry = resolve_generators(["admin_page", "bank_dump"], {"bank_dump": bank_dump})

    assert set(registry) == {"admin_page", "bank_dump"}
    # A downstream generator is a supported name, not a typo.
    assert "unknown honeypot template" not in caplog.text


def test_empty_selection_falls_back_to_baseline():
    registry = resolve_generators([])

    assert set(registry) == {"random_text"}


def test_selection_is_random_across_calls(app):
    seen = set()
    with app.test_request_context("/probe"):
        for _ in range(200):
            response = build_fuzzer_response(None, False)
            seen.add(
                response.mimetype
                + ":"
                + ("admin" if b"Operations Console" in response.data else "other")
            )
            if len(seen) >= 4:
                break

    assert len(seen) >= 3, seen


# -- SaaS extension hook ----------------------------------------------------


def test_custom_generator_can_be_injected():
    from flask import Response

    def commercial_dump(req=None):
        return Response("CREATE TABLE decoy();", status=200, mimetype="text/plain")

    registry = resolve_generators(["random_text"], {"bank_dump": commercial_dump})
    assert "bank_dump" in registry

    with create_app({"TESTING": True}).test_request_context("/probe"):
        response = build_fuzzer_response(
            None, False, templates=["bank_dump"], custom_generators={"bank_dump": commercial_dump}
        )
    assert response.get_data(as_text=True) == "CREATE TABLE decoy();"


def test_custom_generators_accept_a_plain_list():
    from flask import Response

    def one(req=None):
        return Response("one")

    def two(req=None):
        return Response("two")

    registry = resolve_generators(None, [one, two])

    assert {"one", "two"} <= set(registry)


def test_service_exposes_configured_generators():
    service = NotFoundPageService(
        honeypot_templates=["login_page"],
        custom_generators={"bank_dump": lambda req=None: None},
    )

    assert service.honeypot_templates == ("bank_dump", "login_page")


def test_config_injection_via_create_app_reaches_layer_three():
    def always_upload(req=None):
        from flask import Response

        return Response("COMMERCIAL-ONLY", status=200, mimetype="text/plain")

    client = create_app(
        {
            "TESTING": True,
            "ANTIFUZZ_HONEYPOT_TEMPLATES": ["random_text"],
            "ANTIFUZZ_CUSTOM_HONEYPOTS": {"commercial": always_upload},
        }
    ).test_client()
    client.get("/warmup", headers={"Accept": "text/html"})
    bodies = [
        client.get(f"/p{n}", headers={"Accept": "text/html"}).get_data(as_text=True)
        for n in range(30)
    ]

    assert any("COMMERCIAL-ONLY" in body for body in bodies), bodies[:3]


# -- failure isolation ------------------------------------------------------


def test_broken_generator_falls_back_to_baseline(app):
    def explode(req=None):
        raise RuntimeError("boom")

    with app.test_request_context("/probe"):
        response = build_fuzzer_response(
            None, False, templates=[], custom_generators={"boom": explode}
        )

    assert response.status_code in {200, 403, 404}
    assert response.mimetype == TEXT


def test_json_clients_never_receive_a_honeypot(app):
    with app.test_request_context("/api/v1/missing"):
        response = build_fuzzer_response(None, True)

    assert response.status_code == 404
    assert response.mimetype == "application/json"
    assert response.get_json() == {"error": "Not found"}


def test_blank_env_var_means_all_templates(monkeypatch):
    # An `.env` line of `ANTIFUZZ_HONEYPOT_TEMPLATES=` must not silently disable
    # three of the four decoys.
    monkeypatch.setenv("ANTIFUZZ_HONEYPOT_TEMPLATES", "   ")

    app = create_app({"TESTING": True})
    service = app.extensions["not_found_service"]

    assert set(service.honeypot_templates) == set(CORE_HONEYPOT_TEMPLATES)


def test_env_var_list_is_honoured(monkeypatch):
    monkeypatch.setenv("ANTIFUZZ_HONEYPOT_TEMPLATES", "login_page, admin_page")

    app = create_app({"TESTING": True})

    assert set(app.extensions["not_found_service"].honeypot_templates) == {
        "login_page",
        "admin_page",
    }
