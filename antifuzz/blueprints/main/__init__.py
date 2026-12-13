"""Public routes.

The blueprint exists for its template loader (``templates/main/``) and for the
liveness probe used by Docker. It owns no user data and no session.

``/__antifuzz/decoy`` is the target of the honeypot login form. It is
deliberately inert: it reads no form field, writes nothing, sets no cookie and
always renders the same "session expired" page.
"""

from __future__ import annotations

from flask import Blueprint, jsonify, render_template

bp = Blueprint("main", __name__, template_folder="templates")

NO_STORE = {"Cache-Control": "no-store", "X-Robots-Tag": "noindex"}


@bp.route("/healthz")
def healthz():
    """Liveness probe for containers and load balancers."""
    response = jsonify(status="ok")
    response.headers["Cache-Control"] = "no-store"
    return response


@bp.route("/__antifuzz/decoy", methods=["GET", "POST"])
def decoy_login():
    """Inert honeypot sink.

    Intentionally does **not** touch ``request.form`` or ``request.files``: a
    submitted credential is never read, never stored, never logged and never
    reflected back. The response is a static template, which also removes any
    chance of reflected XSS from a crafted username.
    """
    return (
        render_template(
            "main/honeypots/login.html", action="/__antifuzz/decoy", realm="staff", error=True
        ),
        200,
        dict(NO_STORE),
    )
