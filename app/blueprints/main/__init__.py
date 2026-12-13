from flask import Blueprint, current_app, render_template, request

bp = Blueprint("main", __name__, template_folder="templates")


@bp.route("/")
def index():
    return render_template("main/index.html")


@bp.app_errorhandler(404)
def not_found(_error):
    service = current_app.extensions["not_found_service"]
    result = service.handle(request.path, request.remote_addr or "")
    return render_template("main/404.html", layer=result.layer), 404
