from flask import Flask


def create_app():
    app = Flask(__name__)

    from app.blueprints.main import bp as main_bp
    from app.services.not_found_page_service import NotFoundPageService

    app.extensions["not_found_service"] = NotFoundPageService()
    app.register_blueprint(main_bp)
    return app
