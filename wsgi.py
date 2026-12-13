"""WSGI entrypoint used by gunicorn inside the container.

The app is built with the factory in ``app/__init__.py`` so configuration stays
in one place.
"""

from app import create_app

app = create_app()
