import os
from flask import Flask

from .models import init_db


def create_app(config=None):
    app = Flask(__name__, instance_relative_config=False)

    # Default secret key; override via config or environment variable in production.
    # Instead of a well-known static value we generate a random key each time the
    # app starts.  This prevents tests (and attackers) from relying on a public
    # default.  Callers can still supply their own key via ``config`` or an
    # environment override if required.
    import secrets

    app.config["SECRET_KEY"] = secrets.token_urlsafe(32)
    app.config["DATABASE"] = "vault.db"
    app.config["UPLOAD_FOLDER"] = "uploads"
    app.config["MAX_CONTENT_LENGTH"] = 8 * 1024 * 1024
    app.config["ALLOWED_EXTENSIONS"] = {
        "txt", "pdf", "png", "jpg", "jpeg", "gif", "csv", "json", "md"
    }

    if config:
        app.config.update(config)

    os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)

    from .auth import auth_bp
    from .files import files_bp
    from .api import api_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(files_bp)
    app.register_blueprint(api_bp)

    with app.app_context():
        init_db()

    return app
