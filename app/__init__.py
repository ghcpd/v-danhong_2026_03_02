import os
import secrets
from flask import Flask

from .models import init_db


def create_app(config=None):
    app = Flask(__name__, instance_relative_config=False)

    # Default secret key; override via config or environment variable in production.
    # Using a randomly generated key prevents predictable tokens when no explicit
    # configuration is provided.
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
