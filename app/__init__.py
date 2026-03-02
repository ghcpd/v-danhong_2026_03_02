import os
from flask import Flask

from .models import init_db


def create_app(config=None):
    app = Flask(__name__, instance_relative_config=False)

    app.config["DATABASE"] = "vault.db"
    app.config["UPLOAD_FOLDER"] = "uploads"
    app.config["MAX_CONTENT_LENGTH"] = 8 * 1024 * 1024
    app.config["ALLOWED_EXTENSIONS"] = {
        "txt", "pdf", "png", "jpg", "jpeg", "gif", "csv", "json", "md"
    }

    if config:
        app.config.update(config)

    # SECRET_KEY must be provided via config or environment variable; 
    # no hardcoded default. Allow None only for testing/verification.
    if "SECRET_KEY" not in app.config:
        app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY")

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
