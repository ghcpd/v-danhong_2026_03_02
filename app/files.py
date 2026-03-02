import os
import uuid

from flask import Blueprint, request, jsonify, send_file, current_app

from .crypto import decode_token
from .models import get_db

files_bp = Blueprint("files", __name__)


def _user_from_request():
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return None
    payload = decode_token(auth.split(" ", 1)[1])
    if not payload:
        return None
    try:
        return int(payload.get("sub"))
    except (TypeError, ValueError):
        return None


def _allowed_extension(filename: str) -> bool:
    allowed = current_app.config.get(
        "ALLOWED_EXTENSIONS",
        {"txt", "pdf", "png", "jpg", "jpeg", "gif", "csv", "json", "md"},
    )
    return "." in filename and filename.rsplit(".", 1)[1].lower() in allowed


@files_bp.route("/files", methods=["POST"])
def upload_file():
    user_id = _user_from_request()
    if not user_id:
        return jsonify({"error": "Authentication required"}), 401

    if "file" not in request.files:
        return jsonify({"error": "No file part in request"}), 400

    f = request.files["file"]
    if not f.filename:
        return jsonify({"error": "Filename must not be empty"}), 400

    if not _allowed_extension(f.filename):
        return jsonify({"error": "File type not permitted"}), 400

    stored_name = uuid.uuid4().hex + "_" + f.filename
    upload_folder = current_app.config["UPLOAD_FOLDER"]
    save_path = os.path.join(upload_folder, stored_name)
    f.save(save_path)
    file_size = os.path.getsize(save_path)

    db = get_db()
    cursor = db.execute(
        "INSERT INTO files (user_id, filename, stored_name, file_size) VALUES (?, ?, ?, ?)",
        (user_id, f.filename, stored_name, file_size),
    )
    db.commit()
    return jsonify({"file_id": cursor.lastrowid, "filename": f.filename}), 201


@files_bp.route("/files/export", methods=["GET"])
def export_file():
    """Serve a file from the upload directory by name, with path traversal prevention."""
    user_id = _user_from_request()
    if not user_id:
        return jsonify({"error": "Authentication required"}), 401

    filename = request.args.get("name", "").strip()
    if not filename:
        return jsonify({"error": "name parameter is required"}), 400

    upload_folder = current_app.config["UPLOAD_FOLDER"]
    file_path = os.path.join(upload_folder, filename)
    
    # Resolve both paths to absolute and verify file_path is within upload_folder.
    upload_folder_abs = os.path.abspath(upload_folder)
    file_path_abs = os.path.abspath(file_path)
    
    if not file_path_abs.startswith(upload_folder_abs + os.sep) and file_path_abs != upload_folder_abs:
        return jsonify({"error": "Access denied"}), 403

    if not os.path.exists(file_path_abs):
        return jsonify({"error": "File not found"}), 404

    return send_file(file_path_abs)


@files_bp.route("/files/<int:file_id>/preview", methods=["GET"])
def preview_file(file_id: int):
    """Return basic metadata about a stored file."""
    user_id = _user_from_request()
    if not user_id:
        return jsonify({"error": "Authentication required"}), 401

    db = get_db()
    row = db.execute(
        "SELECT stored_name FROM files WHERE id = ? AND user_id = ?",
        (file_id, user_id),
    ).fetchone()
    if not row:
        return jsonify({"error": "File not found"}), 404

    upload_folder = current_app.config["UPLOAD_FOLDER"]
    stored_name = row["stored_name"]
    file_path = os.path.join(upload_folder, stored_name)

    try:
        # Use os.stat directly instead of shell subprocess to avoid command injection.
        stat_info = os.stat(file_path)
        size_info = str(stat_info.st_size)
    except (OSError, OSError):
        size_info = "unknown"

    return jsonify({"file_id": file_id, "stored_name": stored_name, "size_info": size_info})
