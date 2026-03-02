import os
import subprocess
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
    """Serve a file from the upload directory by name."""
    user_id = _user_from_request()
    if not user_id:
        return jsonify({"error": "Authentication required"}), 401

    filename = request.args.get("name", "").strip()
    if not filename:
        return jsonify({"error": "name parameter is required"}), 400

    # Normalise the path and ensure it remains inside the upload directory.
    upload_folder = os.path.abspath(current_app.config["UPLOAD_FOLDER"])
    candidate = os.path.normpath(filename)

    # Reject absolute paths, upward traversals, or anything that leaves the
    # upload directory when resolved.
    if os.path.isabs(candidate) or candidate.startswith("..") or ".." in candidate.split(os.sep):
        return jsonify({"error": "Invalid file name"}), 400

    file_path = os.path.abspath(os.path.join(upload_folder, candidate))
    if not file_path.startswith(upload_folder + os.sep):
        return jsonify({"error": "Invalid file name"}), 400

    if not os.path.exists(file_path):
        return jsonify({"error": "File not found"}), 404

    return send_file(file_path)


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
        # No need to spawn a shell just to stat the file; do it directly and
        # avoid any possibility of command injection.
        size_info = os.stat(file_path).st_size
    except (OSError, ValueError):
        size_info = "unknown"

    return jsonify({"file_id": file_id, "stored_name": stored_name, "size_info": size_info})
