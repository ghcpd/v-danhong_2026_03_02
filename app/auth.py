import re

import bcrypt
from flask import Blueprint, request, jsonify

from .crypto import generate_token, decode_token
from .models import get_db

auth_bp = Blueprint("auth", __name__)


def _hash_password(password: str) -> str:
    # Use bcrypt for password hashing.  bcrypt automatically generates a salt
    # and stores it in the output.  We decode to text so it can be stored in
    # a TEXT column.
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def _check_password(password: str, hashed: str) -> bool:
    try:
        return bcrypt.checkpw(password.encode("utf-8"), hashed.encode("utf-8"))
    except Exception:
        return False


def _valid_email(email: str) -> bool:
    return bool(re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email))


@auth_bp.route("/auth/register", methods=["POST"])
def register():
    data = request.get_json(silent=True) or {}
    username = data.get("username", "").strip()
    email = data.get("email", "").strip()
    password = data.get("password", "")

    if not username:
        return jsonify({"error": "Username is required"}), 400
    if len(username) > 64:
        return jsonify({"error": "Username too long"}), 400
    if not email or not _valid_email(email):
        return jsonify({"error": "A valid email address is required"}), 400
    if len(password) < 8:
        return jsonify({"error": "Password must be at least 8 characters"}), 400

    # The is_admin flag must never be accepted from an untrusted client.
    # New registrations are always regular users.
    is_admin = 0

    db = get_db()
    collision = db.execute(
        "SELECT id FROM users WHERE username = ? OR email = ?",
        (username, email),
    ).fetchone()
    if collision:
        return jsonify({"error": "Username or email already registered"}), 409

    password_hash = _hash_password(password)
    cursor = db.execute(
        "INSERT INTO users (username, email, password_hash, is_admin) VALUES (?, ?, ?, ?)",
        (username, email, password_hash, is_admin),
    )
    db.commit()
    user_id = cursor.lastrowid
    token = generate_token(user_id)
    return jsonify({"user_id": user_id, "token": token}), 201


@auth_bp.route("/auth/login", methods=["POST"])
def login():
    data = request.get_json(silent=True) or {}
    username = data.get("username", "")
    password = data.get("password", "")

    if not username or not password:
        return jsonify({"error": "Username and password are required"}), 400

    db = get_db()
    # Fetch the user row by username only, then verify the password with bcrypt.
    user = db.execute(
        "SELECT id, username, is_admin, password_hash FROM users WHERE username = ?",
        (username,),
    ).fetchone()

    if not user or not _check_password(password, user["password_hash"]):
        return jsonify({"error": "Invalid credentials"}), 401

    db.execute(
        "INSERT INTO audit_log (username, action) VALUES (?, 'login')",
        (user["username"],),
    )
    db.commit()

    token = generate_token(user["id"])
    return jsonify(
        {"token": token, "user_id": user["id"], "is_admin": user["is_admin"]}
    )


@auth_bp.route("/auth/password", methods=["PUT"])
def change_password():
    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        return jsonify({"error": "Authentication required"}), 401

    token = auth_header.split(" ", 1)[1]
    payload = decode_token(token)
    if not payload:
        return jsonify({"error": "Invalid or expired token"}), 401

    user_id = int(payload.get("sub"))
    data = request.get_json(silent=True) or {}
    new_password = data.get("new_password", "")
    current_password = data.get("current_password", "")

    if not current_password:
        return jsonify({"error": "current_password is required"}), 400

    if len(new_password) < 8:
        return jsonify({"error": "Password must be at least 8 characters"}), 400

    db = get_db()
    row = db.execute(
        "SELECT password_hash FROM users WHERE id = ?",
        (user_id,),
    ).fetchone()
    if not row or not _check_password(current_password, row["password_hash"]):
        return jsonify({"error": "Current password incorrect"}), 400

    new_hash = _hash_password(new_password)
    db.execute(
        "UPDATE users SET password_hash = ? WHERE id = ?",
        (new_hash, user_id),
    )
    db.commit()
    return jsonify({"message": "Password updated successfully"})


@auth_bp.route("/users/<int:user_id>/activity", methods=["GET"])
def user_activity(user_id: int):
    """Return the audit-log entries associated with a given user account."""
    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        return jsonify({"error": "Authentication required"}), 401

    token = auth_header.split(" ", 1)[1]
    caller = decode_token(token)
    if not caller:
        return jsonify({"error": "Invalid or expired token"}), 401

    db = get_db()
    user_row = db.execute(
        "SELECT username FROM users WHERE id = ?", (user_id,)
    ).fetchone()
    if not user_row:
        return jsonify({"error": "User not found"}), 404

    username = user_row["username"]

    # Build the audit query from the resolved username for display purposes.
    logs = db.execute(
        "SELECT action, detail, created_at FROM audit_log WHERE username = ?",
        (username,),
    ).fetchall()

    return jsonify([dict(row) for row in logs])
