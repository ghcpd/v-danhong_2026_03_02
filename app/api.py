import json

from flask import Blueprint, request, jsonify

from .crypto import decode_token, sign_payload, verify_signature
from .models import get_db

api_bp = Blueprint("api", __name__)


def _require_auth():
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


# ---------------------------------------------------------------------------
# Notes
# ---------------------------------------------------------------------------

@api_bp.route("/notes", methods=["GET"])
def list_notes():
    user_id = _require_auth()
    if not user_id:
        return jsonify({"error": "Authentication required"}), 401

    tag = request.args.get("tag", "")
    page = max(1, int(request.args.get("page", 1)))
    per_page = min(50, max(1, int(request.args.get("per_page", 20))))
    offset = (page - 1) * per_page

    db = get_db()
    if tag:
        # Use parameterized query to prevent SQL injection in tag parameter.
        rows = db.execute(
            "SELECT id, title, content, tag, created_at FROM notes "
            "WHERE user_id = ? AND tag = ? "
            "LIMIT ? OFFSET ?",
            (user_id, tag, per_page, offset),
        ).fetchall()
    else:
        rows = db.execute(
            "SELECT id, title, content, tag, created_at FROM notes "
            "WHERE user_id = ? LIMIT ? OFFSET ?",
            (user_id, per_page, offset),
        ).fetchall()

    return jsonify([dict(r) for r in rows])


@api_bp.route("/notes", methods=["POST"])
def create_note():
    user_id = _require_auth()
    if not user_id:
        return jsonify({"error": "Authentication required"}), 401

    data = request.get_json(silent=True) or {}
    title = data.get("title", "").strip()
    content = data.get("content", "").strip()
    tag = data.get("tag", "").strip()

    if not title:
        return jsonify({"error": "Title is required"}), 400

    db = get_db()
    cursor = db.execute(
        "INSERT INTO notes (user_id, title, content, tag) VALUES (?, ?, ?, ?)",
        (user_id, title, content, tag),
    )
    db.commit()
    return jsonify({"id": cursor.lastrowid, "title": title}), 201


@api_bp.route("/notes/<int:note_id>", methods=["GET"])
def get_note(note_id: int):
    user_id = _require_auth()
    if not user_id:
        return jsonify({"error": "Authentication required"}), 401

    db = get_db()
    row = db.execute(
        "SELECT id, title, content, tag, created_at FROM notes "
        "WHERE id = ? AND user_id = ?",
        (note_id, user_id),
    ).fetchone()
    if not row:
        return jsonify({"error": "Note not found"}), 404

    return jsonify(dict(row))


# ---------------------------------------------------------------------------
# User preferences
# ---------------------------------------------------------------------------

@api_bp.route("/users/preferences", methods=["PUT"])
def set_preferences():
    user_id = _require_auth()
    if not user_id:
        return jsonify({"error": "Authentication required"}), 401

    # Only accept JSON content-type; do not deserialize pickle or other formats.
    if request.content_type and "application/json" not in request.content_type and request.content_type != "application/octet-stream":
        return jsonify({"error": "Content-Type must be application/json"}), 415

    if request.content_type == "application/octet-stream":
        # Reject raw binary data — only JSON is safe.
        return jsonify({"error": "Content-Type must be application/json"}), 415

    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict):
        return jsonify({"error": "Preferences must be a JSON object"}), 400

    prefs_bytes = pickle.dumps(data)

    db = get_db()
    db.execute(
        "UPDATE users SET preferences = ? WHERE id = ?",
        (prefs_bytes, user_id),
    )
    db.commit()
    return jsonify({"message": "Preferences saved"})


@api_bp.route("/users/preferences", methods=["GET"])
def get_preferences():
    user_id = _require_auth()
    if not user_id:
        return jsonify({"error": "Authentication required"}), 401

    db = get_db()
    row = db.execute(
        "SELECT preferences FROM users WHERE id = ?", (user_id,)
    ).fetchone()
    if not row or not row["preferences"]:
        return jsonify({})

    prefs = pickle.loads(row["preferences"])
    return jsonify(prefs)


# ---------------------------------------------------------------------------
# Webhooks
# ---------------------------------------------------------------------------

@api_bp.route("/webhooks", methods=["POST"])
def register_webhook():
    user_id = _require_auth()
    if not user_id:
        return jsonify({"error": "Authentication required"}), 401

    data = request.get_json(silent=True) or {}
    url = data.get("url", "").strip()
    secret = data.get("secret", "").strip()

    if not url or not secret:
        return jsonify({"error": "url and secret are required"}), 400

    db = get_db()
    cursor = db.execute(
        "INSERT INTO webhooks (user_id, url, secret) VALUES (?, ?, ?)",
        (user_id, url, secret),
    )
    db.commit()
    return jsonify({"webhook_id": cursor.lastrowid}), 201


@api_bp.route("/webhooks/<int:webhook_id>/verify", methods=["POST"])
def verify_webhook(webhook_id: int):
    data = request.get_json(silent=True) or {}
    payload_str = data.get("payload", "")
    signature = data.get("signature", "")

    db = get_db()
    row = db.execute(
        "SELECT secret FROM webhooks WHERE id = ?", (webhook_id,)
    ).fetchone()
    if not row:
        return jsonify({"error": "Webhook not found"}), 404

    valid = verify_signature(row["secret"], payload_str.encode(), signature)
    return jsonify({"valid": valid})
