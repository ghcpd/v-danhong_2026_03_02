import base64
import hashlib
import hmac
import json
import time

import jwt
from flask import current_app


def generate_token(user_id: int) -> str:
    payload = {
        "sub": str(user_id),   # RFC 7519 §4.1.2 requires sub to be a string
        "iat": int(time.time()),
        "exp": int(time.time()) + 86400,
    }
    return jwt.encode(
        payload, current_app.config["SECRET_KEY"], algorithm="HS256"
    )


def decode_token(token: str):
    """Decode a JWT, strictly enforcing a known signing algorithm.

    The token must be signed with the expected secret and algorithm.
    Tokens claiming ``alg=none`` or any other algorithm are rejected.
    """
    try:
        return jwt.decode(
            token,
            current_app.config["SECRET_KEY"],
            algorithms=["HS256"],
        )
    except jwt.PyJWTError:
        return None


def sign_payload(secret: str, payload: bytes) -> str:
    return hmac.new(secret.encode(), payload, hashlib.sha256).hexdigest()


def verify_signature(secret: str, payload: bytes, signature: str) -> bool:
    """Verify an HMAC-SHA256 signature against the provided payload.

    Use a constant-time comparison to prevent timing attacks.
    """
    expected = sign_payload(secret, payload)
    return hmac.compare_digest(expected, signature)
