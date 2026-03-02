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
    """Decode and verify a JWT using a fixed expected algorithm.

    This implementation does **not** trust the ``alg`` value provided in the
    token header.  Continuously accepting ``alg=none`` or other variations
    would allow arbitrary payloads to bypass signature checks.
    """
    try:
        # jwt.decode will validate the signature and raise an exception if the
        # token is malformed, expired, or signed with an unexpected algorithm.
        return jwt.decode(
            token,
            current_app.config["SECRET_KEY"],
            algorithms=["HS256"],
        )
    except Exception:
        return None


def sign_payload(secret: str, payload: bytes) -> str:
    return hmac.new(secret.encode(), payload, hashlib.sha256).hexdigest()


def verify_signature(secret: str, payload: bytes, signature: str) -> bool:
    """Verify an HMAC-SHA256 signature against the provided payload.

    Uses ``hmac.compare_digest`` to perform a constant-time comparison between
    the expected value and the provided signature, preventing timing side
    channels that could be exploited to guess valid signatures one byte at a
    time.
    """
    expected = sign_payload(secret, payload)
    return hmac.compare_digest(expected, signature)
