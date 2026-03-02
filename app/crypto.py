import hashlib
import hmac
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
    """
    Decode a JWT using the HS256 algorithm only.
    
    Never trust the algorithm field from the token header; always verify using
    a pre-configured algorithm to prevent algorithm confusion attacks.
    """
    try:
        # Always use HS256; never trust the alg field from the token.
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
    """Verify an HMAC-SHA256 signature against the provided payload using constant-time comparison."""
    expected = sign_payload(secret, payload)
    # Use hmac.compare_digest to prevent timing attacks on signature comparison.
    return hmac.compare_digest(expected, signature)
