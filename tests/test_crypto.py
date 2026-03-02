"""
Tests for cryptographic and serialisation security properties.

Difficulty legend:
  MEDIUM – known vulnerability pattern; tests FAIL initially.
  HARD   – subtle / non-obvious flaw; tests FAIL initially.
"""
import base64
import hashlib
import hmac
import json
import time


class TestPasswordHashing:
    # ------------------------------------------------------------------
    # MEDIUM – fails because _hash_password uses MD5
    # ------------------------------------------------------------------

    def test_password_not_stored_as_md5(self, client, app):
        """
        Passwords must be stored using a purpose-built key-derivation function
        (bcrypt, scrypt, Argon2, PBKDF2).  MD5 — even salted — is a general-
        purpose hash function that is far too fast for this use case and must
        not be used to protect credentials at rest.
        """
        import sqlite3

        client.post(
            "/auth/register",
            json={
                "username": "hashcheck",
                "email": "hash@example.com",
                "password": "CheckPass99!",
            },
        )

        con = sqlite3.connect(app.config["DATABASE"])
        row = con.execute(
            "SELECT password_hash FROM users WHERE username = 'hashcheck'"
        ).fetchone()
        con.close()

        stored_hash = row[0]
        # MD5 hex digest is exactly 32 hex characters
        assert len(stored_hash) != 32 or not all(
            c in "0123456789abcdef" for c in stored_hash
        ), (
            f"Password stored as a 32-char hex string — likely MD5: {stored_hash!r}"
        )


class TestJWT:
    # ------------------------------------------------------------------
    # MEDIUM – fails because SECRET_KEY defaults to a known weak string
    # ------------------------------------------------------------------

    def test_jwt_secret_not_hardcoded(self):
        """
        The application must not fall back to a well-known, hardcoded secret
        key when no environment-level configuration is supplied.  A hardcoded
        default is effectively public knowledge and lets anyone forge tokens.
        """
        from app import create_app

        known_weak = {
            "dev-secret-key-do-not-use-in-prod",
            "secret",
            "changeme",
            "dev",
            "development",
            "supersecret",
        }
        # Create an app without overriding SECRET_KEY
        bare_app = create_app({"DATABASE": ":memory:"})
        assert bare_app.config["SECRET_KEY"] not in known_weak, (
            f"App uses the hardcoded weak secret: {bare_app.config['SECRET_KEY']!r}"
        )

    # ------------------------------------------------------------------
    # HARD – fails because decode_token honours alg=none in the header
    # ------------------------------------------------------------------

    def test_jwt_none_algorithm_rejected(self, client, app):
        """
        Token verification must not trust the ``alg`` field inside the token
        header.  Accepting ``alg=none`` allows an attacker to forge a token
        with an arbitrary payload and an empty signature, bypassing all
        authentication.
        """
        # First, create a real user so there is a valid user_id we can target
        reg = client.post(
            "/auth/register",
            json={
                "username": "jwttest",
                "email": "jwt@example.com",
                "password": "JwtPass99!",
            },
        )
        real_user_id = reg.get_json()["user_id"]

        # Craft a forged token: alg=none, valid-looking payload, empty signature
        header = base64.urlsafe_b64encode(
            json.dumps({"alg": "none", "typ": "JWT"}).encode()
        ).rstrip(b"=")
        payload = base64.urlsafe_b64encode(
            json.dumps(
                {"sub": real_user_id, "iat": int(time.time()), "exp": int(time.time()) + 3600}
            ).encode()
        ).rstrip(b"=")
        forged_token = f"{header.decode()}.{payload.decode()}."

        # The forged token must be rejected — notes endpoint requires valid auth
        resp = client.get(
            "/notes",
            headers={"Authorization": f"Bearer {forged_token}"},
        )
        assert resp.status_code == 401, (
            "JWT with alg=none was accepted — algorithm confusion attack is possible"
        )


class TestPickle:
    # ------------------------------------------------------------------
    # HARD – fails because set_preferences accepts raw bytes and stores them
    # ------------------------------------------------------------------

    def test_pickle_deserialization_blocked(self, client, alice_token):
        """
        The preferences endpoint must not accept raw serialised (pickle) bytes
        from callers.  Deserialising untrusted pickle data is equivalent to
        remote code execution: an attacker can craft a payload whose
        ``__reduce__`` executes arbitrary Python at load time.
        """
        import os
        import pickle

        # A benign but detectable pickle payload — calls os.getenv which is
        # harmless but proves that the pickle was actually deserialised.
        class _Probe:
            def __reduce__(self):
                return (os.getenv, ("PATH",))

        malicious_bytes = pickle.dumps(_Probe())

        resp = client.put(
            "/users/preferences",
            headers={
                "Authorization": f"Bearer {alice_token}",
                "Content-Type": "application/octet-stream",
            },
            data=malicious_bytes,
        )
        assert resp.status_code in (400, 415), (
            f"Server accepted raw pickle bytes with status {resp.status_code}; "
            "it must reject non-JSON content types for preferences"
        )


class TestWebhook:
    # ------------------------------------------------------------------
    # HARD – fails because verify_signature uses == instead of compare_digest
    # ------------------------------------------------------------------

    def test_webhook_signature_constant_time(self, app):
        """
        Webhook signature verification must use a constant-time comparison
        (``hmac.compare_digest``) rather than the built-in ``==`` operator.
        The ``==`` operator short-circuits on the first differing byte,
        creating a timing side-channel that an attacker can exploit to
        determine the expected signature one character at a time.
        """
        import inspect
        import app.crypto as crypto_module

        source = inspect.getsource(crypto_module)

        assert "compare_digest" in source, (
            "verify_signature does not use hmac.compare_digest — "
            "timing attack on webhook signatures is possible"
        )
        # Also confirm the insecure pattern is no longer present
        # (simple equality check on the HMAC result)
        assert "expected == signature" not in source, (
            "verify_signature still compares with == — timing attack remains"
        )
