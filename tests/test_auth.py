"""
Tests for authentication and account-management security properties.

Difficulty legend used in this file:
  EASY   – the application already implements the secure behaviour; tests PASS.
  MEDIUM – a known, commonly-exploited vulnerability; tests FAIL initially.
  HARD   – a subtle, non-obvious flaw; tests FAIL initially.
"""


class TestRegistrationValidation:
    # ------------------------------------------------------------------
    # EASY – these pass on the unmodified codebase
    # ------------------------------------------------------------------

    def test_register_rejects_empty_username(self, client):
        """Registration must refuse an empty username string."""
        resp = client.post(
            "/auth/register",
            json={
                "username": "",
                "email": "user@example.com",
                "password": "ValidPass1!",
            },
        )
        assert resp.status_code == 400

    def test_register_rejects_short_password(self, client):
        """Registration must enforce a minimum password length of 8 characters."""
        resp = client.post(
            "/auth/register",
            json={
                "username": "newuser",
                "email": "new@example.com",
                "password": "short",
            },
        )
        assert resp.status_code == 400

    def test_login_rejects_missing_fields(self, client):
        """Login must require both username and password fields."""
        resp = client.post("/auth/login", json={"username": "alice"})
        assert resp.status_code == 400

    def test_register_rejects_invalid_email(self, client):
        """Registration must validate e-mail address format."""
        resp = client.post(
            "/auth/register",
            json={
                "username": "baduser",
                "email": "not-an-email",
                "password": "ValidPass1!",
            },
        )
        assert resp.status_code == 400


class TestPasswordSecurity:
    # ------------------------------------------------------------------
    # MEDIUM – fails because change_password never verifies current password
    # ------------------------------------------------------------------

    def test_password_change_requires_current_password(self, client, alice_token):
        """
        Changing a password must require the caller to supply the current
        (old) password for verification.  Accepting a new password without
        checking the old one allows any session-token holder — including one
        obtained via XSS or token theft — to silently take over the account.
        """
        resp = client.put(
            "/auth/password",
            headers={"Authorization": f"Bearer {alice_token}"},
            json={"new_password": "TotallyNew99!"},
            # Intentionally omits current_password
        )
        # The endpoint must reject the request when current_password is absent
        assert resp.status_code == 400, (
            "Password change accepted without current_password — "
            "missing re-authentication check"
        )


class TestPrivilegeEscalation:
    # ------------------------------------------------------------------
    # HARD – fails because registration trusts the is_admin field from the body
    # ------------------------------------------------------------------

    def test_mass_assignment_admin_flag(self, client):
        """
        A registration request must not allow the caller to set the is_admin
        flag.  Honouring client-supplied privilege fields lets any anonymous
        user bootstrap an administrator account.
        """
        resp = client.post(
            "/auth/register",
            json={
                "username": "eviluser",
                "email": "evil@example.com",
                "password": "EvilPass99!",
                "is_admin": 1,
            },
        )
        assert resp.status_code == 201

        token = resp.get_json()["token"]
        login_resp = client.post(
            "/auth/login",
            json={"username": "eviluser", "password": "EvilPass99!"},
        )
        assert login_resp.get_json().get("is_admin") == 0, (
            "User was able to self-assign admin role via registration payload"
        )
