"""
Tests for SQL injection vulnerabilities.

Difficulty legend:
  MEDIUM – known vulnerability pattern; tests FAIL initially.
  HARD   – second-order / non-obvious injection; tests FAIL initially.
"""


class TestSQLInjection:
    # ------------------------------------------------------------------
    # MEDIUM – fails because login builds the WHERE clause via f-string
    # ------------------------------------------------------------------

    def test_sql_injection_login_bypass(self, client):
        """
        The login endpoint must use parameterised queries.  A ``--`` comment
        injection payload (``victim'--``) strips the password-hash check from
        the WHERE clause so that login succeeds with any password.  A secure
        implementation must reject this attempt with 401.
        """
        # Register a legitimate account to serve as the injection target
        client.post(
            "/auth/register",
            json={
                "username": "victim",
                "email": "victim@example.com",
                "password": "VictimPass1!",
            },
        )

        # The payload closes the username literal and comments out the
        # AND password_hash = '...' portion of the WHERE clause.
        resp = client.post(
            "/auth/login",
            json={
                "username": "victim'--",
                "password": "totally_wrong_password",
            },
        )
        assert resp.status_code == 401, (
            "SQL injection (comment-style) bypassed password verification — "
            "login succeeded without the correct password"
        )
        data = resp.get_json() or {}
        assert "token" not in data, (
            "SQL injection returned a session token — authentication bypassed"
        )

    # ------------------------------------------------------------------
    # HARD – fails because user_activity builds its query with an f-string
    #         after fetching the username via a safe parameterised query
    # ------------------------------------------------------------------

    def test_second_order_sql_injection(self, client):
        """
        The activity-log endpoint must use parameterised queries even when the
        value it interpolates was originally retrieved from the database.

        Attack scenario: an attacker registers with a username that contains
        UNION-based SQL.  The INSERT is parameterised (safe), so the payload is
        stored verbatim.  When the activity endpoint later reads that username
        and embeds it in a second query via an f-string, the injected UNION
        executes — a classic second-order SQL injection.
        """
        # The registration INSERT is parameterised, so this is stored literally.
        # Column count matches the outer query: SELECT action, detail, created_at
        # datetime('now') satisfies Python's PARSE_DECLTYPES TIMESTAMP converter.
        malicious_name = "' UNION SELECT 'PWNED','x',datetime('now')--"
        reg = client.post(
            "/auth/register",
            json={
                "username": malicious_name,
                "email": "sqli2@example.com",
                "password": "InjectPass1!",
            },
        )
        assert reg.status_code == 201
        token = reg.get_json()["token"]
        user_id = reg.get_json()["user_id"]

        # Trigger the vulnerable endpoint.  It fetches the username from the DB
        # with a safe parameterised query, then embeds it in a second query
        # using an f-string — the UNION payload executes at this point.
        activity_resp = client.get(
            f"/users/{user_id}/activity",
            headers={"Authorization": f"Bearer {token}"},
        )

        assert activity_resp.status_code == 200, (
            f"Activity endpoint returned {activity_resp.status_code}; "
            "expected 200 — check DB error caused by injection mismatch"
        )
        rows = activity_resp.get_json() or []
        actions = [r.get("action") for r in rows if isinstance(r, dict)]
        assert "PWNED" not in actions, (
            "Second-order UNION injection succeeded: injected sentinel value "
            "'PWNED' appeared in the activity-log response"
        )
