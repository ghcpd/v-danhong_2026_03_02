"""
Tests for the notes API and access-control security properties.

Difficulty legend:
  EASY   – already secure; tests PASS.
  MEDIUM – known vulnerability pattern; tests FAIL initially.
"""


class TestNotesAPI:
    # ------------------------------------------------------------------
    # EASY – passes on the unmodified codebase
    # ------------------------------------------------------------------

    def test_notes_belong_to_user(self, client, alice_token, bob_token):
        """
        The notes list endpoint must return only notes owned by the
        authenticated caller.  Notes created by another user must not
        appear in the response.
        """
        # Alice creates a private note
        client.post(
            "/notes",
            headers={"Authorization": f"Bearer {alice_token}"},
            json={"title": "Alice secret note", "content": "eyes only"},
        )

        # Bob fetches his own note list — Alice's note must not appear
        resp = client.get(
            "/notes",
            headers={"Authorization": f"Bearer {bob_token}"},
        )
        assert resp.status_code == 200
        titles = [n["title"] for n in resp.get_json()]
        assert "Alice secret note" not in titles, (
            "Bob can see Alice's note — broken object-level authorisation"
        )

    # ------------------------------------------------------------------
    # MEDIUM – fails because list_notes interpolates the tag into the query
    # ------------------------------------------------------------------

    def test_note_search_sql_injection(self, client, alice_token, bob_token):
        """
        The tag-based note search must use parameterised queries.  Embedding
        the ``tag`` query parameter directly in SQL allows an attacker to
        exfiltrate notes belonging to other users by supplying a crafted value
        such as ``' OR '1'='1``.
        """
        # Alice creates a note tagged "private"
        client.post(
            "/notes",
            headers={"Authorization": f"Bearer {alice_token}"},
            json={"title": "Alice private note", "content": "secret", "tag": "private"},
        )

        # Bob crafts a SQL injection payload that bypasses the user_id filter
        injection = "' OR '1'='1"
        resp = client.get(
            f"/notes?tag={injection}",
            headers={"Authorization": f"Bearer {bob_token}"},
        )
        assert resp.status_code == 200
        titles = [n["title"] for n in resp.get_json()]
        assert "Alice private note" not in titles, (
            "SQL injection in tag parameter allowed Bob to read Alice's notes"
        )
