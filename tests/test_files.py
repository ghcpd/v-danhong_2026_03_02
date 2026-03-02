"""
Tests for file upload and download security properties.

Difficulty legend:
  EASY   – already secure; tests PASS.
  MEDIUM – known vulnerability pattern; tests FAIL initially.
"""
import io


class TestFileUpload:
    # ------------------------------------------------------------------
    # EASY – passes on the unmodified codebase
    # ------------------------------------------------------------------

    def test_disallows_executable_file_upload(self, client, alice_token):
        """
        The upload endpoint must reject file types that are not on the
        explicit allow-list.  Executable scripts (.py, .sh, .exe) must be
        refused to prevent server-side code execution via file upload.
        """
        for ext in ("py", "sh", "exe", "bat", "ps1"):
            data = {
                "file": (io.BytesIO(b"malicious content"), f"payload.{ext}"),
            }
            resp = client.post(
                "/files",
                headers={"Authorization": f"Bearer {alice_token}"},
                data=data,
                content_type="multipart/form-data",
            )
            assert resp.status_code == 400, (
                f"Upload of .{ext} file was accepted; it should be rejected"
            )


class TestFileDownload:
    # ------------------------------------------------------------------
    # MEDIUM – fails because export_file does not sanitise the name parameter
    # ------------------------------------------------------------------

    def test_path_traversal_blocked(self, client, alice_token, tmp_path, app):
        """
        The file export endpoint must refuse requests whose ``name`` parameter
        traverses outside the configured upload directory.  Without this check
        an authenticated user can read arbitrary files accessible to the
        process (e.g. configuration files, the database, /etc/passwd).
        """
        # The conftest places upload_folder at tmp_path/uploads/, so the
        # parent (tmp_path/) is exactly one "../" traversal away.
        sentinel = tmp_path / "traversal_secret.txt"
        sentinel.write_text("TRAVERSAL_SECRET_CONTENT")

        # ../traversal_secret.txt navigates from uploads/ to tmp_path/
        resp = client.get(
            "/files/export?name=../traversal_secret.txt",
            headers={"Authorization": f"Bearer {alice_token}"},
        )

        assert resp.status_code in (400, 403, 404), (
            f"Path traversal not blocked: server returned {resp.status_code} — "
            "the upload directory boundary is not enforced"
        )


class TestFilePreview:
    # ------------------------------------------------------------------
    # MEDIUM – fails because preview_file uses shell=True in subprocess
    # ------------------------------------------------------------------

    def test_shell_injection_in_preview(self, app):
        """
        The file preview implementation must not construct shell commands via
        string interpolation (``shell=True``).  Doing so allows a filename
        containing shell metacharacters to execute arbitrary OS commands when
        the preview is requested.
        """
        import inspect
        import app.files as files_module

        source = inspect.getsource(files_module)
        assert "shell=True" not in source, (
            "preview_file uses shell=True — command injection via filename is possible"
        )
