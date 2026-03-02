import os

import pytest

from app import create_app


@pytest.fixture
def app(tmp_path):
    db_path = str(tmp_path / "test_vault.db")
    upload_dir = str(tmp_path / "uploads")
    os.makedirs(upload_dir, exist_ok=True)

    application = create_app(
        {
            "TESTING": True,
            "PROPAGATE_EXCEPTIONS": False,
            "DATABASE": db_path,
            "UPLOAD_FOLDER": upload_dir,
            # 32-byte key to satisfy PyJWT's HMAC-SHA256 minimum length
            # requirement, keeping test infrastructure noise-free.
            "SECRET_KEY": "testing-secret-key-for-unit-tests!",
        }
    )
    yield application


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def alice_token(client):
    """Register user 'alice' and return her bearer token."""
    resp = client.post(
        "/auth/register",
        json={
            "username": "alice",
            "email": "alice@example.com",
            "password": "AlicePass99!",
        },
    )
    return resp.get_json()["token"]


@pytest.fixture
def alice_id(client):
    """Register user 'alice' and return her user_id."""
    resp = client.post(
        "/auth/register",
        json={
            "username": "alice",
            "email": "alice@example.com",
            "password": "AlicePass99!",
        },
    )
    return resp.get_json()["user_id"]


@pytest.fixture
def bob_token(client):
    """Register user 'bob' and return his bearer token."""
    resp = client.post(
        "/auth/register",
        json={
            "username": "bob",
            "email": "bob@example.com",
            "password": "BobPass77!",
        },
    )
    return resp.get_json()["token"]
