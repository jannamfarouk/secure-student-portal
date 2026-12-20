import os
import re
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from portal import create_app  # noqa: E402
from portal.crypto import hash_password  # noqa: E402
from portal.db import execute  # noqa: E402
from portal.security import throttle  # noqa: E402

PASSWORD = "CorrectHorse42!"


@pytest.fixture
def app(tmp_path):
    throttle._failures.clear()
    app = create_app({
        "TESTING": True,
        "INSTANCE_PATH": str(tmp_path / "instance"),
        "DATABASE": str(tmp_path / "test.sqlite3"),
        "ENC_KEY": os.urandom(32),
        "SECRET_KEY": "test-secret",
    })
    with app.app_context():
        execute("INSERT INTO users (email, password_hash, role) VALUES (?, ?, 'admin')",
                ("admin@test.example", hash_password(PASSWORD)))
    return app


@pytest.fixture
def client(app):
    return app.test_client()


def csrf(client, path="/login"):
    html = client.get(path).get_data(as_text=True)
    return re.search(r'name="_csrf" value="([^"]+)"', html).group(1)


def post(client, path, data, token_page=None):
    data = dict(data)
    data["_csrf"] = csrf(client, token_page or path)
    return client.post(path, data=data)


def login(client, email, password=PASSWORD):
    return post(client, "/login", {"email": email, "password": password})


def register(client, **overrides):
    data = {"student_id": "S2026001", "full_name": "Test Student", "email": "student@test.example",
            "national_id": "29001011234567", "password": PASSWORD, "confirm_password": PASSWORD}
    data.update(overrides)
    return post(client, "/register", data)
