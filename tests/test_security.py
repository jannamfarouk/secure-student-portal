import sqlite3

import pytest

from portal.crypto import (DecryptionError, FieldCipher, hash_password, verify_password)
from portal.db import query

from conftest import PASSWORD, csrf, login, post, register


# --- Cryptography ------------------------------------------------------------

def test_national_id_is_encrypted_at_rest(client, app):
    register(client)
    with app.app_context():
        row = query("SELECT national_id_enc FROM students WHERE student_id = ?", ("S2026001",), one=True)
    assert row["national_id_enc"] and "29001011234567" not in row["national_id_enc"]
    raw = open(app.config["DATABASE"], "rb").read()
    assert b"29001011234567" not in raw


def test_aes_gcm_roundtrip_unique_nonces_and_tamper_detection():
    import os
    c = FieldCipher(os.urandom(32))
    a = c.encrypt("secret", "ctx:1")
    b = c.encrypt("secret", "ctx:1")
    assert a != b                                   # random nonce each time
    assert c.decrypt(a, "ctx:1") == "secret"
    with pytest.raises(DecryptionError):
        c.decrypt(a, "ctx:2")                       # bound to its record (AAD)
    tampered = a[:-4] + ("AAAA" if not a.endswith("AAAA") else "BBBB")
    with pytest.raises(DecryptionError):
        c.decrypt(tampered, "ctx:1")
    with pytest.raises(DecryptionError):
        FieldCipher(os.urandom(32)).decrypt(a, "ctx:1")  # wrong key


def test_passwords_are_argon2id_hashed(client, app):
    register(client)
    with app.app_context():
        row = query("SELECT password_hash FROM users WHERE email = ?", ("student@test.example",), one=True)
    assert row["password_hash"].startswith("$argon2id$")
    assert PASSWORD not in row["password_hash"]
    assert verify_password(row["password_hash"], PASSWORD)
    assert not verify_password(row["password_hash"], "wrong")
    assert not verify_password(None, PASSWORD)
    assert hash_password(PASSWORD) != hash_password(PASSWORD)   # salted


def test_missing_key_refuses_to_start(tmp_path, monkeypatch):
    from portal import create_app
    from portal.crypto import CryptoConfigError
    monkeypatch.delenv("PORTAL_ENC_KEY", raising=False)
    monkeypatch.delenv("PORTAL_ENC_KEY_FILE", raising=False)
    with pytest.raises(CryptoConfigError):
        create_app({"TESTING": True, "INSTANCE_PATH": str(tmp_path / "i"), "DATABASE": str(tmp_path / "d")})


# --- SQL injection -----------------------------------------------------------

INJECTIONS = ["' OR '1'='1", "admin@test.example' --", "x' UNION SELECT 1,2,3 --",
              "'; DROP TABLE users; --"]


@pytest.mark.parametrize("payload", INJECTIONS)
def test_login_injection_fails(client, app, payload):
    resp = post(client, "/login", {"email": payload, "password": payload})
    assert resp.status_code == 401
    resp = post(client, "/login", {"email": "admin@test.example", "password": payload})
    assert resp.status_code == 401
    with app.app_context():
        assert query("SELECT COUNT(*) AS n FROM users", one=True)["n"] == 1   # table intact


@pytest.mark.parametrize("payload", INJECTIONS + ["%", "_"])
def test_admin_search_treats_input_as_data(client, app, payload):
    register(client)
    login(client, "admin@test.example")
    page = client.get("/admin/", query_string={"q": payload}).get_data(as_text=True)
    assert "No students match" in page
    with app.app_context():
        assert query("SELECT COUNT(*) AS n FROM students", one=True)["n"] == 1


def test_sqli_demo_script_shows_difference():
    import importlib.util, pathlib
    path = pathlib.Path(__file__).parent.parent / "scripts" / "sqli_demo.py"
    spec = importlib.util.spec_from_file_location("sqli_demo", path)
    demo = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(demo)
    conn = demo.build_db()
    _, unsafe_rows = demo.unsafe_lookup(conn, "' OR '1'='1")
    _, safe_rows = demo.safe_lookup(conn, "' OR '1'='1")
    assert len(unsafe_rows) == 3 and safe_rows == []


# --- Error handling ----------------------------------------------------------

def test_404_is_generic(client):
    resp = client.get("/does-not-exist")
    assert resp.status_code == 404 and b"Page not found" in resp.data


def test_database_error_hidden_from_user_but_logged(client, app):
    @app.route("/boom")
    def boom():
        raise sqlite3.OperationalError("no such table: secret_internal_table")

    resp = client.get("/boom")
    body = resp.get_data(as_text=True)
    assert resp.status_code == 500
    assert "secret_internal_table" not in body and "Traceback" not in body
    assert "Reference:" in body
    log = open(app.config["LOG_PATH"], encoding="utf-8").read()
    assert "secret_internal_table" in log and "Traceback" in log


def test_log_file_is_owner_only(app):
    import os, stat
    mode = stat.S_IMODE(os.stat(app.config["LOG_PATH"]).st_mode)
    assert mode == 0o600


def test_invalid_id_in_url_gives_404_not_crash(client):
    login(client, "admin@test.example")
    assert client.get("/admin/students/1%20OR%201=1").status_code == 404
    assert client.get("/admin/students/999999").status_code == 404


# --- Session / access control -------------------------------------------------

def test_login_message_does_not_reveal_which_part_failed(client):
    a = post(client, "/login", {"email": "nobody@test.example", "password": "x"}).data
    b = post(client, "/login", {"email": "admin@test.example", "password": "wrong-password1"}).data
    assert b"Invalid email or password" in a and b"Invalid email or password" in b


def test_login_throttled_after_repeated_failures(client):
    for _ in range(5):
        post(client, "/login", {"email": "admin@test.example", "password": "wrong-password1"})
    resp = login(client, "admin@test.example")
    assert resp.status_code == 429


def test_csrf_required(client):
    client.get("/login")
    resp = client.post("/login", data={"email": "admin@test.example", "password": PASSWORD})
    assert resp.status_code == 400


def test_student_cannot_reach_admin(client):
    register(client)
    login(client, "student@test.example")
    assert client.get("/admin/").status_code == 403


def test_anonymous_redirected(client):
    assert client.get("/me/").status_code == 302
    assert client.get("/admin/").status_code == 302


def test_security_headers(client):
    resp = client.get("/login")
    assert "frame-ancestors 'none'" in resp.headers["Content-Security-Policy"]
    assert resp.headers["X-Content-Type-Options"] == "nosniff"


def test_output_is_escaped(client, app):
    login(client, "admin@test.example")
    resp = client.get("/admin/", query_string={"q": "<script>alert(1)</script>"})
    assert b"<script>alert(1)</script>" not in resp.data
