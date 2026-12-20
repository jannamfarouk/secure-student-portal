"""Secure Student Portal - application factory."""
import os
import secrets
from datetime import timedelta

import click
from flask import Flask, redirect, url_for, g

from . import db
from .crypto import FieldCipher, load_key, hash_password
from .errors import configure_logging, register_error_handlers
from .security import check_csrf, csrf_token, load_user, set_security_headers


def create_app(test_config=None):
    app = Flask(__name__, instance_relative_config=True,
                instance_path=(test_config or {}).get("INSTANCE_PATH"))
    os.makedirs(app.instance_path, mode=0o700, exist_ok=True)

    secret = os.environ.get("PORTAL_SECRET_KEY")
    app.config.from_mapping(
        SECRET_KEY=secret or secrets.token_hex(32),
        DATABASE=os.path.join(app.instance_path, "portal.sqlite3"),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("PORTAL_SECURE_COOKIES", "0") == "1",
        PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
        MAX_CONTENT_LENGTH=64 * 1024,
        PROPAGATE_EXCEPTIONS=False,
    )
    if test_config:
        app.config.update(test_config)
    if not secret and not app.config.get("TESTING"):
        app.logger.warning("PORTAL_SECRET_KEY not set; using a random key (sessions reset on restart).")

    # Key comes from the environment, never from the DB or source code.
    app.extensions["field_cipher"] = FieldCipher(app.config.get("ENC_KEY") or load_key())

    configure_logging(app)
    register_error_handlers(app)
    db.init_app(app)

    app.before_request(load_user)
    app.before_request(check_csrf)
    app.after_request(set_security_headers)
    app.jinja_env.globals["csrf_token"] = csrf_token

    from . import admin, auth, student
    app.register_blueprint(auth.bp)
    app.register_blueprint(student.bp)
    app.register_blueprint(admin.bp)

    @app.route("/")
    def index():
        if g.user is None:
            return redirect(url_for("auth.login"))
        return redirect(url_for("admin.dashboard" if g.user["role"] == "admin" else "student.profile"))

    @app.cli.command("create-admin")
    @click.option("--email", prompt=True)
    @click.password_option()
    def create_admin(email, password):
        """Create an administrator account."""
        from .validation import ValidationError, validate_email, validate_password
        try:
            email = validate_email(email)
            validate_password(password)
        except ValidationError as exc:
            raise click.ClickException(str(exc))
        db.init_db()
        if db.query("SELECT 1 FROM users WHERE email = ?", (email,), one=True):
            raise click.ClickException("That email is already registered.")
        db.execute("INSERT INTO users (email, password_hash, role) VALUES (?, ?, 'admin')",
                   (email, hash_password(password)))
        click.echo(f"Administrator {email} created.")

    with app.app_context():
        db.init_db()

    return app
