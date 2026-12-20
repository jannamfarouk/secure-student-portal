"""Registration, login and logout."""
import sqlite3

from flask import Blueprint, abort, flash, g, redirect, render_template, request, session, url_for

from .crypto import hash_password, needs_rehash, verify_password
from .db import execute, get_db, query
from .errors import security_log
from .security import login_user, throttle
from .students import encrypt_national_id
from .validation import (ValidationError, validate_email, validate_name, validate_national_id,
                         validate_password, validate_student_id)

bp = Blueprint("auth", __name__)

GENERIC_REGISTER_ERROR = ("Registration could not be completed. If you already have an account, "
                          "please log in, or contact the registrar.")


@bp.route("/register", methods=["GET", "POST"])
def register():
    if g.user is not None:
        return redirect(url_for("index"))
    form = {}
    if request.method == "POST":
        form = {k: request.form.get(k, "") for k in ("student_id", "full_name", "email", "national_id")}
        try:
            student_id = validate_student_id(form["student_id"])
            full_name = validate_name(form["full_name"])
            email = validate_email(form["email"])
            national_id = validate_national_id(form["national_id"])
            password = validate_password(request.form.get("password"))
            if password != request.form.get("confirm_password"):
                raise ValidationError("Passwords do not match.")
        except ValidationError as exc:
            flash(str(exc), "error")
            return render_template("auth/register.html", form=form), 400

        conn = get_db()
        try:
            existing = query("SELECT * FROM students WHERE student_id = ?", (student_id,), one=True)
            if existing and (existing["user_id"] is not None or existing["email"] != email):
                raise ValueError("student record already claimed or email mismatch")
            if query("SELECT 1 FROM users WHERE email = ?", (email,), one=True):
                raise ValueError("email already registered")

            cur = conn.execute(
                "INSERT INTO users (email, password_hash, role) VALUES (?, ?, 'student')",
                (email, hash_password(password)),
            )
            user_id = cur.lastrowid
            nid_enc = encrypt_national_id(national_id, student_id)
            if existing:
                # An administrator pre-created this record: link it to the new account.
                conn.execute(
                    "UPDATE students SET user_id = ?, full_name = ?, "
                    "national_id_enc = COALESCE(?, national_id_enc), updated_at = datetime('now') "
                    "WHERE id = ?",
                    (user_id, full_name, nid_enc, existing["id"]),
                )
            else:
                conn.execute(
                    "INSERT INTO students (user_id, student_id, full_name, email, national_id_enc) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (user_id, student_id, full_name, email, nid_enc),
                )
            conn.commit()
        except (ValueError, sqlite3.IntegrityError) as exc:
            conn.rollback()
            # Same message whatever the reason, so accounts cannot be enumerated.
            security_log.info("Registration refused for %s / %s: %s", student_id, email, exc)
            flash(GENERIC_REGISTER_ERROR, "error")
            return render_template("auth/register.html", form=form), 400

        flash("Account created. Please log in.", "success")
        return redirect(url_for("auth.login"))
    return render_template("auth/register.html", form=form)


@bp.route("/login", methods=["GET", "POST"])
def login():
    if g.user is not None:
        return redirect(url_for("index"))
    email_value = ""
    if request.method == "POST":
        email_value = request.form.get("email", "")
        try:
            email = validate_email(email_value)
            password = request.form.get("password", "")
            if not password or len(password) > 128:
                raise ValidationError("bad password field")
        except ValidationError:
            flash("Invalid email or password.", "error")
            return render_template("auth/login.html", email=email_value), 401

        if throttle.is_blocked(email):
            security_log.warning("Login throttled for %s from %s", email, request.remote_addr)
            abort(429)

        user = query("SELECT id, password_hash FROM users WHERE email = ?", (email,), one=True)
        if not verify_password(user["password_hash"] if user else None, password):
            throttle.fail(email)
            security_log.info("Failed login for %s from %s", email, request.remote_addr)
            flash("Invalid email or password.", "error")
            return render_template("auth/login.html", email=email_value), 401

        throttle.reset(email)
        if needs_rehash(user["password_hash"]):
            execute("UPDATE users SET password_hash = ? WHERE id = ?", (hash_password(password), user["id"]))
        login_user(user["id"])
        security_log.info("Login success for user %s", user["id"])
        return redirect(url_for("index"))
    return render_template("auth/login.html", email=email_value)


@bp.route("/logout", methods=["POST"])
def logout():
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("auth.login"))
