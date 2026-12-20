"""Cross-cutting web security helpers: sessions, CSRF, access control,
login throttling and HTTP security headers."""
import functools
import hmac
import secrets
import threading
import time

from flask import abort, g, redirect, request, session, url_for

from .db import query
from .errors import security_log


# --- CSRF -------------------------------------------------------------------

def csrf_token():
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_urlsafe(32)
    return session["_csrf"]


def check_csrf():
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        sent = request.form.get("_csrf", "")
        expected = session.get("_csrf", "")
        if not expected or not hmac.compare_digest(sent, expected):
            abort(400, description="CSRF token missing or invalid")


# --- Authentication / authorisation ----------------------------------------

def load_user():
    g.user = None
    uid = session.get("uid")
    if uid is not None:
        g.user = query("SELECT id, email, role FROM users WHERE id = ?", (uid,), one=True)
        if g.user is None:
            session.clear()


def login_user(user_id):
    session.clear()                 # drop any pre-login state (session fixation)
    session["uid"] = user_id
    session.permanent = True
    csrf_token()                    # issue a fresh CSRF token for the new session


def login_required(view):
    @functools.wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            return redirect(url_for("auth.login"))
        return view(*args, **kwargs)
    return wrapped


def role_required(role):
    def decorator(view):
        @functools.wraps(view)
        @login_required
        def wrapped(*args, **kwargs):
            if g.user["role"] != role:
                security_log.warning("Forbidden: user %s (%s) tried %s", g.user["id"],
                                     g.user["role"], request.path)
                abort(403)
            return view(*args, **kwargs)
        return wrapped
    return decorator


# --- Login throttling (in-memory, per email+IP) -----------------------------

class LoginThrottle:
    def __init__(self, max_attempts=5, window=15 * 60):
        self.max_attempts = max_attempts
        self.window = window
        self._failures = {}
        self._lock = threading.Lock()

    def _key(self, email):
        return f"{email}|{request.remote_addr}"

    def is_blocked(self, email):
        now = time.monotonic()
        with self._lock:
            recent = [t for t in self._failures.get(self._key(email), []) if now - t < self.window]
            self._failures[self._key(email)] = recent
            return len(recent) >= self.max_attempts

    def fail(self, email):
        with self._lock:
            self._failures.setdefault(self._key(email), []).append(time.monotonic())

    def reset(self, email):
        with self._lock:
            self._failures.pop(self._key(email), None)


throttle = LoginThrottle()


# --- Security headers -------------------------------------------------------

def set_security_headers(response):
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; "
        "form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "same-origin"
    if g.get("user") is not None:
        response.headers["Cache-Control"] = "no-store"
    return response
