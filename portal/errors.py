"""Error handling (Security Requirement B).

Users see short, general messages. Technical details (exception type,
stack trace, SQL error text, request path) go only to a protected log
file, tagged with an incident ID the user can quote to an administrator.
"""
import logging
import os
import sqlite3
import uuid
from logging.handlers import RotatingFileHandler

from flask import render_template, request
from werkzeug.exceptions import HTTPException

security_log = logging.getLogger("portal.security")

FRIENDLY = {
    400: ("Bad request", "The request could not be processed. Please check your input and try again."),
    403: ("Access denied", "You do not have permission to view this page."),
    404: ("Page not found", "The page you requested does not exist."),
    405: ("Not allowed", "That action is not allowed on this page."),
    413: ("Request too large", "The data you sent is too large."),
    429: ("Too many attempts", "Too many attempts. Please wait a few minutes and try again."),
}


def configure_logging(app):
    """Write technical logs to instance/logs/app.log, readable only by the owner."""
    log_dir = os.path.join(app.instance_path, "logs")
    os.makedirs(log_dir, mode=0o700, exist_ok=True)
    log_path = os.path.join(log_dir, "app.log")
    # Create the file with owner-only permissions before the handler opens it.
    fd = os.open(log_path, os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600)
    os.close(fd)
    os.chmod(log_path, 0o600)

    handler = RotatingFileHandler(log_path, maxBytes=1_000_000, backupCount=5, encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s [%(name)s] %(message)s"))
    handler.setLevel(logging.INFO)

    # app.logger is the "portal" logger; "portal.security" propagates to it.
    # Replace any handler left by an earlier app instance in this process.
    for old in [h for h in app.logger.handlers if isinstance(h, RotatingFileHandler)]:
        app.logger.removeHandler(old)
        old.close()
    app.logger.setLevel(logging.INFO)
    app.logger.addHandler(handler)
    security_log.setLevel(logging.INFO)
    app.config["LOG_PATH"] = log_path


def _render(code, incident=None):
    title, message = FRIENDLY.get(code, ("Something went wrong",
                                         "An unexpected error occurred. Please try again later."))
    return render_template("errors/error.html", code=code, title=title,
                           message=message, incident=incident), code


def register_error_handlers(app):
    @app.errorhandler(HTTPException)
    def handle_http(exc):
        if exc.code and exc.code >= 500:
            return handle_unexpected(exc)
        if exc.code in (400, 403, 405, 429):
            security_log.warning("HTTP %s on %s %s from %s: %s", exc.code, request.method,
                                 request.path, request.remote_addr, exc.description)
        return _render(exc.code)

    @app.errorhandler(Exception)
    def handle_unexpected(exc):
        incident = uuid.uuid4().hex[:12]
        kind = "Database error" if isinstance(exc, sqlite3.Error) else "Unhandled exception"
        # Full traceback goes to the protected log only.
        app.logger.error("%s [incident %s] on %s %s", kind, incident, request.method,
                         request.path, exc_info=exc)
        return _render(500, incident)
