"""
app.py — Secure Login System (Flask)

Run with:
    python3 app.py

Then visit http://127.0.0.1:5000
"""

import os
import secrets
from datetime import timedelta
from functools import wraps

from flask import (
    Flask, render_template, request, redirect, url_for, session, flash,
)
from flask_wtf import CSRFProtect

import database as db
import auth

app = Flask(__name__)

# SECRET_KEY signs the session cookie. In production, set this via an
# environment variable / secrets manager — never hardcode it in source.
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", secrets.token_hex(32))

# --- Session cookie hardening -----------------------------------------
app.config["SESSION_COOKIE_HTTPONLY"] = True      # JS can't read the cookie (mitigates XSS token theft)
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"     # mitigates basic CSRF via cross-site requests
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(minutes=30)
# SESSION_COOKIE_SECURE should be True in production (HTTPS only). It's left
# togglable via env var here so the app still runs over plain HTTP for local
# testing/demo purposes without silently dropping the session cookie.
app.config["SESSION_COOKIE_SECURE"] = os.environ.get("FORCE_SECURE_COOKIES", "false").lower() == "true"

csrf = CSRFProtect(app)  # enforces a CSRF token on every state-changing POST form

MAX_LOGIN_ATTEMPTS = 5
LOCKOUT_MINUTES = 15


@app.before_request
def ensure_db():
    if not os.path.exists(db.DB_PATH):
        db.init_db()


@app.after_request
def set_security_headers(response):
    # Baseline security headers — defense in depth, not a substitute for
    # the app-level protections (hashing, parameterized queries, CSRF, etc.)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Content-Security-Policy"] = "default-src 'self'; img-src 'self' data:;"
    return response


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("user_id"):
            flash("Please log in to continue.", "error")
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


# ---------------------------------------------------------------------------
# Registration
# ---------------------------------------------------------------------------

@app.route("/", methods=["GET"])
def index():
    if session.get("user_id"):
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")

        ok, msg = auth.validate_email(email)
        if not ok:
            flash(msg, "error")
            return render_template("register.html")

        ok, msg = auth.validate_password_strength(password)
        if not ok:
            flash(msg, "error")
            return render_template("register.html")

        if password != confirm:
            flash("Passwords do not match.", "error")
            return render_template("register.html")

        # Parameterized lookup — email is bound as data, never concatenated
        # into SQL, so injection payloads in the email field are inert.
        if db.get_user_by_email(email) is not None:
            # Same generic message pattern as login: don't reveal whether
            # this specific email already has an account beyond what's
            # necessary here (registration does need to tell the user,
            # but we avoid leaking anything else about the account).
            flash("An account with that email already exists.", "error")
            return render_template("register.html")

        password_hash = auth.hash_password(password)
        db.create_user(email, password_hash)
        flash("Account created. You can now log in.", "success")
        return redirect(url_for("login"))

    return render_template("register.html")


# ---------------------------------------------------------------------------
# Login
# ---------------------------------------------------------------------------

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        user = db.get_user_by_email(email)

        # Generic error for both "no such user" and "wrong password" —
        # prevents an attacker from using the login form to enumerate
        # which emails have registered accounts.
        generic_error = "Invalid email or password."

        if user is None:
            flash(generic_error, "error")
            return render_template("login.html")

        if db.is_locked(user):
            flash(f"This account is temporarily locked due to repeated failed "
                  f"attempts. Try again in a few minutes.", "error")
            return render_template("login.html")

        if not auth.verify_password(password, user["password_hash"]):
            now_locked = db.record_failed_login(
                email, max_attempts=MAX_LOGIN_ATTEMPTS, lockout_minutes=LOCKOUT_MINUTES
            )
            if now_locked:
                flash(f"Too many failed attempts. Account locked for "
                      f"{LOCKOUT_MINUTES} minutes.", "error")
            else:
                flash(generic_error, "error")
            return render_template("login.html")

        db.reset_failed_attempts(email)

        if user["totp_enabled"]:
            # Don't grant a full session yet — stash a pending identity and
            # require a valid TOTP code before completing login.
            session.clear()
            session["pending_user_id"] = user["id"]
            return redirect(url_for("verify_2fa"))

        session.clear()
        session.permanent = True
        session["user_id"] = user["id"]
        flash("Logged in successfully.", "success")
        return redirect(url_for("dashboard"))

    return render_template("login.html")


@app.route("/verify-2fa", methods=["GET", "POST"])
def verify_2fa():
    pending_id = session.get("pending_user_id")
    if not pending_id:
        return redirect(url_for("login"))

    if request.method == "POST":
        code = request.form.get("code", "").strip()
        user = db.get_user_by_id(pending_id)
        if user and auth.verify_totp_code(user["totp_secret"], code):
            session.clear()
            session.permanent = True
            session["user_id"] = user["id"]
            flash("Logged in successfully.", "success")
            return redirect(url_for("dashboard"))
        flash("Invalid or expired authentication code.", "error")

    return render_template("verify_2fa.html")


@app.route("/logout")
def logout():
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("login"))


# ---------------------------------------------------------------------------
# Dashboard + 2FA management (requires an active session)
# ---------------------------------------------------------------------------

@app.route("/dashboard")
@login_required
def dashboard():
    user = db.get_user_by_id(session["user_id"])
    return render_template("dashboard.html", user=user)


@app.route("/setup-2fa", methods=["GET", "POST"])
@login_required
def setup_2fa():
    user = db.get_user_by_id(session["user_id"])

    if user["totp_enabled"]:
        flash("Two-factor authentication is already enabled.", "success")
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        code = request.form.get("code", "").strip()
        secret = session.get("pending_totp_secret")
        if not secret:
            flash("Setup session expired — please start again.", "error")
            return redirect(url_for("setup_2fa"))

        if auth.verify_totp_code(secret, code):
            db.set_totp_secret(user["id"], secret)
            db.enable_totp(user["id"])
            session.pop("pending_totp_secret", None)
            flash("Two-factor authentication is now enabled.", "success")
            return redirect(url_for("dashboard"))

        flash("That code didn't match. Scan the QR code again and try the "
              "current 6-digit code.", "error")

    # Generate (or reuse) a pending secret for this setup session so the
    # QR code stays the same across a failed-verification retry.
    secret = session.get("pending_totp_secret")
    if not secret:
        secret = auth.generate_totp_secret()
        session["pending_totp_secret"] = secret

    uri = auth.get_totp_uri(secret, user["email"])
    qr_data_uri = auth.totp_qr_code_data_uri(uri)
    return render_template(
        "setup_2fa.html", qr_data_uri=qr_data_uri, secret=secret
    )


@app.route("/disable-2fa", methods=["POST"])
@login_required
def disable_2fa():
    user = db.get_user_by_id(session["user_id"])
    password = request.form.get("password", "")

    # Require the current password again before turning off 2FA — a
    # sensitive action shouldn't be doable with just an open session.
    if not auth.verify_password(password, user["password_hash"]):
        flash("Incorrect password. Two-factor authentication was not disabled.", "error")
        return redirect(url_for("dashboard"))

    db.disable_totp(user["id"])
    flash("Two-factor authentication has been disabled.", "success")
    return redirect(url_for("dashboard"))


if __name__ == "__main__":
    db.init_db()
    # debug=False by default — Flask's debugger/reloader can leak source
    # and allow remote code execution if ever exposed; keep it off outside
    # of active local development.
    app.run(host="127.0.0.1", port=5000, debug=False)
