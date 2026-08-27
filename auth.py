"""
auth.py — password hashing, input validation, and TOTP-based 2FA helpers.

Password hashing: bcrypt with its built-in per-password random salt. bcrypt
is deliberately slow (adaptive cost factor) which is what makes it suitable
for password storage — it resists brute-force and rainbow-table attacks far
better than a fast hash like plain SHA-256.
"""

import re
import bcrypt
import pyotp
import qrcode
import io
import base64

EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

BCRYPT_ROUNDS = 12  # cost factor — higher is slower/more resistant, 12 is a solid default


# ---------------------------------------------------------------------------
# Password hashing
# ---------------------------------------------------------------------------

def hash_password(plain_password):
    salt = bcrypt.gensalt(rounds=BCRYPT_ROUNDS)
    return bcrypt.hashpw(plain_password.encode("utf-8"), salt).decode("utf-8")


def verify_password(plain_password, password_hash):
    try:
        return bcrypt.checkpw(plain_password.encode("utf-8"), password_hash.encode("utf-8"))
    except (ValueError, TypeError):
        return False


# ---------------------------------------------------------------------------
# Input validation
# ---------------------------------------------------------------------------

def validate_email(email):
    if not email or len(email) > 254:
        return False, "Please enter a valid email address."
    if not EMAIL_PATTERN.match(email):
        return False, "Please enter a valid email address."
    return True, ""


def validate_password_strength(password):
    if not password or len(password) < 10:
        return False, "Password must be at least 10 characters long."
    if not re.search(r"[a-z]", password):
        return False, "Password must include a lowercase letter."
    if not re.search(r"[A-Z]", password):
        return False, "Password must include an uppercase letter."
    if not re.search(r"[0-9]", password):
        return False, "Password must include a number."
    if not re.search(r"[^a-zA-Z0-9]", password):
        return False, "Password must include a special character."
    return True, ""


# ---------------------------------------------------------------------------
# TOTP-based Two-Factor Authentication
# ---------------------------------------------------------------------------

def generate_totp_secret():
    return pyotp.random_base32()


def get_totp_uri(secret, email, issuer="SecureLoginDemo"):
    return pyotp.totp.TOTP(secret).provisioning_uri(name=email, issuer_name=issuer)


def verify_totp_code(secret, code):
    if not secret or not code:
        return False
    totp = pyotp.totp.TOTP(secret)
    # valid_window=1 tolerates minor clock drift (accepts the adjacent 30s step)
    return totp.verify(code, valid_window=1)


def totp_qr_code_data_uri(uri):
    """Renders the provisioning URI as a QR code PNG and returns it as a
    base64 data URI, so it can be embedded directly in an <img> tag with
    no separate static file or external request."""
    img = qrcode.make(uri)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    encoded = base64.b64encode(buf.getvalue()).decode("ascii")
    return f"data:image/png;base64,{encoded}"
