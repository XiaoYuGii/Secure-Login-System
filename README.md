# Secure Login System

A Flask web app implementing secure authentication end to end: hashed
passwords, input validation, SQL-injection-safe queries, server-side
sessions with logout, and optional TOTP-based two-factor authentication.

## Setup

```bash
pip install -r requirements.txt
python3 app.py
```

Visit **http://127.0.0.1:5000** — it redirects to the login page. Click
"Register" to create the first account.

For 2FA, use any TOTP authenticator app (Google Authenticator, Authy,
1Password, etc.) to scan the QR code shown at Dashboard → Set up 2FA.

## How each requirement is met

### Hashed passwords (bcrypt)
`auth.py` hashes every password with **bcrypt** (`hash_password` /
`verify_password`), which salts each password automatically and uses a
deliberately slow, adaptive cost factor (`BCRYPT_ROUNDS = 12`). That
slowness is the point — it makes brute-forcing stolen hashes far more
expensive than a fast hash like plain SHA-256 would. Plaintext passwords
are never stored or logged anywhere.

### Input validation & SQL injection protection
- `auth.py` validates email format and enforces password strength
  (10+ characters, upper/lower case, a digit, a symbol) before anything
  touches the database.
- `database.py` uses **parameterized queries exclusively** — every value
  is passed as a bound `?` placeholder, never string-concatenated into
  SQL. This is what actually prevents SQL injection: user input can never
  be interpreted as SQL syntax, regardless of what characters it contains.
  Verified manually with a classic `' OR '1'='1' --` payload in the email
  field — it's treated as a literal (non-matching) string, not a query
  condition.
- Login and registration errors are intentionally generic ("Invalid email
  or password") so the app doesn't reveal which emails have accounts
  (prevents user enumeration).
- Failed logins are rate-limited: **5 failed attempts locks the account
  for 15 minutes** (`database.py`, `record_failed_login` / `is_locked`).

### Session management with logout
- Sessions are Flask's signed, server-verified cookies with
  `HttpOnly` (blocks JS access, mitigating XSS-based token theft),
  `SameSite=Lax` (mitigates basic CSRF), and a 30-minute expiry.
  `SESSION_COOKIE_SECURE` is togglable via env var — turn it on
  (`FORCE_SECURE_COOKIES=true`) whenever this runs behind HTTPS.
- **CSRF protection** via Flask-WTF's `CSRFProtect` — every state-changing
  form includes a per-session CSRF token that's validated server-side.
- `/logout` clears the session outright.
- Basic security response headers (`X-Content-Type-Options`,
  `X-Frame-Options`, `Content-Security-Policy`, `Referrer-Policy`) are
  added on every response as defense in depth.

### Optional 2FA (TOTP)
- Uses `pyotp` for standard **TOTP** (the same algorithm behind Google
  Authenticator/Authy), with a 30-second time step and a ±1 step window
  to tolerate minor clock drift.
- Setup (`/setup-2fa`) shows a QR code (rendered locally as a base64 data
  URI — no external image request) and the raw secret as a manual-entry
  fallback, and **requires one valid code before 2FA is actually turned
  on** — so a typo'd secret can't lock the user out of their own account.
  While 2FA is enabled, `/verify-2fa` gates the second half of login: a
  correct password alone only creates a *pending* session, not a full one.
- Disabling 2FA (`/disable-2fa`) requires re-entering the current
  password — a sensitive change shouldn't be doable from an open tab
  alone.

## What was tested

All of the following were verified against a running instance before
delivery:
- Registration with a weak password is rejected with a specific reason.
- A SQL-injection payload in the login email field fails safely with the
  generic "Invalid email or password" message (not a server error, not a
  bypass).
- Correct registration → login → dashboard flow works.
- 5 consecutive failed logins locks the account; even the *correct*
  password is rejected while locked.
- Full 2FA lifecycle: enable with QR-derived secret → logout → login
  prompts for a code → wrong code rejected → correct code succeeds →
  disabling 2FA is blocked with the wrong password and succeeds with the
  right one.

## Known limitations (this is a learning project, not a production system)

- SQLite with a fresh connection per query is fine for a demo; a real
  deployment should use a connection pool and a production database.
- No email verification step on registration, no password-reset flow, and
  no rate limiting by IP (only by account) — a real system would add both,
  typically via a reverse proxy or a library like Flask-Limiter.
- `debug=False` is set deliberately — Flask's debugger allows remote code
  execution if it's ever exposed publicly, so never flip that on outside
  active local development.
- Run this behind HTTPS in anything beyond localhost, and set
  `FORCE_SECURE_COOKIES=true` and a real `SECRET_KEY` via environment
  variables when you do.
