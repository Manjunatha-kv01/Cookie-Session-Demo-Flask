"""
Cookie + Session Demo App — Flask
===================================
Demonstrates:
  - Server-side Sessions (Flask session)
  - Client-side Cookies (theme preference, remember-me)
  - Protected routes via session guard
  - Secure cookie flags (httpOnly, samesite)
  - "Remember Me" persistent login cookie
  - JWT token generation (bonus — see /api/token)
  - Flash messages
  - In-memory "database" (swap with PostgreSQL via SQLAlchemy easily)
"""

import os
import hashlib
import hmac
import json
import base64
import datetime
from functools import wraps
from flask import (
    Flask, render_template, request, redirect,
    session, make_response, flash, url_for, jsonify
)

app = Flask(__name__)

# ─── CONFIG ────────────────────────────────────────────────────────────────
app.secret_key = os.environ.get("SECRET_KEY", "dev-secret-change-in-production")
app.config["SESSION_COOKIE_HTTPONLY"] = True    # JS cannot access session cookie
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"  # CSRF protection
# app.config["SESSION_COOKIE_SECURE"] = True    # enable on HTTPS in production

COOKIE_THEME      = "user_theme"
COOKIE_REMEMBER   = "remember_token"
COOKIE_LAST_SEEN  = "last_seen"
SESSION_TTL_DAYS  = 7     # remember-me duration

# ─── FAKE DATABASE (replace with SQLAlchemy + PostgreSQL) ──────────────────
# Structure: { username: { password_hash, email, joined } }
USERS_DB = {}

def hash_password(password: str) -> str:
    """SHA-256 hash with app secret as salt (use bcrypt in production)."""
    salt = app.secret_key.encode()
    return hmac.new(salt, password.encode(), hashlib.sha256).hexdigest()

def verify_password(password: str, stored_hash: str) -> bool:
    return hmac.compare_digest(hash_password(password), stored_hash)

# Pre-seed a demo user
USERS_DB["admin"] = {
    "password_hash": hash_password("1234"),
    "email": "admin@demo.com",
    "joined": "2025-01-01",
    "role": "Admin",
}
USERS_DB["manju"] = {
    "password_hash": hash_password("password"),
    "email": "manju@demo.com",
    "joined": "2025-06-01",
    "role": "Developer",
}

# Remember-me token store: { token: username }
REMEMBER_TOKENS: dict = {}

# ─── HELPERS ───────────────────────────────────────────────────────────────
def login_required(f):
    """Decorator: redirect to login if no valid session or remember-me cookie."""
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user" in session:
            return f(*args, **kwargs)

        # Check remember-me cookie as fallback
        token = request.cookies.get(COOKIE_REMEMBER)
        if token and token in REMEMBER_TOKENS:
            session["user"] = REMEMBER_TOKENS[token]   # restore session
            return f(*args, **kwargs)

        flash("Please log in to access this page.", "warning")
        return redirect(url_for("login"))
    return decorated

def make_jwt_token(username: str) -> str:
    """
    Minimal JWT-style token (header.payload.signature).
    In production use: pip install PyJWT → jwt.encode()
    """
    header  = base64.urlsafe_b64encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode()).decode()
    payload = base64.urlsafe_b64encode(json.dumps({
        "sub": username,
        "iat": datetime.datetime.utcnow().isoformat(),
        "exp": (datetime.datetime.utcnow() + datetime.timedelta(hours=1)).isoformat(),
    }).encode()).decode()
    sig_input = f"{header}.{payload}".encode()
    signature = hmac.new(app.secret_key.encode(), sig_input, hashlib.sha256).hexdigest()
    return f"{header}.{payload}.{signature}"

def generate_remember_token(username: str) -> str:
    """Generate a secure random remember-me token."""
    raw = f"{username}-{os.urandom(32).hex()}"
    token = hashlib.sha256(raw.encode()).hexdigest()
    REMEMBER_TOKENS[token] = username
    return token

# ─── ROUTES ────────────────────────────────────────────────────────────────

@app.route("/", methods=["GET", "POST"])
def login():
    """Login page — handles both GET (show form) and POST (authenticate)."""

    # Already logged in → go to dashboard
    if "user" in session:
        return redirect(url_for("dashboard"))

    # Check remember-me cookie
    token = request.cookies.get(COOKIE_REMEMBER)
    if token and token in REMEMBER_TOKENS:
        session["user"] = REMEMBER_TOKENS[token]
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        username    = request.form.get("username", "").strip().lower()
        password    = request.form.get("password", "")
        remember_me = request.form.get("remember_me")  # checkbox

        # ── Validation ──
        if not username or not password:
            flash("Username and password are required.", "error")
            return render_template("login.html")

        user = USERS_DB.get(username)
        if not user or not verify_password(password, user["password_hash"]):
            flash("Invalid username or password.", "error")
            return render_template("login.html")

        # ── Auth success ──
        session["user"]    = username           # SESSION: server-side identity
        session.permanent  = True               # honour permanent session flag
        app.permanent_session_lifetime = datetime.timedelta(hours=2)

        resp = make_response(redirect(url_for("dashboard")))

        # COOKIE 1: theme preference (persistent, 7 days)
        current_theme = request.cookies.get(COOKIE_THEME, "dark")
        resp.set_cookie(
            COOKIE_THEME,
            current_theme,
            max_age=60 * 60 * 24 * 7,
            httponly=False,    # JS needs to read this for live switching
            samesite="Lax",
        )

        # COOKIE 2: last-seen timestamp
        resp.set_cookie(
            COOKIE_LAST_SEEN,
            datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC"),
            max_age=60 * 60 * 24 * 30,
            samesite="Lax",
        )

        # COOKIE 3: remember-me token (only if checkbox ticked)
        if remember_me:
            r_token = generate_remember_token(username)
            resp.set_cookie(
                COOKIE_REMEMBER,
                r_token,
                max_age=60 * 60 * 24 * SESSION_TTL_DAYS,
                httponly=True,
                samesite="Lax",
            )

        flash(f"Welcome back, {username}! 👋", "success")
        return resp

    return render_template("login.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    """Registration — adds a new user to the in-memory DB."""
    if request.method == "POST":
        username = request.form.get("username", "").strip().lower()
        email    = request.form.get("email", "").strip()
        password = request.form.get("password", "")
        confirm  = request.form.get("confirm_password", "")

        if not all([username, email, password, confirm]):
            flash("All fields are required.", "error")
            return render_template("register.html")

        if password != confirm:
            flash("Passwords do not match.", "error")
            return render_template("register.html")

        if len(password) < 4:
            flash("Password must be at least 4 characters.", "error")
            return render_template("register.html")

        if username in USERS_DB:
            flash("Username already taken.", "error")
            return render_template("register.html")

        USERS_DB[username] = {
            "password_hash": hash_password(password),
            "email": email,
            "joined": datetime.date.today().isoformat(),
            "role": "User",
        }
        flash("Account created! Please log in.", "success")
        return redirect(url_for("login"))

    return render_template("register.html")


@app.route("/dashboard")
@login_required
def dashboard():
    """Protected dashboard — reads session + cookies."""
    username   = session["user"]
    user_data  = USERS_DB.get(username, {})
    theme      = request.cookies.get(COOKIE_THEME, "dark")       # COOKIE read
    last_seen  = request.cookies.get(COOKIE_LAST_SEEN, "First visit")  # COOKIE read

    # Build session info for display
    session_info = {
        "user": username,
        "role": user_data.get("role", "User"),
        "email": user_data.get("email", "—"),
        "joined": user_data.get("joined", "—"),
    }

    # Cookie inventory for display
    cookie_info = {k: v for k, v in request.cookies.items()
                   if k != COOKIE_REMEMBER}  # hide secure token

    return render_template(
        "dashboard.html",
        user=username,
        theme=theme,
        last_seen=last_seen,
        session_info=session_info,
        cookie_info=cookie_info,
    )


@app.route("/set-theme/<theme_name>")
@login_required
def set_theme(theme_name):
    """Set theme cookie and redirect back to dashboard."""
    allowed = {"dark", "light", "solarized", "ocean"}
    if theme_name not in allowed:
        flash("Unknown theme.", "error")
        return redirect(url_for("dashboard"))

    resp = make_response(redirect(url_for("dashboard")))
    resp.set_cookie(
        COOKIE_THEME,
        theme_name,
        max_age=60 * 60 * 24 * 30,  # 30 days
        httponly=False,
        samesite="Lax",
    )
    flash(f"Theme switched to '{theme_name}'.", "success")
    return resp


@app.route("/logout")
def logout():
    """Clear session and remember-me cookie."""
    username = session.get("user", "")

    # Invalidate remember-me token server-side
    token = request.cookies.get(COOKIE_REMEMBER)
    if token in REMEMBER_TOKENS:
        del REMEMBER_TOKENS[token]

    session.clear()                          # SESSION: cleared server-side

    resp = make_response(redirect(url_for("login")))
    resp.delete_cookie(COOKIE_REMEMBER)      # COOKIE: deleted
    # Keep theme cookie — user preference should survive logout

    flash(f"Goodbye, {username}! Session cleared. 👋", "info")
    return resp


# ─── API ROUTES (bonus) ─────────────────────────────────────────────────────

@app.route("/api/token", methods=["POST"])
def api_token():
    """
    Issue a JWT-style token for API access (stateless auth demo).
    POST body: { "username": "...", "password": "..." }
    """
    data     = request.get_json(force=True)
    username = data.get("username", "").strip().lower()
    password = data.get("password", "")

    user = USERS_DB.get(username)
    if not user or not verify_password(password, user["password_hash"]):
        return jsonify({"error": "Invalid credentials"}), 401

    token = make_jwt_token(username)
    return jsonify({
        "token": token,
        "type": "Bearer",
        "expires_in": 3600,
        "note": "In production use: pip install PyJWT",
    })


@app.route("/api/session-info")
@login_required
def api_session_info():
    """Return current session and cookie info as JSON."""
    return jsonify({
        "session": {"user": session.get("user")},
        "cookies": {k: v for k, v in request.cookies.items()
                    if k != COOKIE_REMEMBER},
        "storage_comparison": {
            "session": "Server-side · secure · cleared on logout",
            "cookie":  "Client-side · browser storage · survives logout",
            "jwt":     "Stateless · self-contained · no server storage",
        }
    })


if __name__ == "__main__":
    app.run(debug=True, port=5000)
