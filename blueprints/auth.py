"""
blueprints/auth.py — Authentication Blueprint
==============================================
Routes:
  GET/POST /login     — login with brute-force protection + CSRF
  GET/POST /register  — registration with validation
  GET      /logout    — session clear + token revocation
  GET      /me        — current user profile
  POST     /set-theme — update theme cookie + DB
"""
import re
from datetime import datetime, timezone

from flask import (
    Blueprint, render_template, request, redirect,
    session, make_response, flash, url_for, g, jsonify, current_app
)
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_wtf.csrf import generate_csrf

from models import db, User
from utils.helpers import (
    audit, record_login_attempt, is_locked_out,
    create_remember_token, revoke_remember_token,
    get_client_ip, login_required,
)

auth_bp = Blueprint("auth", __name__)


# ─── HELPERS ───────────────────────────────────────────────────────────────
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
USERNAME_RE = re.compile(r"^[a-z0-9_]{3,32}$")

THEMES = {"dark", "light", "solarized", "ocean", "midnight", "forest"}


def validate_password(pw: str) -> list[str]:
    """Return list of validation errors (empty = valid)."""
    errors = []
    if len(pw) < 8:
        errors.append("At least 8 characters required.")
    if not any(c.isupper() for c in pw):
        errors.append("At least one uppercase letter required.")
    if not any(c.isdigit() for c in pw):
        errors.append("At least one number required.")
    return errors


# ─── LOGIN ─────────────────────────────────────────────────────────────────
@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    # Already logged in
    if "user_id" in session:
        return redirect(url_for("main.dashboard"))

    # Check remember-me cookie
    raw_token = request.cookies.get("remember_token")
    if raw_token:
        from utils.helpers import validate_remember_token
        user = validate_remember_token(raw_token)
        if user and user.is_active:
            _create_session(user)
            return redirect(url_for("main.dashboard"))

    if request.method == "POST":
        username = request.form.get("username", "").strip().lower()
        password = request.form.get("password", "")
        remember = bool(request.form.get("remember_me"))

        # ── Lockout check ──
        locked, mins_left = is_locked_out(username)
        if locked:
            audit("LOGIN_BLOCKED", detail=f"user={username}", status="blocked")
            flash(f"Account temporarily locked. Try again in {mins_left} min.", "error")
            return render_template("login.html", username=username)

        # ── Find user ──
        user = User.query.filter_by(username=username).first()

        if not user or not user.check_password(password):
            record_login_attempt(username, success=False,
                                 user_id=user.id if user else None)
            audit("LOGIN_FAIL", detail=f"user={username}", status="failed")

            # Count remaining attempts
            _, mins = is_locked_out(username)
            max_att = current_app.config["MAX_LOGIN_ATTEMPTS"]
            from models import LoginAttempt
            from datetime import timedelta
            window = datetime.now(timezone.utc) - timedelta(
                minutes=current_app.config["LOCKOUT_MINUTES"])
            fails = LoginAttempt.query.filter(
                LoginAttempt.username == username,
                LoginAttempt.success == False,
                LoginAttempt.created_at >= window,
            ).count()
            remaining = max(0, max_att - fails)

            if remaining > 0:
                flash(f"Invalid credentials. {remaining} attempt(s) left.", "error")
            else:
                flash("Too many failed attempts. Account locked.", "error")
            return render_template("login.html", username=username)

        if not user.is_active:
            flash("Your account has been deactivated. Contact support.", "error")
            return render_template("login.html", username=username)

        # ── Auth success ──
        record_login_attempt(username, success=True, user_id=user.id)

        # Session rotation — clear old session, create new one
        session.clear()
        _create_session(user)

        # Update last login
        user.last_login = datetime.now(timezone.utc)
        user.last_ip    = get_client_ip()
        db.session.commit()

        audit("LOGIN", user_id=user.id, detail="success")
        flash(f"Welcome back, {user.username}! 👋", "success")

        resp = make_response(redirect(url_for("main.dashboard")))

        # Theme cookie
        theme = request.cookies.get("user_theme", user.theme)
        resp.set_cookie("user_theme", theme,
                        max_age=60*60*24*30, httponly=False, samesite="Lax")

        # Last seen
        resp.set_cookie("last_seen",
                        datetime.now(timezone.utc).strftime("%d %b %Y, %H:%M UTC"),
                        max_age=60*60*24*60, samesite="Lax")

        # Remember me
        if remember:
            raw_token = create_remember_token(user)
            days = current_app.config["REMEMBER_ME_DAYS"]
            resp.set_cookie("remember_token", raw_token,
                            max_age=60*60*24*days,
                            httponly=True, samesite="Lax")

        return resp

    return render_template("login.html")


# ─── REGISTER ──────────────────────────────────────────────────────────────
@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    if "user_id" in session:
        return redirect(url_for("main.dashboard"))

    if request.method == "POST":
        username = request.form.get("username", "").strip().lower()
        email    = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm  = request.form.get("confirm_password", "")

        errors = []

        if not USERNAME_RE.match(username):
            errors.append("Username: 3–32 chars, lowercase letters, numbers, underscores only.")

        if not EMAIL_RE.match(email):
            errors.append("Enter a valid email address.")

        pw_errors = validate_password(password)
        errors.extend(pw_errors)

        if password != confirm:
            errors.append("Passwords do not match.")

        if User.query.filter_by(username=username).first():
            errors.append("Username already taken.")

        if User.query.filter_by(email=email).first():
            errors.append("Email already registered.")

        if errors:
            for e in errors:
                flash(e, "error")
            return render_template("register.html",
                                   username=username, email=email)

        # Create user
        user = User(username=username, email=email)
        user.set_password(password)
        # First user gets admin role
        if User.query.count() == 0:
            user.role = "admin"
        db.session.add(user)
        db.session.commit()

        audit("REGISTER", user_id=user.id, detail=f"new user: {username}")
        flash("Account created! Please sign in.", "success")
        return redirect(url_for("auth.login"))

    return render_template("register.html")


# ─── LOGOUT ────────────────────────────────────────────────────────────────
@auth_bp.route("/logout")
def logout():
    username = session.get("username", "user")
    user_id  = session.get("user_id")

    # Revoke remember-me token server-side
    raw_token = request.cookies.get("remember_token")
    if raw_token:
        revoke_remember_token(raw_token)

    audit("LOGOUT", user_id=user_id)
    session.clear()

    resp = make_response(redirect(url_for("auth.login")))
    resp.delete_cookie("remember_token")
    # Keep theme cookie — user preference survives logout

    flash(f"Goodbye, {username}! Session cleared securely.", "info")
    return resp


# ─── SET THEME ─────────────────────────────────────────────────────────────
@auth_bp.route("/set-theme/<theme_name>")
@login_required
def set_theme(theme_name):
    if theme_name not in THEMES:
        return jsonify({"error": "Unknown theme"}), 400

    user = g.current_user
    user.theme = theme_name
    db.session.commit()

    resp = make_response(redirect(request.referrer or url_for("main.dashboard")))
    resp.set_cookie("user_theme", theme_name,
                    max_age=60*60*24*30, httponly=False, samesite="Lax")
    flash(f"Theme switched to '{theme_name}'.", "success")
    return resp


# ─── HELPERS ───────────────────────────────────────────────────────────────
def _create_session(user: User):
    session.permanent   = True
    session["user_id"]  = user.id
    session["username"] = user.username
    session["role"]     = user.role
    session["login_at"] = datetime.now(timezone.utc).isoformat()
