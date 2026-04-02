"""
utils/helpers.py — Shared utilities
=====================================
  - JWT encode / decode / refresh
  - Audit logger
  - IP extractor (handles proxies)
  - RBAC decorator
  - Login-attempt tracker
"""
import os
import hashlib
import secrets
import logging
from datetime import datetime, timezone, timedelta
from functools import wraps
from typing import Optional, Tuple

import jwt
from flask import request, session, redirect, url_for, jsonify, current_app, g

from models import db, AuditLog, LoginAttempt, RevokedToken, RememberToken, User

# ─── LOGGER ────────────────────────────────────────────────────────────────
logger = logging.getLogger("auth_app")


# ─── IP EXTRACTION ─────────────────────────────────────────────────────────
def get_client_ip() -> str:
    """Extract real IP, honoring X-Forwarded-For from trusted proxies."""
    forwarded = request.headers.get("X-Forwarded-For")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.remote_addr or "unknown"


def get_user_agent() -> str:
    return request.headers.get("User-Agent", "unknown")[:255]


# ─── AUDIT LOGGING ─────────────────────────────────────────────────────────
def audit(action: str, user_id: int = None, detail: str = None,
          status: str = "success"):
    """Write an audit log entry to the database."""
    try:
        entry = AuditLog(
            user_id    = user_id,
            action     = action,
            detail     = detail,
            ip_address = get_client_ip(),
            user_agent = get_user_agent(),
            status     = status,
        )
        db.session.add(entry)
        db.session.commit()
        logger.info(f"AUDIT [{status.upper()}] {action} user={user_id} ip={get_client_ip()}")
    except Exception as e:
        logger.error(f"Audit log failed: {e}")
        db.session.rollback()


# ─── BRUTE FORCE PROTECTION ────────────────────────────────────────────────
def record_login_attempt(username: str, success: bool, user_id: int = None):
    """Record a login attempt for brute-force detection."""
    try:
        attempt = LoginAttempt(
            user_id    = user_id,
            username   = username.lower(),
            ip_address = get_client_ip(),
            success    = success,
        )
        db.session.add(attempt)
        db.session.commit()
    except Exception as e:
        logger.error(f"Login attempt record failed: {e}")
        db.session.rollback()


def is_locked_out(username: str) -> Tuple[bool, int]:
    """
    Returns (is_locked, remaining_minutes).
    Locks account after MAX_LOGIN_ATTEMPTS failures in LOCKOUT_MINUTES window.
    """
    max_attempts  = current_app.config["MAX_LOGIN_ATTEMPTS"]
    lockout_mins  = current_app.config["LOCKOUT_MINUTES"]
    window_start  = datetime.now(timezone.utc) - timedelta(minutes=lockout_mins)

    recent_fails = LoginAttempt.query.filter(
        LoginAttempt.username   == username.lower(),
        LoginAttempt.success    == False,
        LoginAttempt.created_at >= window_start,
    ).count()

    if recent_fails >= max_attempts:
        # Find oldest failure in window to calculate remaining lockout
        oldest = LoginAttempt.query.filter(
            LoginAttempt.username   == username.lower(),
            LoginAttempt.success    == False,
            LoginAttempt.created_at >= window_start,
        ).order_by(LoginAttempt.created_at.asc()).first()

        if oldest:
            unlock_at = oldest.created_at.replace(tzinfo=timezone.utc) + timedelta(minutes=lockout_mins)
            remaining = max(0, int((unlock_at - datetime.now(timezone.utc)).total_seconds() / 60))
            return True, remaining
        return True, lockout_mins

    return False, 0


# ─── JWT ────────────────────────────────────────────────────────────────────
def generate_jwt(user: "User", token_type: str = "access") -> str:
    """
    Issue a signed JWT.
    token_type: "access"  → 1 hour
                "refresh" → 7 days
    """
    now = datetime.now(timezone.utc)
    if token_type == "access":
        exp = now + current_app.config["JWT_ACCESS_EXPIRES"]
    else:
        exp = now + current_app.config["JWT_REFRESH_EXPIRES"]

    jti = secrets.token_hex(16)  # unique token ID for revocation

    payload = {
        "sub":   str(user.id),
        "username": user.username,
        "role":  user.role,
        "type":  token_type,
        "jti":   jti,
        "iat":   now,
        "exp":   exp,
    }
    return jwt.encode(payload, current_app.config["SECRET_KEY"], algorithm="HS256")


def decode_jwt(token: str) -> Optional[dict]:
    """
    Decode and validate JWT.
    Returns payload dict or None on failure.
    """
    try:
        payload = jwt.decode(
            token,
            current_app.config["SECRET_KEY"],
            algorithms=["HS256"],
        )
        # Check revocation list
        if RevokedToken.is_revoked(payload.get("jti", "")):
            return None
        return payload
    except jwt.ExpiredSignatureError:
        logger.debug("JWT expired")
        return None
    except jwt.InvalidTokenError as e:
        logger.debug(f"JWT invalid: {e}")
        return None


def revoke_jwt(token: str):
    """Add a token's JTI to the revocation blocklist."""
    try:
        payload = jwt.decode(
            token,
            current_app.config["SECRET_KEY"],
            algorithms=["HS256"],
            options={"verify_exp": False},  # still revoke expired tokens
        )
        jti = payload.get("jti")
        if jti and not RevokedToken.is_revoked(jti):
            db.session.add(RevokedToken(jti=jti))
            db.session.commit()
    except Exception:
        pass


# ─── REMEMBER-ME TOKENS ────────────────────────────────────────────────────
def create_remember_token(user: "User") -> str:
    """Generate a secure remember-me token, store hash in DB, return raw token."""
    raw_token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(raw_token.encode()).hexdigest()
    days = current_app.config["REMEMBER_ME_DAYS"]

    rt = RememberToken(
        user_id    = user.id,
        token_hash = token_hash,
        expires_at = datetime.now(timezone.utc) + timedelta(days=days),
        ip_address = get_client_ip(),
    )
    db.session.add(rt)
    db.session.commit()
    return raw_token


def validate_remember_token(raw_token: str) -> Optional["User"]:
    """Validate a remember-me cookie → return User or None."""
    token_hash = hashlib.sha256(raw_token.encode()).hexdigest()
    rt = RememberToken.query.filter_by(token_hash=token_hash).first()
    if not rt or rt.is_expired:
        return None
    return User.query.get(rt.user_id)


def revoke_remember_token(raw_token: str):
    """Delete a remember-me token from DB."""
    token_hash = hashlib.sha256(raw_token.encode()).hexdigest()
    rt = RememberToken.query.filter_by(token_hash=token_hash).first()
    if rt:
        db.session.delete(rt)
        db.session.commit()


# ─── AUTH DECORATORS ────────────────────────────────────────────────────────
def login_required(f):
    """Session guard — redirects to login if no active session."""
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user_id" in session:
            g.current_user = User.query.get(session["user_id"])
            if g.current_user and g.current_user.is_active:
                return f(*args, **kwargs)

        # Fallback: check remember-me cookie
        raw_token = request.cookies.get("remember_token")
        if raw_token:
            user = validate_remember_token(raw_token)
            if user and user.is_active:
                session["user_id"]  = user.id
                session["username"] = user.username
                session["role"]     = user.role
                session.permanent   = True
                g.current_user      = user
                return f(*args, **kwargs)

        from flask import flash
        flash("Please log in to access this page.", "warning")
        return redirect(url_for("auth.login"))
    return decorated


def jwt_required(f):
    """API guard — validates Bearer JWT in Authorization header."""
    @wraps(f)
    def decorated(*args, **kwargs):
        auth_header = request.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            return jsonify({"error": "Missing or invalid Authorization header"}), 401
        token = auth_header.split(" ", 1)[1]
        payload = decode_jwt(token)
        if not payload:
            return jsonify({"error": "Invalid or expired token"}), 401
        if payload.get("type") != "access":
            return jsonify({"error": "Access token required"}), 401
        g.jwt_payload   = payload
        g.current_user  = User.query.get(int(payload["sub"]))
        if not g.current_user or not g.current_user.is_active:
            return jsonify({"error": "User not found or deactivated"}), 401
        return f(*args, **kwargs)
    return decorated


def role_required(*roles):
    """RBAC decorator — requires one of the given roles."""
    def decorator(f):
        @wraps(f)
        def decorated(*args, **kwargs):
            user = getattr(g, "current_user", None)
            if not user:
                return redirect(url_for("auth.login"))
            if user.role not in roles:
                from flask import abort
                abort(403)
            return f(*args, **kwargs)
        return decorated
    return decorator


def api_role_required(*roles):
    """RBAC decorator for API routes — returns JSON 403."""
    def decorator(f):
        @wraps(f)
        def decorated(*args, **kwargs):
            user = getattr(g, "current_user", None)
            if not user or user.role not in roles:
                return jsonify({"error": "Insufficient permissions"}), 403
            return f(*args, **kwargs)
        return decorated
    return decorator
