"""
blueprints/api.py — JWT-Protected REST API
==========================================
POST /api/auth/login      → issue access + refresh tokens
POST /api/auth/refresh    → exchange refresh → new access
POST /api/auth/logout     → revoke tokens
GET  /api/me              → current user profile
PATCH /api/me/theme       → update theme preference
GET  /api/users           → list users (admin only)
PATCH /api/users/<id>/role → change role (admin only)
GET  /api/audit           → audit logs (admin only)
GET  /api/health          → server health check
"""
from datetime import datetime, timezone

from flask import Blueprint, request, jsonify, g, current_app

from models import db, User, AuditLog, LoginAttempt, RevokedToken
from utils.helpers import (
    generate_jwt, decode_jwt, revoke_jwt, audit,
    record_login_attempt, is_locked_out, jwt_required,
    api_role_required, get_client_ip,
)

api_bp = Blueprint("api", __name__, url_prefix="/api")

THEMES = {"dark", "light", "solarized", "ocean", "midnight", "forest"}


# ─── HEALTH ────────────────────────────────────────────────────────────────
@api_bp.route("/health")
def health():
    return jsonify({
        "status":  "ok",
        "time":    datetime.now(timezone.utc).isoformat(),
        "version": "2.0.0",
        "db":      "connected",
    })


# ─── AUTH ───────────────────────────────────────────────────────────────────
@api_bp.route("/auth/login", methods=["POST"])
def api_login():
    """
    POST /api/auth/login
    Body: { "username": "...", "password": "..." }
    Returns: { "access_token": "...", "refresh_token": "...", "user": {...} }
    """
    data     = request.get_json(force=True, silent=True) or {}
    username = data.get("username", "").strip().lower()
    password = data.get("password", "")

    if not username or not password:
        return jsonify({"error": "username and password required"}), 400

    locked, mins = is_locked_out(username)
    if locked:
        return jsonify({"error": f"Account locked. Try in {mins} min."}), 429

    user = User.query.filter_by(username=username).first()
    if not user or not user.check_password(password):
        record_login_attempt(username, success=False,
                             user_id=user.id if user else None)
        audit("API_LOGIN_FAIL", detail=f"user={username}", status="failed")
        return jsonify({"error": "Invalid credentials"}), 401

    if not user.is_active:
        return jsonify({"error": "Account deactivated"}), 403

    record_login_attempt(username, success=True, user_id=user.id)
    audit("API_LOGIN", user_id=user.id)

    user.last_login = datetime.now(timezone.utc)
    user.last_ip    = get_client_ip()
    db.session.commit()

    return jsonify({
        "access_token":  generate_jwt(user, "access"),
        "refresh_token": generate_jwt(user, "refresh"),
        "token_type":    "Bearer",
        "expires_in":    3600,
        "user":          user.to_dict(),
    })


@api_bp.route("/auth/refresh", methods=["POST"])
def api_refresh():
    """
    POST /api/auth/refresh
    Header: Authorization: Bearer <refresh_token>
    Returns: { "access_token": "..." }
    """
    header = request.headers.get("Authorization", "")
    if not header.startswith("Bearer "):
        return jsonify({"error": "Refresh token required"}), 401

    payload = decode_jwt(header.split(" ", 1)[1])
    if not payload or payload.get("type") != "refresh":
        return jsonify({"error": "Invalid or expired refresh token"}), 401

    user = User.query.get(int(payload["sub"]))
    if not user or not user.is_active:
        return jsonify({"error": "User not found"}), 401

    return jsonify({
        "access_token": generate_jwt(user, "access"),
        "expires_in":   3600,
    })


@api_bp.route("/auth/logout", methods=["POST"])
@jwt_required
def api_logout():
    """Revoke the current access token."""
    header = request.headers.get("Authorization", "")
    token  = header.split(" ", 1)[1] if " " in header else ""
    revoke_jwt(token)
    audit("API_LOGOUT", user_id=g.current_user.id)
    return jsonify({"message": "Token revoked. Logged out."})


# ─── CURRENT USER ───────────────────────────────────────────────────────────
@api_bp.route("/me")
@jwt_required
def me():
    """GET /api/me → current user profile."""
    user = g.current_user
    recent_logs = AuditLog.query.filter_by(user_id=user.id) \
                                .order_by(AuditLog.created_at.desc()) \
                                .limit(5).all()
    return jsonify({
        "user":         user.to_dict(),
        "jwt_payload":  {k: str(v) for k, v in g.jwt_payload.items()},
        "recent_audit": [l.to_dict() for l in recent_logs],
        "storage": {
            "session": "Server-side · validated per-request",
            "cookie":  "Client-side · sent automatically with every request",
            "jwt":     "Stateless · self-contained · no server lookup needed",
        }
    })


@api_bp.route("/me/theme", methods=["PATCH"])
@jwt_required
def update_theme():
    """PATCH /api/me/theme  Body: { "theme": "dark" }"""
    data = request.get_json(force=True, silent=True) or {}
    theme = data.get("theme", "").lower()
    if theme not in THEMES:
        return jsonify({"error": f"Unknown theme. Choose from {sorted(THEMES)}"}), 400

    g.current_user.theme = theme
    db.session.commit()
    return jsonify({"theme": theme, "message": "Theme updated"})


# ─── ADMIN — USERS ──────────────────────────────────────────────────────────
@api_bp.route("/users")
@jwt_required
@api_role_required("admin")
def list_users():
    """GET /api/users (admin only)"""
    users = User.query.order_by(User.created_at.desc()).all()
    return jsonify({
        "users": [u.to_dict() for u in users],
        "total": len(users),
    })


@api_bp.route("/users/<int:user_id>/role", methods=["PATCH"])
@jwt_required
@api_role_required("admin")
def change_role(user_id):
    """PATCH /api/users/<id>/role  Body: { "role": "moderator" }"""
    data = request.get_json(force=True, silent=True) or {}
    new_role = data.get("role", "").lower()
    if new_role not in ("user", "admin", "moderator"):
        return jsonify({"error": "Role must be user | admin | moderator"}), 400

    user = User.query.get_or_404(user_id)
    old_role  = user.role
    user.role = new_role
    db.session.commit()

    audit("ROLE_CHANGE", user_id=g.current_user.id,
          detail=f"changed {user.username}: {old_role}→{new_role}")
    return jsonify({"message": f"Role updated to {new_role}", "user": user.to_dict()})


@api_bp.route("/users/<int:user_id>/toggle", methods=["PATCH"])
@jwt_required
@api_role_required("admin")
def toggle_user(user_id):
    """Activate / deactivate a user account (admin only)."""
    if user_id == g.current_user.id:
        return jsonify({"error": "Cannot deactivate yourself"}), 400

    user = User.query.get_or_404(user_id)
    user.is_active = not user.is_active
    db.session.commit()

    action = "ACTIVATE" if user.is_active else "DEACTIVATE"
    audit(action, user_id=g.current_user.id, detail=f"target={user.username}")
    return jsonify({"is_active": user.is_active, "user": user.to_dict()})


# ─── ADMIN — AUDIT LOGS ─────────────────────────────────────────────────────
@api_bp.route("/audit")
@jwt_required
@api_role_required("admin", "moderator")
def audit_logs():
    """GET /api/audit?limit=50&user_id=1&action=LOGIN"""
    limit   = min(int(request.args.get("limit", 50)), 200)
    user_id = request.args.get("user_id", type=int)
    action  = request.args.get("action")

    q = AuditLog.query
    if user_id:
        q = q.filter_by(user_id=user_id)
    if action:
        q = q.filter_by(action=action.upper())
    logs = q.order_by(AuditLog.created_at.desc()).limit(limit).all()

    return jsonify({
        "logs":  [l.to_dict() for l in logs],
        "total": len(logs),
    })


@api_bp.route("/stats")
@jwt_required
@api_role_required("admin")
def stats():
    """GET /api/stats — dashboard metrics."""
    from sqlalchemy import func
    total_users   = User.query.count()
    active_users  = User.query.filter_by(is_active=True).count()
    admins        = User.query.filter_by(role="admin").count()
    total_logins  = AuditLog.query.filter_by(action="LOGIN").count()
    failed_logins = AuditLog.query.filter_by(action="LOGIN_FAIL").count()

    # Logins per day (last 7 days)
    from datetime import timedelta
    days = []
    for i in range(6, -1, -1):
        day = datetime.now(timezone.utc).date() - timedelta(days=i)
        count = AuditLog.query.filter(
            AuditLog.action == "LOGIN",
            db.func.date(AuditLog.created_at) == day,
        ).count()
        days.append({"date": day.isoformat(), "logins": count})

    return jsonify({
        "users":       {"total": total_users, "active": active_users, "admins": admins},
        "logins":      {"total": total_logins, "failed": failed_logins},
        "chart":       days,
    })
