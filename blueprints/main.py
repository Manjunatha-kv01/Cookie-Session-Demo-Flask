"""
blueprints/main.py — Main application routes
=============================================
GET  /dashboard          — protected user dashboard
GET  /profile            — user profile + activity
GET  /admin              — admin panel (admin role only)
GET  /admin/users        — user management
"""
from datetime import datetime, timezone, timedelta
from flask import (
    Blueprint, render_template, redirect, url_for,
    session, g, request, flash, jsonify
)

from models import db, User, AuditLog, LoginAttempt
from utils.helpers import login_required, role_required, audit

main_bp = Blueprint("main", __name__)


@main_bp.route("/")
def index():
    if "user_id" in session:
        return redirect(url_for("main.dashboard"))
    return redirect(url_for("auth.login"))


@main_bp.route("/dashboard")
@login_required
def dashboard():
    user = g.current_user
    theme = request.cookies.get("user_theme", user.theme)

    # Recent audit logs for this user
    recent_logs = AuditLog.query.filter_by(user_id=user.id) \
                                .order_by(AuditLog.created_at.desc()) \
                                .limit(10).all()

    # Cookie inventory (hide sensitive ones)
    cookie_info = {k: v for k, v in request.cookies.items()
                   if k not in ("remember_token",)}

    # Session age
    login_at = session.get("login_at")
    session_age = "—"
    if login_at:
        try:
            dt = datetime.fromisoformat(login_at)
            delta = datetime.now(timezone.utc) - dt.replace(tzinfo=timezone.utc)
            mins = int(delta.total_seconds() / 60)
            session_age = f"{mins} min ago" if mins < 60 else f"{mins//60}h {mins%60}m ago"
        except Exception:
            pass

    return render_template("dashboard.html",
        user=user,
        theme=theme,
        last_seen=request.cookies.get("last_seen", "First visit"),
        recent_logs=recent_logs,
        cookie_info=cookie_info,
        session_age=session_age,
    )


@main_bp.route("/profile")
@login_required
def profile():
    user = g.current_user
    theme = request.cookies.get("user_theme", user.theme)
    all_logs = AuditLog.query.filter_by(user_id=user.id) \
                             .order_by(AuditLog.created_at.desc()) \
                             .limit(50).all()
    return render_template("profile.html", user=user, theme=theme, logs=all_logs)


@main_bp.route("/admin")
@login_required
@role_required("admin")
def admin():
    theme = request.cookies.get("user_theme", g.current_user.theme)

    total_users   = User.query.count()
    active_users  = User.query.filter_by(is_active=True).count()
    total_logins  = AuditLog.query.filter_by(action="LOGIN").count()
    failed_logins = AuditLog.query.filter_by(status="failed").count()

    recent_logs  = AuditLog.query.order_by(AuditLog.created_at.desc()).limit(20).all()
    all_users    = User.query.order_by(User.created_at.desc()).all()

    # Logins per day last 7 days
    chart = []
    for i in range(6, -1, -1):
        day = datetime.now(timezone.utc).date() - timedelta(days=i)
        cnt = AuditLog.query.filter(
            AuditLog.action == "LOGIN",
            db.func.date(AuditLog.created_at) == day,
        ).count()
        chart.append({"date": day.strftime("%d %b"), "count": cnt})

    return render_template("admin.html",
        user=g.current_user,
        theme=theme,
        total_users=total_users,
        active_users=active_users,
        total_logins=total_logins,
        failed_logins=failed_logins,
        recent_logs=recent_logs,
        all_users=all_users,
        chart=chart,
    )
