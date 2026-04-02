"""
models.py — SQLAlchemy Database Models
=======================================
Tables:
  User          — accounts with bcrypt passwords + RBAC roles
  AuditLog      — every login / logout / action recorded
  LoginAttempt  — brute-force detection per IP + username
  RevokedToken  — JWT token blocklist for logout
  RememberToken — secure persistent login tokens
"""
from datetime import datetime, timezone
from flask_sqlalchemy import SQLAlchemy
from flask_bcrypt import Bcrypt

db     = SQLAlchemy()
bcrypt = Bcrypt()


# ─── USER ──────────────────────────────────────────────────────────────────
class User(db.Model):
    __tablename__ = "users"

    id            = db.Column(db.Integer,    primary_key=True)
    username      = db.Column(db.String(64), unique=True, nullable=False, index=True)
    email         = db.Column(db.String(120),unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(256),nullable=False)
    role          = db.Column(db.String(20), nullable=False, default="user")
    # Allowed: "user", "admin", "moderator"

    is_active     = db.Column(db.Boolean, default=True)
    is_verified   = db.Column(db.Boolean, default=False)
    created_at    = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    last_login    = db.Column(db.DateTime, nullable=True)
    last_ip       = db.Column(db.String(45), nullable=True)  # IPv6 max length

    # Theme preference — stored in DB AND cookie (cookie is faster)
    theme         = db.Column(db.String(20), default="dark")

    # Relationships
    audit_logs    = db.relationship("AuditLog",    backref="user", lazy="dynamic",
                                    foreign_keys="AuditLog.user_id")
    login_attempts= db.relationship("LoginAttempt",backref="user", lazy="dynamic")
    remember_tokens = db.relationship("RememberToken", backref="user", lazy="dynamic")

    # ── Password helpers ──
    def set_password(self, password: str):
        """Hash password with bcrypt (12 rounds)."""
        self.password_hash = bcrypt.generate_password_hash(
            password, rounds=12
        ).decode("utf-8")

    def check_password(self, password: str) -> bool:
        """Timing-safe bcrypt compare."""
        return bcrypt.check_password_hash(self.password_hash, password)

    # ── RBAC helpers ──
    @property
    def is_admin(self) -> bool:
        return self.role == "admin"

    @property
    def is_moderator(self) -> bool:
        return self.role in ("admin", "moderator")

    def to_dict(self) -> dict:
        return {
            "id":         self.id,
            "username":   self.username,
            "email":      self.email,
            "role":       self.role,
            "is_active":  self.is_active,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "last_login": self.last_login.isoformat() if self.last_login else None,
            "theme":      self.theme,
        }

    def __repr__(self):
        return f"<User {self.username} [{self.role}]>"


# ─── AUDIT LOG ─────────────────────────────────────────────────────────────
class AuditLog(db.Model):
    __tablename__ = "audit_logs"

    id         = db.Column(db.Integer, primary_key=True)
    user_id    = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    action     = db.Column(db.String(64),  nullable=False)   # LOGIN, LOGOUT, REGISTER, etc.
    detail     = db.Column(db.String(256), nullable=True)
    ip_address = db.Column(db.String(45),  nullable=True)
    user_agent = db.Column(db.String(256), nullable=True)
    status     = db.Column(db.String(16),  default="success") # success | failed | blocked
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc), index=True)

    def to_dict(self) -> dict:
        return {
            "id":         self.id,
            "user":       self.user.username if self.user else "anonymous",
            "action":     self.action,
            "detail":     self.detail,
            "ip":         self.ip_address,
            "status":     self.status,
            "created_at": self.created_at.isoformat(),
        }


# ─── LOGIN ATTEMPTS (brute-force guard) ─────────────────────────────────────
class LoginAttempt(db.Model):
    __tablename__ = "login_attempts"

    id         = db.Column(db.Integer, primary_key=True)
    user_id    = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    username   = db.Column(db.String(64), nullable=False)
    ip_address = db.Column(db.String(45), nullable=False)
    success    = db.Column(db.Boolean, default=False)
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc), index=True)


# ─── REVOKED JWT TOKENS ────────────────────────────────────────────────────
class RevokedToken(db.Model):
    __tablename__ = "revoked_tokens"

    id         = db.Column(db.Integer, primary_key=True)
    jti        = db.Column(db.String(64), unique=True, nullable=False, index=True)
    revoked_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))

    @classmethod
    def is_revoked(cls, jti: str) -> bool:
        return cls.query.filter_by(jti=jti).first() is not None


# ─── REMEMBER-ME TOKENS ────────────────────────────────────────────────────
class RememberToken(db.Model):
    __tablename__ = "remember_tokens"

    id         = db.Column(db.Integer, primary_key=True)
    user_id    = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    token_hash = db.Column(db.String(256), unique=True, nullable=False, index=True)
    expires_at = db.Column(db.DateTime, nullable=False)
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    ip_address = db.Column(db.String(45), nullable=True)

    @property
    def is_expired(self) -> bool:
        return datetime.now(timezone.utc) > self.expires_at.replace(tzinfo=timezone.utc)
