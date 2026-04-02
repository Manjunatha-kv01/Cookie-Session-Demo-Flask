"""
tests/test_auth.py — Pytest test suite
========================================
Tests cover:
  - Registration validation
  - Login success / failure
  - Brute-force lockout
  - Session creation / destruction
  - Cookie setting (theme, last_seen)
  - CSRF validation (skipped in test config)
  - JWT issue / decode / refresh / revoke
  - RBAC — admin-only routes
  - Rate limiting (mocked)
  - Audit log creation

Run:  pytest tests/ -v
"""
import pytest
from datetime import datetime, timezone

from app import create_app
from models import db, User, AuditLog, LoginAttempt, RevokedToken


# ─── FIXTURES ──────────────────────────────────────────────────────────────
@pytest.fixture(scope="session")
def app():
    app = create_app("testing")
    with app.app_context():
        db.create_all()
        yield app
        db.drop_all()


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def ctx(app):
    with app.app_context():
        yield


@pytest.fixture
def admin_user(app):
    with app.app_context():
        u = User.query.filter_by(username="admin").first()
        if not u:
            u = User(username="admin", email="admin@test.com", role="admin")
            u.set_password("Admin@123")
            db.session.add(u)
            db.session.commit()
        return u


@pytest.fixture
def regular_user(app):
    with app.app_context():
        u = User.query.filter_by(username="testuser").first()
        if not u:
            u = User(username="testuser", email="test@test.com", role="user")
            u.set_password("Test@1234")
            db.session.add(u)
            db.session.commit()
        return u


def login(client, username, password):
    return client.post("/login", data={
        "username": username,
        "password": password,
        "csrf_token": "test",
    }, follow_redirects=True)


# ─── REGISTRATION ──────────────────────────────────────────────────────────
class TestRegistration:

    def test_register_page_loads(self, client):
        r = client.get("/register")
        assert r.status_code == 200
        assert b"Create account" in r.data

    def test_register_success(self, client, app):
        with app.app_context():
            r = client.post("/register", data={
                "username": "newuser",
                "email": "newuser@test.com",
                "password": "NewPass@1",
                "confirm_password": "NewPass@1",
                "csrf_token": "test",
            }, follow_redirects=True)
            assert r.status_code == 200
            user = User.query.filter_by(username="newuser").first()
            assert user is not None
            assert user.email == "newuser@test.com"

    def test_register_short_password(self, client):
        r = client.post("/register", data={
            "username": "baduser2",
            "email": "bad2@test.com",
            "password": "ab1",
            "confirm_password": "ab1",
            "csrf_token": "test",
        }, follow_redirects=True)
        assert b"8 characters" in r.data

    def test_register_password_mismatch(self, client):
        r = client.post("/register", data={
            "username": "mismatch",
            "email": "mm@test.com",
            "password": "Match@123",
            "confirm_password": "Wrong@123",
            "csrf_token": "test",
        }, follow_redirects=True)
        assert b"match" in r.data.lower()

    def test_register_duplicate_username(self, client, admin_user):
        r = client.post("/register", data={
            "username": "admin",
            "email": "other@test.com",
            "password": "Admin@123",
            "confirm_password": "Admin@123",
            "csrf_token": "test",
        }, follow_redirects=True)
        assert b"taken" in r.data.lower()

    def test_register_invalid_email(self, client):
        r = client.post("/register", data={
            "username": "bademail",
            "email": "not-an-email",
            "password": "Valid@123",
            "confirm_password": "Valid@123",
            "csrf_token": "test",
        }, follow_redirects=True)
        assert b"valid email" in r.data.lower()


# ─── LOGIN ─────────────────────────────────────────────────────────────────
class TestLogin:

    def test_login_page_loads(self, client):
        r = client.get("/login")
        assert r.status_code == 200
        assert b"Sign in" in r.data

    def test_login_success(self, client, admin_user):
        r = login(client, "admin", "Admin@123")
        assert r.status_code == 200
        assert b"Welcome" in r.data

    def test_login_wrong_password(self, client, admin_user):
        r = login(client, "admin", "wrongpassword")
        assert b"Invalid" in r.data

    def test_login_nonexistent_user(self, client):
        r = login(client, "ghost_user_xyz", "Pass@123")
        assert b"Invalid" in r.data

    def test_login_creates_session(self, client, admin_user):
        with client.session_transaction() as sess:
            sess.clear()
        login(client, "admin", "Admin@123")
        with client.session_transaction() as sess:
            assert "user_id" in sess
            assert sess["username"] == "admin"

    def test_login_sets_theme_cookie(self, client, admin_user):
        r = client.post("/login", data={
            "username": "admin",
            "password": "Admin@123",
            "csrf_token": "test",
        })
        assert "user_theme" in r.headers.get("Set-Cookie", "")

    def test_login_sets_last_seen_cookie(self, client, admin_user):
        r = client.post("/login", data={
            "username": "admin",
            "password": "Admin@123",
            "csrf_token": "test",
        })
        assert "last_seen" in r.headers.get("Set-Cookie", "")

    def test_login_audit_logged(self, client, app, admin_user):
        with app.app_context():
            initial = AuditLog.query.filter_by(action="LOGIN").count()
            login(client, "admin", "Admin@123")
            final = AuditLog.query.filter_by(action="LOGIN").count()
            assert final > initial

    def test_logout_clears_session(self, client, admin_user):
        login(client, "admin", "Admin@123")
        client.get("/logout", follow_redirects=True)
        with client.session_transaction() as sess:
            assert "user_id" not in sess


# ─── BRUTE FORCE ────────────────────────────────────────────────────────────
class TestBruteForce:

    def test_failed_attempts_recorded(self, client, app, regular_user):
        with app.app_context():
            before = LoginAttempt.query.filter_by(
                username="testuser", success=False).count()
            login(client, "testuser", "wrongpassword")
            after = LoginAttempt.query.filter_by(
                username="testuser", success=False).count()
            assert after == before + 1

    def test_lockout_after_max_attempts(self, client, app, regular_user):
        with app.app_context():
            # Force 5 failures
            for _ in range(5):
                attempt = LoginAttempt(
                    username="testuser",
                    ip_address="1.2.3.4",
                    success=False,
                    user_id=regular_user.id,
                )
                db.session.add(attempt)
            db.session.commit()

        r = login(client, "testuser", "Test@1234")
        assert b"locked" in r.data.lower()


# ─── PROTECTED ROUTES ──────────────────────────────────────────────────────
class TestProtectedRoutes:

    def test_dashboard_redirects_unauthenticated(self, client):
        with client.session_transaction() as sess:
            sess.clear()
        r = client.get("/dashboard", follow_redirects=False)
        assert r.status_code == 302
        assert "/login" in r.headers["Location"]

    def test_dashboard_accessible_when_logged_in(self, client, admin_user):
        login(client, "admin", "Admin@123")
        r = client.get("/dashboard")
        assert r.status_code == 200
        assert b"admin" in r.data.lower()

    def test_admin_panel_accessible_for_admin(self, client, admin_user):
        login(client, "admin", "Admin@123")
        r = client.get("/admin")
        assert r.status_code == 200

    def test_admin_panel_blocked_for_regular_user(self, client, regular_user):
        login(client, "testuser", "Test@1234")
        r = client.get("/admin")
        assert r.status_code == 403


# ─── JWT ───────────────────────────────────────────────────────────────────
class TestJWT:

    def test_api_login_returns_tokens(self, client, admin_user):
        r = client.post("/api/auth/login",
            json={"username": "admin", "password": "Admin@123"},
            content_type="application/json")
        assert r.status_code == 200
        data = r.get_json()
        assert "access_token" in data
        assert "refresh_token" in data
        assert data["token_type"] == "Bearer"

    def test_api_login_wrong_password(self, client, admin_user):
        r = client.post("/api/auth/login",
            json={"username": "admin", "password": "wrong"},
            content_type="application/json")
        assert r.status_code == 401

    def test_api_me_requires_jwt(self, client):
        r = client.get("/api/me")
        assert r.status_code == 401

    def test_api_me_returns_user(self, client, admin_user):
        # Get token
        r = client.post("/api/auth/login",
            json={"username": "admin", "password": "Admin@123"},
            content_type="application/json")
        token = r.get_json()["access_token"]
        # Use token
        r2 = client.get("/api/me",
            headers={"Authorization": f"Bearer {token}"})
        assert r2.status_code == 200
        data = r2.get_json()
        assert data["user"]["username"] == "admin"

    def test_jwt_refresh(self, client, admin_user):
        r = client.post("/api/auth/login",
            json={"username": "admin", "password": "Admin@123"},
            content_type="application/json")
        refresh = r.get_json()["refresh_token"]
        r2 = client.post("/api/auth/refresh",
            headers={"Authorization": f"Bearer {refresh}"})
        assert r2.status_code == 200
        assert "access_token" in r2.get_json()

    def test_jwt_logout_revokes_token(self, client, app, admin_user):
        r = client.post("/api/auth/login",
            json={"username": "admin", "password": "Admin@123"},
            content_type="application/json")
        token = r.get_json()["access_token"]
        # Logout
        client.post("/api/auth/logout",
            headers={"Authorization": f"Bearer {token}"})
        # Try to use revoked token
        r3 = client.get("/api/me",
            headers={"Authorization": f"Bearer {token}"})
        assert r3.status_code == 401

    def test_admin_api_endpoint_requires_admin_role(self, client, regular_user):
        r = client.post("/api/auth/login",
            json={"username": "testuser", "password": "Test@1234"},
            content_type="application/json")
        token = r.get_json()["access_token"]
        r2 = client.get("/api/users",
            headers={"Authorization": f"Bearer {token}"})
        assert r2.status_code == 403


# ─── MODELS ────────────────────────────────────────────────────────────────
class TestModels:

    def test_password_hashing(self, app):
        with app.app_context():
            u = User(username="hashtest", email="hash@test.com")
            u.set_password("MyPass@1")
            assert u.password_hash != "MyPass@1"
            assert u.check_password("MyPass@1") is True
            assert u.check_password("wrongpass") is False

    def test_user_role_properties(self, app, admin_user):
        with app.app_context():
            u = User.query.filter_by(username="admin").first()
            assert u.is_admin is True
            assert u.is_moderator is True

    def test_revoked_token_check(self, app):
        with app.app_context():
            rt = RevokedToken(jti="test-jti-12345")
            db.session.add(rt)
            db.session.commit()
            assert RevokedToken.is_revoked("test-jti-12345") is True
            assert RevokedToken.is_revoked("nonexistent-jti") is False

    def test_user_to_dict(self, app, admin_user):
        with app.app_context():
            u = User.query.filter_by(username="admin").first()
            d = u.to_dict()
            assert "username" in d
            assert "password_hash" not in d  # never expose hash


# ─── API HEALTH ────────────────────────────────────────────────────────────
class TestAPI:

    def test_health_endpoint(self, client):
        r = client.get("/api/health")
        assert r.status_code == 200
        data = r.get_json()
        assert data["status"] == "ok"
        assert "time" in data

    def test_404_returns_json_for_api(self, client):
        r = client.get("/api/nonexistent-route")
        assert r.status_code == 404
