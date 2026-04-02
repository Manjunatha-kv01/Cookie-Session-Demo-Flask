# 🔐 AuthPro — Production-Grade Flask Auth System

A complete, interview-ready authentication system covering all 10 upgrade areas:
**Security · Database · Scalable Sessions · JWT · API · Logging · Frontend · DevOps · System Design · Portfolio Features**

---

## 🚀 Quick Start (30 seconds)

```bash
pip install -r requirements.txt
python app.py
# → http://localhost:5000
```

| Username | Password     | Role      |
|----------|--------------|-----------|
| admin    | Admin@123    | 👑 Admin   |
| manju    | Manju@123    | User      |
| tester   | Test@1234    | 🛡 Moderator |

---

## 🗂 Full Project Structure

```
auth_production/
│
├── app.py                       ← App factory, blueprints, seed data, error handlers
├── config.py                    ← Dev / Prod / Test environment configs
├── models.py                    ← SQLAlchemy models (User, AuditLog, JWT blocklist...)
│
├── blueprints/
│   ├── auth.py                  ← Login, register, logout, set-theme
│   ├── api.py                   ← JWT REST API endpoints
│   └── main.py                  ← Dashboard, profile, admin panel
│
├── utils/
│   └── helpers.py               ← JWT helpers, brute-force guard, RBAC decorators, audit logger
│
├── templates/
│   ├── base.html                ← 6 themes, toast notifications, nav, CSRF meta tag
│   ├── login.html               ← Lockout counter, remember-me, password toggle, CSRF
│   ├── register.html            ← Password strength meter, bcrypt explanation
│   ├── dashboard.html           ← Live session/cookie viewer, JWT tester, activity log
│   ├── admin.html               ← User management, role change, login chart, audit table
│   ├── profile.html             ← Full activity history, theme switcher
│   └── error.html               ← 403 / 404 / 429 / 500 pages
│
├── tests/
│   └── test_auth.py             ← 30+ pytest tests covering all flows
│
├── requirements.txt
├── Dockerfile
├── docker-compose.yml           ← Flask + PostgreSQL + Redis + Nginx
├── nginx.conf                   ← Reverse proxy + security headers + rate limiting
└── .github/workflows/ci.yml    ← GitHub Actions CI/CD pipeline
```

---

## 🔒 1. Security (All Implemented)

### CSRF Protection
```python
# Flask-WTF handles this automatically
# Every form has: <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
# API routes are exempted (they use JWT instead)
csrf = CSRFProtect(app)
csrf.exempt(api_bp)
```

### Secure Cookies
```python
app.config["SESSION_COOKIE_HTTPONLY"] = True   # JS cannot read it
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"  # CSRF protection
# app.config["SESSION_COOKIE_SECURE"] = True   # HTTPS-only (production)
```

### bcrypt Password Hashing (12 rounds)
```python
def set_password(self, password):
    self.password_hash = bcrypt.generate_password_hash(password, rounds=12)

def check_password(self, password):
    return bcrypt.check_password_hash(self.password_hash, password)
```

### Session Rotation (Prevents Session Fixation)
```python
# On every successful login:
session.clear()           # destroy old session
_create_session(user)     # create brand new session ID
```

### Brute-Force Lockout
```python
# 5 failed attempts within 15 minutes → account locked
# Tracked per username + IP in LoginAttempt table
locked, mins_left = is_locked_out(username)
```

### Input Validation
```python
USERNAME_RE = re.compile(r"^[a-z0-9_]{3,32}$")
EMAIL_RE    = re.compile(r"^[^@\s]+@[^@\s]+\.[^\s@]+$")
# + password strength rules (uppercase + number + length)
```

---

## 🗄 2. Database (SQLAlchemy)

```python
# Switch from SQLite to PostgreSQL in .env:
DATABASE_URL=postgresql://user:pass@localhost:5432/authdb
```

### Schema

```
User          → id, username, email, password_hash, role, is_active, last_login, theme
AuditLog      → id, user_id, action, detail, ip_address, user_agent, status, created_at
LoginAttempt  → id, user_id, username, ip_address, success, created_at
RevokedToken  → id, jti, revoked_at
RememberToken → id, user_id, token_hash, expires_at, ip_address
```

---

## ⚡ 3. Scalable Sessions → Redis

```bash
# .env
REDIS_URL=redis://localhost:6379/0
```

```python
# Upgrade path (requirements.txt has this commented):
pip install flask-session redis

from flask_session import Session
app.config["SESSION_TYPE"]  = "redis"
app.config["SESSION_REDIS"] = redis.from_url(os.environ["REDIS_URL"])
Session(app)
# Sessions now survive server restarts and work across multiple instances
```

**Current → Production architecture:**
```
Browser → Cookie → Flask (memory sessions)
               ↓ upgrade
Browser → Cookie → Flask → Redis (central sessions) → PostgreSQL (data)
```

---

## 🔑 4. JWT — Access + Refresh Token Flow

```
POST /api/auth/login     → { access_token (1h), refresh_token (7d) }
POST /api/auth/refresh   → { access_token (new) }
POST /api/auth/logout    → revoke token (added to DB blocklist)
GET  /api/me             → current user profile + JWT payload
```

Token structure:
```
eyJhbGc...  .  eyJzdWIi...  .  abc123sig
─────────     ────────────     ──────────
Header        Payload          Signature
(alg,typ)     (sub,role,exp)   HMAC-SHA256
```

Usage:
```bash
curl -X POST http://localhost:5000/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"Admin@123"}'

curl http://localhost:5000/api/me \
  -H "Authorization: Bearer <access_token>"
```

---

## 🌐 5. REST API Endpoints

| Method | Endpoint | Auth | Description |
|--------|----------|------|-------------|
| `GET`  | `/api/health` | None | Health check |
| `POST` | `/api/auth/login` | None | Issue JWT tokens |
| `POST` | `/api/auth/refresh` | Refresh JWT | New access token |
| `POST` | `/api/auth/logout` | JWT | Revoke token |
| `GET`  | `/api/me` | JWT | Current user profile |
| `PATCH`| `/api/me/theme` | JWT | Update theme |
| `GET`  | `/api/users` | JWT (admin) | List all users |
| `PATCH`| `/api/users/<id>/role` | JWT (admin) | Change role |
| `PATCH`| `/api/users/<id>/toggle` | JWT (admin) | Activate/deactivate |
| `GET`  | `/api/audit` | JWT (admin/mod) | Audit logs |
| `GET`  | `/api/stats` | JWT (admin) | Login metrics |

---

## 📊 6. Logging & Observability

Every auth event → `AuditLog` table:
```python
audit("LOGIN",    user_id=user.id, detail="success")
audit("LOGOUT",   user_id=user.id)
audit("REGISTER", user_id=user.id, detail="new user")
audit("LOGIN_FAIL", status="failed", detail=f"user={username}")
audit("LOGIN_BLOCKED", status="blocked")
audit("ROLE_CHANGE",   detail="admin→moderator")
```

Python logger also writes to `auth_app.log`:
```
2025-01-15 10:23:45 [INFO] auth_app — AUDIT [SUCCESS] LOGIN user=1 ip=127.0.0.1
2025-01-15 10:24:01 [INFO] auth_app — AUDIT [FAILED] LOGIN_FAIL user=0 ip=1.2.3.4
```

**Production upgrade:** Ship logs to ELK Stack / Grafana Loki:
```python
import logging
from pythonjsonlogger import jsonlogger
handler = logging.StreamHandler()
handler.setFormatter(jsonlogger.JsonFormatter())
```

---

## 🎨 7. Frontend Features

- **6 Themes** — dark, light, solarized, ocean, midnight, forest
  - CSS custom properties (`--bg`, `--text`, `--blue`…)
  - Live switch without page reload (JS writes cookie directly)
  - Theme persisted in browser cookie AND user DB record
- **Toast notifications** — success/error/warning/info
- **Password strength meter** — live bar + rule checklist
- **Loading states** — buttons disable + show "Signing in…"
- **Show/hide password** toggle
- **Live storage viewer** tabs — Session / Cookies / JWT / Comparison
- **Activity log** — timestamped audit trail on dashboard
- **Login chart** — 7-day bar chart on admin panel

---

## 🐳 8. Docker Deployment

```bash
# Development
docker compose up --build

# Production (set SECRET_KEY in environment)
SECRET_KEY=your-256bit-random-key docker compose up -d
```

Stack:
```yaml
web:   Flask (gunicorn 4 workers) → :8000
db:    PostgreSQL 16              → :5432 (internal)
redis: Redis 7                    → :6379 (internal)
nginx: Nginx (reverse proxy)      → :80, :443
```

---

## 🔄 9. CI/CD — GitHub Actions

Pipeline (`.github/workflows/ci.yml`):
```
Push to main
  └─ pytest (30+ tests)
       └─ docker build + push to Docker Hub
            └─ SSH deploy to server (docker compose pull && up)
```

---

## 👑 10. RBAC — Role-Based Access Control

| Route | user | moderator | admin |
|-------|------|-----------|-------|
| `/dashboard` | ✓ | ✓ | ✓ |
| `/profile` | ✓ | ✓ | ✓ |
| `/admin` | ✗ | ✗ | ✓ |
| `GET /api/audit` | ✗ | ✓ | ✓ |
| `GET /api/users` | ✗ | ✗ | ✓ |
| `PATCH /api/users/:id/role` | ✗ | ✗ | ✓ |

```python
# Decorator usage
@login_required               # session guard
@role_required("admin")       # RBAC for web routes
@jwt_required                 # JWT guard
@api_role_required("admin")   # RBAC for API routes
```

---

## 🏗 System Design Flow

```
Current (development):
Browser ──► Flask ──► SQLite

Production upgrade:
Browser
  │
  ▼
Nginx (TLS termination, rate limiting)
  │
  ▼
Flask / Gunicorn (4 workers)
  ├──► Redis  ◄─── sessions, rate-limit counters
  └──► PostgreSQL ◄─── users, audit logs, JWT blocklist
```

---

## 🧪 Running Tests

```bash
pip install pytest pytest-cov
pytest tests/ -v
pytest tests/ -v --cov=. --cov-report=html
open htmlcov/index.html
```

**Test coverage:**
- Registration: valid, invalid email, weak password, duplicate username
- Login: success, wrong password, creates session, sets cookies, audit logged
- Brute force: attempts recorded, lockout triggered
- Protected routes: redirect unauthenticated, 403 for wrong role
- JWT: issue tokens, refresh, revoke, /api/me, admin-only endpoints
- Models: bcrypt hashing, role properties, token revocation

---

## 📝 Resume Description

> **Flask Authentication System** — Production-grade auth built with Flask, SQLAlchemy (PostgreSQL), bcrypt, JWT, and Redis. Features CSRF protection (Flask-WTF), brute-force lockout with sliding window, session rotation on login, role-based access control (RBAC) with 3 roles, JWT access+refresh token flow with revocation blocklist, comprehensive audit logging, 6 live themes via cookie+DB sync, and full Docker deployment (Nginx + Gunicorn + PostgreSQL + Redis). Includes 30+ pytest tests and GitHub Actions CI/CD pipeline.

**Tech stack:** `Python` `Flask` `SQLAlchemy` `PostgreSQL` `Redis` `JWT` `bcrypt` `Docker` `Nginx` `pytest` `GitHub Actions`
