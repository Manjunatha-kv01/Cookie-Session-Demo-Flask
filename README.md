# 🔐 Cookie + Session Demo — Flask

A production-quality demo app showing **Sessions**, **Cookies**, and **JWT tokens** using Python Flask.

---

## 🗂 Project Structure

```
cookie_session_app/
├── app.py                  ← Flask backend (sessions, cookies, JWT, auth)
├── requirements.txt
├── README.md
└── templates/
    ├── base.html           ← Layout + 4 themes + nav + flash messages
    ├── login.html          ← Login form with "Remember Me"
    ├── register.html       ← Registration form
    └── dashboard.html      ← Protected page — live storage viewer
```

---

## 🚀 Quick Start

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. Run
python app.py

# 3. Open browser
http://localhost:5000
```

**Demo credentials:**

| Username | Password |
|----------|----------|
| admin    | 1234     |
| manju    | password |

---

## 🧠 What This Demonstrates

### 1. Session (Server-side)

```python
# Set session on login
session["user"] = username          # stored server-side

# Guard protected route
if "user" not in session:
    return redirect("/")

# Clear on logout
session.clear()
```

- Stored on the **server** (Flask's signed cookie by default, Redis in production)
- Browser only gets a signed pointer to it
- Cleared on logout → instant revocation

---

### 2. Cookie (Client-side)

```python
# Set a cookie
resp = make_response(redirect("/dashboard"))
resp.set_cookie("user_theme", "dark",
    max_age=60*60*24*30,   # 30 days
    httponly=False,         # JS needs to read for live switching
    samesite="Lax")        # CSRF protection

# Read a cookie
theme = request.cookies.get("user_theme", "dark")
```

- Stored in the **browser**
- Sent with every request automatically
- Survives logout (theme preference is intentionally kept)
- `httpOnly=True` → JS can't steal it (use for auth tokens)
- `samesite="Lax"` → CSRF protection

---

### 3. Remember Me

```python
# Generate secure token
token = hashlib.sha256(f"{username}-{os.urandom(32).hex()}".encode()).hexdigest()
REMEMBER_TOKENS[token] = username  # server-side token store (use Redis in prod)

# Set cookie
resp.set_cookie("remember_token", token,
    max_age=60*60*24*7,   # 7 days
    httponly=True,
    samesite="Lax")

# On next visit — restore session
token = request.cookies.get("remember_token")
if token and token in REMEMBER_TOKENS:
    session["user"] = REMEMBER_TOKENS[token]
```

---

### 4. JWT (Stateless)

```
Header:  {"alg": "HS256", "typ": "JWT"}
Payload: {"sub": "admin", "iat": "...", "exp": "..."}
Sig:     HMAC-SHA256(header.payload, SECRET)

Token:   eyJ...  .  eyJ...  .  abc123...
         ──────     ──────     ──────────
         Header     Payload    Signature
```

Call `POST /api/token` with JSON `{"username": "...", "password": "..."}`.

In production: `pip install PyJWT` → `jwt.encode(payload, secret, algorithm="HS256")`

---

## 📊 Session vs Cookie vs JWT

| Feature           | Session         | Cookie          | JWT             |
|-------------------|-----------------|-----------------|-----------------|
| Stored where      | Server          | Browser         | Browser (token) |
| Size limit        | Unlimited       | 4KB             | ~8KB            |
| Survives restart  | No (in-memory)  | Yes (persistent)| Yes             |
| Revocable         | Yes (instantly) | Yes (delete it) | Hard (blocklist)|
| Scales well       | Needs Redis     | Yes             | Yes             |
| Tamper-proof      | Yes             | Only if signed  | Yes (signature) |
| Best for          | Auth, cart      | Preferences     | APIs, mobile    |

---

## 🔒 Security Best Practices Applied

- `app.config["SESSION_COOKIE_HTTPONLY"] = True` — session cookie not readable by JS
- `app.config["SESSION_COOKIE_SAMESITE"] = "Lax"` — CSRF protection
- Passwords hashed with HMAC-SHA256 (use `bcrypt` in production)
- `hmac.compare_digest()` — timing-safe comparison (prevents timing attacks)
- Remember-me token stored server-side (not raw password or username)
- Secrets loaded from environment variable (`SECRET_KEY`)

---

## 🔧 Upgrade to Production

### 1. Redis Sessions

```bash
pip install flask-session redis
```

```python
from flask_session import Session
app.config["SESSION_TYPE"] = "redis"
app.config["SESSION_REDIS"] = redis.from_url("redis://localhost:6379")
Session(app)
```

### 2. PostgreSQL User DB

```bash
pip install flask-sqlalchemy psycopg2
```

```python
from flask_sqlalchemy import SQLAlchemy
db = SQLAlchemy(app)

class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)
```

### 3. Real JWT

```bash
pip install PyJWT
```

```python
import jwt
token = jwt.encode({"sub": username, "exp": ...}, SECRET, algorithm="HS256")
payload = jwt.decode(token, SECRET, algorithms=["HS256"])
```

### 4. Bcrypt Passwords

```bash
pip install flask-bcrypt
```

```python
from flask_bcrypt import Bcrypt
bcrypt = Bcrypt(app)
hashed = bcrypt.generate_password_hash(password)
bcrypt.check_password_hash(hashed, password)
```

---

## 📡 API Endpoints

| Method | URL | Auth | Description |
|--------|-----|------|-------------|
| `GET`  | `/` | No | Login page |
| `POST` | `/` | No | Authenticate |
| `GET`  | `/register` | No | Register page |
| `POST` | `/register` | No | Create account |
| `GET`  | `/dashboard` | Session | Protected dashboard |
| `GET`  | `/set-theme/<name>` | Session | Change theme cookie |
| `GET`  | `/logout` | Session | Clear session |
| `POST` | `/api/token` | No | Issue JWT token |
| `GET`  | `/api/session-info` | Session | Raw session + cookie JSON |

---

Built to demonstrate Session + Cookie + JWT for interviews and portfolios.
