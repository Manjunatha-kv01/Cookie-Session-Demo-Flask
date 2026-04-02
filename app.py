"""
app.py — Application Factory
==============================
Creates the Flask app with all extensions, blueprints, and
seed data. Run with:  python app.py
"""
import os
import logging
from datetime import datetime, timezone

from flask import Flask, render_template, jsonify
from flask_wtf.csrf import CSRFProtect
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

from config import config
from models import db, bcrypt, User
from blueprints.auth import auth_bp
from blueprints.main import main_bp
from blueprints.api  import api_bp

# ─── LOGGING ──────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
    handlers=[
        logging.StreamHandler(),
        logging.FileHandler("auth_app.log", encoding="utf-8"),
    ],
)
logger = logging.getLogger("auth_app")


# ─── EXTENSIONS (init without app) ────────────────────────────────────────
csrf    = CSRFProtect()
limiter = Limiter(
    key_func=get_remote_address,
    default_limits=["200 per day", "50 per hour"],
    storage_uri="memory://",
)


# ─── FACTORY ──────────────────────────────────────────────────────────────
def create_app(env: str = None) -> Flask:
    env = env or os.environ.get("FLASK_ENV", "development")
    app = Flask(__name__)
    app.config.from_object(config[env])

    # ── Init extensions ──
    db.init_app(app)
    bcrypt.init_app(app)
    csrf.init_app(app)
    limiter.init_app(app)

    # Exempt API routes from CSRF (they use JWT instead)
    csrf.exempt(api_bp)

    # ── Register blueprints ──
    app.register_blueprint(auth_bp)
    app.register_blueprint(main_bp)
    app.register_blueprint(api_bp)

    # ── Rate limits on auth routes ──
    limiter.limit("10 per minute")(auth_bp)

    # ── Create tables + seed data ──
    with app.app_context():
        db.create_all()
        _seed_demo_users()

    # ── Error handlers ──
    @app.errorhandler(403)
    def forbidden(e):
        return render_template("error.html",
            code=403, title="Forbidden",
            message="You don't have permission to access this page."), 403

    @app.errorhandler(404)
    def not_found(e):
        return render_template("error.html",
            code=404, title="Not Found",
            message="The page you're looking for doesn't exist."), 404

    @app.errorhandler(429)
    def rate_limited(e):
        if "/api/" in str(e):
            return jsonify({"error": "Rate limit exceeded. Slow down."}), 429
        return render_template("error.html",
            code=429, title="Too Many Requests",
            message="You're sending too many requests. Please wait a moment."), 429

    @app.errorhandler(500)
    def server_error(e):
        logger.error(f"500 error: {e}")
        return render_template("error.html",
            code=500, title="Server Error",
            message="Something went wrong on our end. Please try again."), 500

    # ── Context processor — inject globals into all templates ──
    @app.context_processor
    def inject_globals():
        from flask import session, request
        from flask_wtf.csrf import generate_csrf
        user = None
        if "user_id" in session:
            user = User.query.get(session["user_id"])
        return {
            "current_user": user,
            "csrf_token": generate_csrf,
            "now": datetime.now(timezone.utc),
        }

    logger.info(f"App started in '{env}' mode")
    return app


def _seed_demo_users():
    """Create demo users if DB is empty."""
    if User.query.count() > 0:
        return

    demo_users = [
        {"username": "admin",  "email": "admin@demo.com",  "password": "Admin@123",  "role": "admin"},
        {"username": "manju",  "email": "manju@demo.com",  "password": "Manju@123",  "role": "user"},
        {"username": "tester", "email": "tester@demo.com", "password": "Test@1234",  "role": "moderator"},
    ]
    for u in demo_users:
        user = User(username=u["username"], email=u["email"], role=u["role"])
        user.set_password(u["password"])
        user.is_verified = True
        db.session.add(user)

    db.session.commit()
    logger.info("Demo users seeded: admin / manju / tester")


# ─── ENTRY POINT ──────────────────────────────────────────────────────────
app = create_app()

if __name__ == "__main__":
    print("\n" + "="*54)
    print("  🔐 Auth Production Demo")
    print("  http://localhost:5000")
    print()
    print("  Demo credentials:")
    print("  admin   / Admin@123  (admin role)")
    print("  manju   / Manju@123  (user role)")
    print("  tester  / Test@1234  (moderator role)")
    print("="*54 + "\n")
    app.run(debug=True, port=5000)
