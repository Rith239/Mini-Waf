"""
Mini Web Application Firewall — main entry point.

Flow for every request:
  1. Check if IP is blacklisted / rate-limited  → 403 if blocked
  2. Inspect request for malicious patterns      → 403 if detected
  3. Log the result to the database
  4. Continue to the matched route
"""

import os
import sys
from datetime import timedelta

from flask import Flask, request, abort, render_template, jsonify

# Ensure the waf/ directory is on the path so sibling packages resolve
sys.path.insert(0, os.path.dirname(__file__))

from config import Config
from database.models import db, RequestLog, IPBlacklist
from waf import detector, limiter as rate_limiter
from waf.logger import log_request
from routes.auth import auth_bp
from routes.dashboard import dashboard_bp
from routes.proxy import proxy_bp


def create_app(config_class=Config) -> Flask:
    app = Flask(__name__)
    app.config.from_object(config_class)
    app.permanent_session_lifetime = timedelta(hours=8)

    # ── Database ────────────────────────────────────────────────────────────
    db.init_app(app)
    with app.app_context():
        db.create_all()
        # Sync persistent blacklist into in-memory limiter on startup
        for entry in IPBlacklist.query.all():
            rate_limiter.blacklist_ip(entry.ip_address)

    # ── WAF Middleware ───────────────────────────────────────────────────────
    @app.before_request
    def waf_inspect():
        from flask import session as flask_session
        # Skip static assets, login page, and authenticated admin sessions
        if request.path.startswith("/static") or request.path in ("/login", "/favicon.ico"):
            return None
        # Admin dashboard routes are trusted once logged in
        if flask_session.get("admin_logged_in"):
            return None

        ip = (
            request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
            or request.remote_addr
            or "unknown"
        )

        # 1. Check blacklist / rate limit
        if rate_limiter.is_blocked(ip):
            log_request(db, RequestLog, request, "rate_limit_block", None, blocked=True)
            return render_template("blocked.html", reason="rate_limited"), 403

        rate_limited = rate_limiter.record_request(
            ip,
            threshold=app.config["RATE_LIMIT_THRESHOLD"],
            block_duration=app.config["RATE_LIMIT_BLOCK_DURATION"],
        )
        if rate_limited:
            log_request(db, RequestLog, request, "rate_limit_block", None, blocked=True)
            return render_template("blocked.html", reason="rate_limited"), 429

        # 2. Inspect for threats
        is_malicious, threat_type, payload = detector.inspect(request)
        log_request(db, RequestLog, request, threat_type, payload, blocked=is_malicious)

        if is_malicious:
            return render_template("blocked.html", reason=threat_type), 403

        return None  # allow

    # ── Blueprints ───────────────────────────────────────────────────────────
    app.register_blueprint(auth_bp)
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(proxy_bp)

    # ── Error handlers ───────────────────────────────────────────────────────
    @app.errorhandler(404)
    def not_found(e):
        return render_template("404.html"), 404

    @app.errorhandler(403)
    def forbidden(e):
        return render_template("blocked.html", reason="forbidden"), 403

    return app


app = create_app()

if __name__ == "__main__":
    port = Config.PORT
    app.run(host="0.0.0.0", port=port, debug=Config.DEBUG)
