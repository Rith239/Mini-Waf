"""
Sample test/proxy routes — demonstrates the WAF inspection flow.
These routes are protected by the WAF middleware defined in app.py.
"""

from flask import Blueprint, jsonify, request

proxy_bp = Blueprint("proxy", __name__)


@proxy_bp.route("/test/safe")
def test_safe():
    """A normal, safe endpoint — should always be allowed."""
    return jsonify({"status": "ok", "message": "This is a safe request."})


@proxy_bp.route("/test/sqli")
def test_sqli():
    """
    Test SQL injection detection.
    Try: /test/sqli?id=1' OR 1=1--
    """
    return jsonify({"status": "ok", "message": "You reached the backend (no injection detected)."})


@proxy_bp.route("/test/xss")
def test_xss():
    """
    Test XSS detection.
    Try: /test/xss?q=<script>alert(1)</script>
    """
    return jsonify({"status": "ok", "message": "You reached the backend (no XSS detected)."})


@proxy_bp.route("/test/cmd")
def test_cmd():
    """
    Test command injection detection.
    Try: /test/cmd?cmd=;ls -la
    """
    return jsonify({"status": "ok", "message": "You reached the backend (no command injection detected)."})


@proxy_bp.route("/test/payload", methods=["POST"])
def test_payload():
    """
    POST a JSON payload to test WAF inspection on request bodies.
    Example body: {"query": "SELECT * FROM users WHERE id=1 OR 1=1"}
    """
    data = request.get_json(silent=True) or {}
    return jsonify({"status": "ok", "received": data})
