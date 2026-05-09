"""
WAF Detector — inspects incoming Flask requests for malicious patterns.
Returns (is_malicious: bool, threat_type: str | None, matched_payload: str | None)
"""

import urllib.parse
import json
from flask import Request
from .rules import ALL_RULES, SUSPICIOUS_USER_AGENTS


def _check_patterns(value: str, rules: list) -> tuple[bool, str | None]:
    """Return (matched, threat_type) against a list of (name, patterns) pairs."""
    for threat_type, patterns in rules:
        for pattern in patterns:
            if pattern.search(value):
                return True, threat_type
    return False, None


def _extract_payloads(request: Request) -> list[tuple[str, str]]:
    """
    Extract all inspectable string values from a request.
    Returns list of (source_label, value) tuples.
    """
    payloads = []

    # URL path
    payloads.append(("path", request.path))

    # Query string (decoded)
    for key, val in request.args.items():
        payloads.append((f"query[{key}]", val))

    # Form data
    try:
        for key, val in request.form.items():
            payloads.append((f"form[{key}]", val))
    except Exception:
        pass

    # JSON body
    try:
        body = request.get_json(force=True, silent=True)
        if isinstance(body, dict):
            for key, val in body.items():
                payloads.append((f"json[{key}]", str(val)))
        elif isinstance(body, list):
            payloads.append(("json_body", json.dumps(body)))
    except Exception:
        pass

    # Raw body fallback
    try:
        raw = request.get_data(as_text=True)
        if raw and len(raw) < 4096:
            payloads.append(("raw_body", raw))
    except Exception:
        pass

    # Headers (only select ones)
    for header in ("Referer", "X-Forwarded-For", "X-Original-URL", "X-Rewrite-URL"):
        val = request.headers.get(header)
        if val:
            payloads.append((f"header[{header}]", val))

    # URL-decode payloads and add decoded versions
    decoded_payloads = []
    for source, val in payloads:
        try:
            decoded = urllib.parse.unquote(val)
            if decoded != val:
                decoded_payloads.append((f"{source}[decoded]", decoded))
        except Exception:
            pass
    payloads.extend(decoded_payloads)

    return payloads


def inspect(request: Request) -> tuple[bool, str | None, str | None]:
    """
    Inspect a Flask request.

    Returns:
        (is_malicious, threat_type, matched_payload)
    """
    # Check user agent
    ua = request.user_agent.string or ""
    for pattern in SUSPICIOUS_USER_AGENTS:
        if pattern.search(ua):
            return True, "suspicious_user_agent", ua[:200]

    # Check all payloads against all rule groups
    payloads = _extract_payloads(request)
    for source, value in payloads:
        matched, threat_type = _check_patterns(value, ALL_RULES)
        if matched:
            snippet = value[:200] if len(value) > 200 else value
            return True, threat_type, f"{source}: {snippet}"

    return False, None, None
