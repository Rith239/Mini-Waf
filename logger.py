"""
WAF Logger — writes request inspection results to the database.
"""

from datetime import datetime, timezone
from flask import Request


def log_request(db, RequestLog, request: Request, threat_type: str | None,
                payload: str | None, blocked: bool) -> None:
    """
    Persist a WAF inspection result to the database.

    Args:
        db:           Flask-SQLAlchemy db instance
        RequestLog:   The RequestLog model class
        request:      The incoming Flask request
        threat_type:  Detected threat type or None
        payload:      Matched payload snippet or None
        blocked:      Whether the request was blocked
    """
    ip = (
        request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
        or request.remote_addr
        or "unknown"
    )

    # Build a compact query string representation
    query_params = dict(request.args)
    query_str = str(query_params) if query_params else ""

    entry = RequestLog(
        ip_address=ip,
        timestamp=datetime.now(timezone.utc),
        http_method=request.method,
        url_path=request.path[:500],
        query_params=query_str[:500],
        payload=payload[:500] if payload else None,
        threat_type=threat_type,
        blocked=blocked,
        user_agent=(request.user_agent.string or "")[:300],
    )
    db.session.add(entry)
    db.session.commit()
