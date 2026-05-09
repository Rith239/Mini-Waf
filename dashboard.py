"""
Dashboard routes — main admin UI pages.
All routes require the admin to be logged in.
"""

import csv
import io
from functools import wraps
from datetime import datetime, timezone, timedelta
from flask import (Blueprint, render_template, redirect, url_for,
                   session, jsonify, make_response, request)
from sqlalchemy import func
from database.models import db, RequestLog, IPBlacklist
from waf import limiter as rate_limiter

dashboard_bp = Blueprint("dashboard", __name__)


def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get("admin_logged_in"):
            return redirect(url_for("auth.login"))
        return f(*args, **kwargs)
    return decorated


# ── Home / Overview ────────────────────────────────────────────────────────

@dashboard_bp.route("/")
@login_required
def index():
    total_requests = db.session.query(func.count(RequestLog.id)).scalar() or 0
    total_blocked  = db.session.query(func.count(RequestLog.id)).filter_by(blocked=True).scalar() or 0
    total_allowed  = total_requests - total_blocked

    # Most common attack type
    top_threat = (
        db.session.query(RequestLog.threat_type, func.count(RequestLog.id).label("cnt"))
        .filter(RequestLog.threat_type.isnot(None))
        .group_by(RequestLog.threat_type)
        .order_by(func.count(RequestLog.id).desc())
        .first()
    )

    # Recent 10 logs
    recent_logs = (
        RequestLog.query.order_by(RequestLog.timestamp.desc()).limit(10).all()
    )

    # Requests per IP (top 5)
    top_ips = (
        db.session.query(RequestLog.ip_address, func.count(RequestLog.id).label("cnt"))
        .group_by(RequestLog.ip_address)
        .order_by(func.count(RequestLog.id).desc())
        .limit(5)
        .all()
    )

    # Threat breakdown for chart — convert Rows to plain lists
    threat_data = [
        [row[0], row[1]] for row in
        db.session.query(RequestLog.threat_type, func.count(RequestLog.id).label("cnt"))
        .filter(RequestLog.threat_type.isnot(None))
        .group_by(RequestLog.threat_type)
        .all()
    ]

    # Top IPs as plain lists
    top_ips_list = [[row[0], row[1]] for row in top_ips]

    # Requests over last 7 days
    days_data = []
    for i in range(6, -1, -1):
        day = datetime.now(timezone.utc) - timedelta(days=i)
        day_start = day.replace(hour=0, minute=0, second=0, microsecond=0)
        day_end   = day_start + timedelta(days=1)
        count = (
            db.session.query(func.count(RequestLog.id))
            .filter(RequestLog.timestamp >= day_start, RequestLog.timestamp < day_end)
            .scalar() or 0
        )
        days_data.append({"label": day.strftime("%b %d"), "count": count})

    return render_template(
        "dashboard/index.html",
        total_requests=total_requests,
        total_blocked=total_blocked,
        total_allowed=total_allowed,
        top_threat=top_threat,
        recent_logs=recent_logs,
        top_ips=top_ips_list,
        threat_data=threat_data,
        days_data=days_data,
    )


# ── Threat Logs ─────────────────────────────────────────────────────────────

@dashboard_bp.route("/logs")
@login_required
def logs():
    page       = request.args.get("page", 1, type=int)
    threat     = request.args.get("threat", "")
    ip_filter  = request.args.get("ip", "")
    status     = request.args.get("status", "")

    query = RequestLog.query.order_by(RequestLog.timestamp.desc())
    if threat:
        query = query.filter(RequestLog.threat_type == threat)
    if ip_filter:
        query = query.filter(RequestLog.ip_address.like(f"%{ip_filter}%"))
    if status == "blocked":
        query = query.filter_by(blocked=True)
    elif status == "allowed":
        query = query.filter_by(blocked=False)

    pagination = query.paginate(page=page, per_page=50, error_out=False)

    threat_types = (
        db.session.query(RequestLog.threat_type)
        .filter(RequestLog.threat_type.isnot(None))
        .distinct()
        .all()
    )
    threat_types = [t[0] for t in threat_types]

    return render_template(
        "dashboard/logs.html",
        logs=pagination.items,
        pagination=pagination,
        threat_types=threat_types,
        current_threat=threat,
        current_ip=ip_filter,
        current_status=status,
    )


# ── Analytics ───────────────────────────────────────────────────────────────

@dashboard_bp.route("/analytics")
@login_required
def analytics():
    # Threat breakdown
    threat_data = (
        db.session.query(RequestLog.threat_type, func.count(RequestLog.id).label("cnt"))
        .filter(RequestLog.threat_type.isnot(None))
        .group_by(RequestLog.threat_type)
        .order_by(func.count(RequestLog.id).desc())
        .all()
    )

    # Top attacking IPs
    top_ips = (
        db.session.query(RequestLog.ip_address, func.count(RequestLog.id).label("cnt"))
        .filter_by(blocked=True)
        .group_by(RequestLog.ip_address)
        .order_by(func.count(RequestLog.id).desc())
        .limit(10)
        .all()
    )

    # Method distribution
    method_data = (
        db.session.query(RequestLog.http_method, func.count(RequestLog.id).label("cnt"))
        .group_by(RequestLog.http_method)
        .all()
    )

    # Hourly traffic over last 24h
    hourly_data = []
    for i in range(23, -1, -1):
        hour_start = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0) - timedelta(hours=i)
        hour_end   = hour_start + timedelta(hours=1)
        total = (
            db.session.query(func.count(RequestLog.id))
            .filter(RequestLog.timestamp >= hour_start, RequestLog.timestamp < hour_end)
            .scalar() or 0
        )
        blocked = (
            db.session.query(func.count(RequestLog.id))
            .filter(RequestLog.timestamp >= hour_start, RequestLog.timestamp < hour_end, RequestLog.blocked == True)
            .scalar() or 0
        )
        hourly_data.append({
            "label":   hour_start.strftime("%H:%M"),
            "total":   total,
            "blocked": blocked,
        })

    return render_template(
        "dashboard/analytics.html",
        threat_data=[[r[0], r[1]] for r in threat_data],
        top_ips=[[r[0], r[1]] for r in top_ips],
        method_data=[[r[0], r[1]] for r in method_data],
        hourly_data=hourly_data,
    )


# ── Blocked Requests ────────────────────────────────────────────────────────

@dashboard_bp.route("/blocked")
@login_required
def blocked():
    page = request.args.get("page", 1, type=int)
    logs = (
        RequestLog.query
        .filter_by(blocked=True)
        .order_by(RequestLog.timestamp.desc())
        .paginate(page=page, per_page=50, error_out=False)
    )
    temp_blocked  = rate_limiter.get_blocked()
    blacklist     = IPBlacklist.query.order_by(IPBlacklist.added_at.desc()).all()
    return render_template(
        "dashboard/blocked.html",
        logs=logs.items,
        pagination=logs,
        temp_blocked=temp_blocked,
        blacklist=blacklist,
    )


# ── Settings ────────────────────────────────────────────────────────────────

@dashboard_bp.route("/settings", methods=["GET", "POST"])
@login_required
def settings():
    from flask import current_app
    message = None
    if request.method == "POST":
        action = request.form.get("action")

        if action == "add_blacklist":
            ip     = request.form.get("ip", "").strip()
            reason = request.form.get("reason", "").strip()
            if ip:
                existing = IPBlacklist.query.filter_by(ip_address=ip).first()
                if not existing:
                    db.session.add(IPBlacklist(ip_address=ip, reason=reason))
                    db.session.commit()
                    rate_limiter.blacklist_ip(ip)
                    message = f"IP {ip} added to blacklist."
                else:
                    message = f"IP {ip} is already blacklisted."

        elif action == "remove_blacklist":
            ip = request.form.get("ip", "").strip()
            entry = IPBlacklist.query.filter_by(ip_address=ip).first()
            if entry:
                db.session.delete(entry)
                db.session.commit()
                rate_limiter.remove_from_blacklist(ip)
                message = f"IP {ip} removed from blacklist."

        elif action == "unblock_ip":
            ip = request.form.get("ip", "").strip()
            rate_limiter.unblock_ip(ip)
            message = f"IP {ip} unblocked."

    blacklist = IPBlacklist.query.order_by(IPBlacklist.added_at.desc()).all()
    return render_template("dashboard/settings.html", blacklist=blacklist, message=message,
                           config=current_app.config)


# ── CSV Export ──────────────────────────────────────────────────────────────

@dashboard_bp.route("/export/logs.csv")
@login_required
def export_csv():
    logs = RequestLog.query.order_by(RequestLog.timestamp.desc()).limit(10000).all()

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["ID", "IP Address", "Timestamp", "Method", "Path",
                     "Query Params", "Payload", "Threat Type", "Blocked", "User Agent"])
    for log in logs:
        writer.writerow([
            log.id, log.ip_address, log.timestamp, log.http_method,
            log.url_path, log.query_params, log.payload,
            log.threat_type, log.blocked, log.user_agent,
        ])

    response = make_response(output.getvalue())
    response.headers["Content-Disposition"] = "attachment; filename=waf_logs.csv"
    response.headers["Content-Type"] = "text/csv"
    return response


# ── JSON API (for live refresh) ─────────────────────────────────────────────

@dashboard_bp.route("/api/stats")
@login_required
def api_stats():
    total     = db.session.query(func.count(RequestLog.id)).scalar() or 0
    blocked   = db.session.query(func.count(RequestLog.id)).filter_by(blocked=True).scalar() or 0
    recent    = RequestLog.query.order_by(RequestLog.timestamp.desc()).limit(5).all()
    return jsonify({
        "total_requests": total,
        "total_blocked":  blocked,
        "total_allowed":  total - blocked,
        "recent_logs":    [r.to_dict() for r in recent],
        "ip_counts":      rate_limiter.get_request_counts(),
    })
