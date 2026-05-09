"""
Database models for the WAF.
"""

from datetime import datetime, timezone
from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()


class RequestLog(db.Model):
    """Stores every request inspected by the WAF."""
    __tablename__ = "request_logs"

    id          = db.Column(db.Integer, primary_key=True)
    ip_address  = db.Column(db.String(45), nullable=False, index=True)
    timestamp   = db.Column(db.DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), index=True)
    http_method = db.Column(db.String(10), nullable=False)
    url_path    = db.Column(db.String(500), nullable=False)
    query_params = db.Column(db.String(500))
    payload     = db.Column(db.String(500))
    threat_type = db.Column(db.String(50), index=True)
    blocked     = db.Column(db.Boolean, default=False, nullable=False, index=True)
    user_agent  = db.Column(db.String(300))

    def to_dict(self):
        return {
            "id":           self.id,
            "ip_address":   self.ip_address,
            "timestamp":    self.timestamp.isoformat() if self.timestamp else None,
            "http_method":  self.http_method,
            "url_path":     self.url_path,
            "query_params": self.query_params,
            "payload":      self.payload,
            "threat_type":  self.threat_type,
            "blocked":      self.blocked,
            "user_agent":   self.user_agent,
        }


class IPBlacklist(db.Model):
    """Permanently blacklisted IPs."""
    __tablename__ = "ip_blacklist"

    id         = db.Column(db.Integer, primary_key=True)
    ip_address = db.Column(db.String(45), unique=True, nullable=False, index=True)
    reason     = db.Column(db.String(200))
    added_at   = db.Column(db.DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

    def to_dict(self):
        return {
            "id":         self.id,
            "ip_address": self.ip_address,
            "reason":     self.reason,
            "added_at":   self.added_at.isoformat() if self.added_at else None,
        }
