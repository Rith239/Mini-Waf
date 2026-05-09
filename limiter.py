"""
In-memory rate limiter and IP block list.
Uses a sliding window counter per IP address.
"""

import time
import threading
from collections import defaultdict, deque

# Thread-safe lock
_lock = threading.Lock()

# Sliding window: ip -> deque of timestamps
_request_windows: dict[str, deque] = defaultdict(deque)

# Blocked IPs: ip -> unblock_timestamp
_blocked_ips: dict[str, float] = {}

# Manual blacklist: set of IPs
_blacklist: set[str] = set()

WINDOW_SECONDS = 60  # rolling window length


def is_blocked(ip: str) -> bool:
    """Return True if the IP is currently rate-limited or blacklisted."""
    with _lock:
        if ip in _blacklist:
            return True
        if ip in _blocked_ips:
            if time.time() < _blocked_ips[ip]:
                return True
            else:
                del _blocked_ips[ip]
        return False


def record_request(ip: str, threshold: int, block_duration: int) -> bool:
    """
    Record an incoming request for this IP.
    Returns True if the request should be BLOCKED due to rate limiting.
    """
    now = time.time()
    with _lock:
        window = _request_windows[ip]
        # Remove timestamps outside the rolling window
        cutoff = now - WINDOW_SECONDS
        while window and window[0] < cutoff:
            window.popleft()
        window.append(now)

        if len(window) > threshold:
            _blocked_ips[ip] = now + block_duration
            return True
    return False


def blacklist_ip(ip: str) -> None:
    """Permanently blacklist an IP."""
    with _lock:
        _blacklist.add(ip)


def remove_from_blacklist(ip: str) -> None:
    """Remove IP from the permanent blacklist."""
    with _lock:
        _blacklist.discard(ip)


def unblock_ip(ip: str) -> None:
    """Remove IP from the temporary block list."""
    with _lock:
        _blocked_ips.pop(ip, None)


def get_blacklist() -> list[str]:
    with _lock:
        return list(_blacklist)


def get_blocked() -> list[dict]:
    """Return list of temporarily blocked IPs with remaining time."""
    now = time.time()
    result = []
    with _lock:
        for ip, unblock_at in list(_blocked_ips.items()):
            remaining = unblock_at - now
            if remaining > 0:
                result.append({"ip": ip, "remaining_seconds": int(remaining)})
            else:
                del _blocked_ips[ip]
    return result


def get_request_counts() -> dict[str, int]:
    """Return current request count per IP within the rolling window."""
    now = time.time()
    cutoff = now - WINDOW_SECONDS
    counts = {}
    with _lock:
        for ip, window in _request_windows.items():
            # Count only within window (do not mutate here to keep it read-only safe)
            count = sum(1 for t in window if t > cutoff)
            if count > 0:
                counts[ip] = count
    return counts
