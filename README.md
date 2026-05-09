# MiniWAF — Mini Web Application Firewall

A lightweight Web Application Firewall built with Python + Flask. Inspects HTTP requests for malicious payloads, rate-limits abusive IPs, logs all traffic, and displays a live cybersecurity dashboard.

## Features

- **Threat Detection** — SQL injection, XSS, command injection, path traversal, suspicious user agents
- **Rate Limiting** — Per-IP sliding window with configurable threshold and auto-block
- **IP Blacklist** — Permanent blacklist stored in the database, synced to in-memory on startup
- **Admin Dashboard** — Dark cybersecurity UI with live counters, charts, and log tables
- **Log Export** — Download all logs as CSV
- **Test Endpoints** — Built-in routes to verify WAF detection is working

## Quick Start (Local)

```bash
cd waf
pip install -r requirements.txt
cp .env.example .env   # edit as needed
python app.py
```

Visit http://localhost:8000 and log in with `admin` / `admin123`.

## Environment Variables

| Variable | Default | Description |
|---|---|---|
| `SECRET_KEY` | `dev-secret-...` | Flask session secret |
| `DATABASE_URL` | `sqlite:///waf.db` | Database URL (PostgreSQL or SQLite) |
| `ADMIN_USERNAME` | `admin` | Dashboard login username |
| `ADMIN_PASSWORD` | `admin123` | Dashboard login password |
| `RATE_LIMIT_THRESHOLD` | `100` | Max requests per IP per minute |
| `RATE_LIMIT_BLOCK_DURATION` | `300` | Seconds to block after threshold |
| `PORT` | `8000` | HTTP port |

## Deployment (Render)

1. Push this repo to GitHub.
2. Create a new **Web Service** on Render, pointing to the `waf/` directory.
3. Set **Build Command**: `pip install -r requirements.txt`
4. Set **Start Command**: `gunicorn app:app --bind 0.0.0.0:$PORT`
5. Add environment variables (at minimum `SECRET_KEY` and `DATABASE_URL`).

## Project Structure

```
waf/
├── app.py              # Flask app factory + WAF middleware
├── config.py           # Configuration from env
├── requirements.txt
├── Procfile            # Gunicorn for Render
├── waf/
│   ├── detector.py     # Request inspection logic
│   ├── rules.py        # Regex detection patterns
│   ├── logger.py       # Database logging
│   └── limiter.py      # In-memory rate limiter
├── database/
│   └── models.py       # SQLAlchemy models
├── routes/
│   ├── auth.py         # Login / logout
│   ├── dashboard.py    # Dashboard pages + CSV export
│   └── proxy.py        # Sample test endpoints
├── templates/          # Jinja2 HTML templates
└── static/             # CSS + JS
```

## Test Endpoints

| URL | Tests |
|---|---|
| `/test/safe` | Normal request — should be allowed |
| `/test/sqli?id=1' OR 1=1--` | SQL injection |
| `/test/xss?q=<script>alert(1)</script>` | XSS |
| `/test/cmd?cmd=;ls -la` | Command injection |
| `/test/sqli?path=../../etc/passwd` | Path traversal |
