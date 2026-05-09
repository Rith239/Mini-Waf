# MiniWAF — Render + Neon Deployment Guide

## What you're deploying

A Python + Flask Web Application Firewall with a dark admin dashboard.
- Detects SQL injection, XSS, command injection, path traversal, suspicious user agents
- In-memory rate limiter with configurable thresholds
- Persistent request logs stored in PostgreSQL (Neon)
- Admin dashboard at `/` (login required)

---

## Step 1 — Create a Neon PostgreSQL Database

1. Go to [https://neon.tech](https://neon.tech) and create a free account.
2. Create a new **Project** (e.g. `miniwaf`).
3. In your project dashboard, find the **Connection string** under "Connection Details".
   It will look like:
   ```
   postgresql://user:password@ep-xxx.us-east-2.aws.neon.tech/neondb?sslmode=require
   ```
4. Copy this string — you'll need it in Step 3.

---

## Step 2 — Push code to GitHub

1. Create a new GitHub repository (e.g. `miniwaf`).
2. Push the contents of this folder to the root of that repository:
   ```bash
   git init
   git add .
   git commit -m "Initial MiniWAF deploy"
   git branch -M main
   git remote add origin https://github.com/YOUR_USERNAME/miniwaf.git
   git push -u origin main
   ```
   > The files in this folder (`app.py`, `requirements.txt`, `Procfile`, etc.)
   > should be at the **root** of your repository, not inside a subfolder.

---

## Step 3 — Create a Render Web Service

1. Go to [https://render.com](https://render.com) and sign in.
2. Click **New → Web Service**.
3. Connect your GitHub account and select your `miniwaf` repository.
4. Configure the service:

   | Field | Value |
   |---|---|
   | **Name** | `miniwaf` (or any name you like) |
   | **Region** | Choose closest to you |
   | **Branch** | `main` |
   | **Root Directory** | *(leave blank — files are at repo root)* |
   | **Runtime** | `Python 3` |
   | **Build Command** | `pip install -r requirements.txt` |
   | **Start Command** | `gunicorn app:app --bind 0.0.0.0:$PORT` |
   | **Plan** | Free (or Starter for always-on) |

5. Click **Advanced** to add environment variables (see Step 4), then click **Create Web Service**.

---

## Step 4 — Set Environment Variables in Render

In the **Environment** section of your Render service, add these variables:

| Variable | Value | Required |
|---|---|---|
| `DATABASE_URL` | Your Neon connection string from Step 1 | **Yes** |
| `SECRET_KEY` | A long random string (e.g. `openssl rand -hex 32`) | **Yes** |
| `ADMIN_USERNAME` | Your chosen admin username | Yes (default: `admin`) |
| `ADMIN_PASSWORD` | A strong password | **Yes** |
| `RATE_LIMIT_THRESHOLD` | Max requests per IP per minute before block | No (default: `100`) |
| `RATE_LIMIT_BLOCK_DURATION` | Seconds to block offending IP | No (default: `300`) |
| `PORT` | Render sets this automatically — do NOT set it manually | — |

### Generate a strong SECRET_KEY (run this locally):
```bash
python -c "import secrets; print(secrets.token_hex(32))"
```

---

## Step 5 — Deploy

1. Click **Create Web Service** (or **Deploy** if already created).
2. Render will install dependencies and start Gunicorn.
3. On first boot, SQLAlchemy will automatically create the `request_logs` and
   `ip_blacklist` tables in your Neon database.
4. Your app will be live at `https://miniwaf.onrender.com` (or your custom name).

---

## Step 6 — Verify it works

Open your Render URL and:

1. Log in with your `ADMIN_USERNAME` / `ADMIN_PASSWORD`.
2. Navigate to **Settings → Test Endpoints** and click the test links.
3. Return to **Dashboard** — you should see blocked requests logged.
4. Check **Analytics** for charts.
5. Check **Threat Logs** for per-request detail.

---

## Neon SSL note

Neon requires SSL. The connection string already includes `?sslmode=require`.
SQLAlchemy + psycopg2 handle this automatically — no extra code needed.

---

## Updating the app

1. Push changes to GitHub.
2. Render auto-deploys on every push to `main` (if auto-deploy is enabled).
   Or click **Manual Deploy → Deploy latest commit** in the Render dashboard.

---

## File structure reference

```
.
├── app.py               Flask app factory + WAF middleware
├── config.py            Config from environment variables
├── requirements.txt     Python dependencies
├── Procfile             Gunicorn start command for Render
├── waf/
│   ├── rules.py         Regex detection patterns
│   ├── detector.py      Request inspection engine
│   ├── limiter.py       In-memory rate limiter
│   └── logger.py        DB logging helper
├── database/
│   └── models.py        SQLAlchemy models (RequestLog, IPBlacklist)
├── routes/
│   ├── auth.py          Login / logout routes
│   ├── dashboard.py     Admin dashboard routes + CSV export + JSON API
│   └── proxy.py         Test endpoints (/test/safe, /test/sqli, etc.)
├── templates/           Jinja2 HTML templates
└── static/              CSS + JS
```
