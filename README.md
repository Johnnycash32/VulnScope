# VulnScope

VulnScope is a web-based vulnerability assessment platform (academic capstone).
It implements auth, target ownership verification, ZAP-based vulnerability
scanning (Celery + Redis), CVE/CVSS enrichment, PDF/HTML/JSON reporting, a
server-rendered Jinja2 dashboard, CertWatch SSL/TLS certificate monitoring,
scheduled/recurring scans, scan comparison/diff, admin features, and Google
OAuth 2.0 login.

> **Superpower update:** VulnScope now ships with **CertWatch**, an SSL/TLS
> certificate monitoring integration that watches domains for expiry and issues
> alerts via an external CertWatch API (BYOK) — giving the platform proactive
> certificate intelligence alongside vulnerability scanning.

## Tech stack

- Python 3.11+
- FastAPI + Pydantic v2
- SQLAlchemy 2.0 (typed declarative) + Alembic migrations
- SQLite by default; PostgreSQL via `DATABASE_URL`
- Auth: OAuth2 password flow + JWT (python-jose) + bcrypt (passlib)
- Background tasks: Celery + Redis
- Scanning: OWASP ZAP (Docker sidecar, REST API)
- Server-rendered UI: Jinja2 templates + Chart.js, vanilla JS/CSS
- Reporting: WeasyPrint (PDF), HTML, JSON exports
- Ownership verification: token file, DNS TXT (`_vulnscope.<host>`), or HTML meta tag
- Scheduled scans: APScheduler
- Config via pydantic-settings reading `.env`
- Docker + docker-compose (api, db, redis, zap, celery_worker)
- Tests: pytest; Lint: Ruff

## Project layout

```
app/
  main.py                 FastAPI app factory + HTML + API routes + /health
  core/config.py          pydantic-settings config (env/.env)
  core/security.py        password hashing + JWT create/decode
  db/base.py              SQLAlchemy DeclarativeBase
  db/session.py           engine + session factory + get_db dependency
  models/user.py          User ORM model
  models/target.py        Target ORM model
  models/scan.py          Scan + Vulnerability ORM models
  models/certwatch.py     CertWatch SSL/TLS watch ORM model
  schemas/user.py         User Pydantic schemas
  schemas/target.py       Target Pydantic schemas
  schemas/auth.py         Auth Pydantic schemas
  schemas/scan.py         Scan + Vulnerability Pydantic schemas
  schemas/certwatch.py    CertWatch Pydantic schemas
  api/deps.py             get_current_user / get_current_admin
  api/routes/auth.py      /auth/register, /auth/login, Google OAuth
  api/routes/users.py     /users/me
  api/routes/targets.py   /targets CRUD + verify
  api/routes/scans.py     /scans/{target_id} (start), /scans/{scan_id} (result)
  api/routes/certwatch.py /certwatch/ CRUD + re-check (SSL/TLS monitoring)
  api/routes/scheduled_scans.py /scheduled-scans/ cron-based recurring scans
  api/routes/admin.py     /admin user management, global listing, system stats
  api/routes/reports.py   PDF/HTML/JSON scan report exports
  services/ownership.py   SSRF guard + ownership verification
  services/zap_client.py  OWASP ZAP REST API wrapper
  services/certwatch.py   SSL/TLS certificate check (issuer, expiry, grade)
  services/tasks.py       Celery task run_zap_scan
  worker.py               Celery app configuration
  templates/              Jinja2 HTML templates (login, register, dashboard,
                          certwatch, report, developers, settings, admin, …)
  static/                 CSS, JS, background images, globe hero, animated logo
alembic/                  migrations (initial + scans/vulnerabilities/cert_watches)
tests/                    pytest suite
worker.py
Dockerfile
docker-compose.yml
pyproject.toml
.env.example
vulnscope_database_backup.sql
```

## Configuration

Copy `.env.example` to `.env` and adjust. All settings are read from the
environment (or `.env`) via `pydantic-settings`.

| Variable                     | Default                    | Notes                                                        |
| ---------------------------- | -------------------------- | ------------------------------------------------------------ |
| `DATABASE_URL`               | `sqlite:///./vulnscope.db` | SQLAlchemy URL. Postgres example in `.env.example`.          |
| `JWT_SECRET`                 | _(empty)_                  | Required in production. Empty in dev => ephemeral secret.    |
| `JWT_ALGORITHM`              | `HS256`                    | JWT signing algorithm.                                        |
| `ACCESS_TOKEN_EXPIRE_MINUTES`| `30`                       | Access token lifetime.                                        |
| `ENVIRONMENT`                | `development`              | `production` enforces `JWT_SECRET`.                          |
| `CORS_ORIGINS`               | `[]`                       | JSON array of origins. Empty = no cross-origin (safe default).|
| `REDIS_URL`                  | `redis://redis:6379/0`     | Celery broker + result backend.                               |
| `ZAP_API_URL`                | `http://zap:8080`          | OWASP ZAP sidecar API endpoint.                               |
| `ZAP_API_KEY`                | _(empty)_                  | ZAP API key, only if ZAP auth is enabled.                     |
| `GOOGLE_CLIENT_ID`           | _(empty)_                  | Google OAuth 2.0 client ID for "Continue with Google".        |
| `GOOGLE_CLIENT_SECRET`       | _(empty)_                  | Google OAuth 2.0 client secret.                               |
| `GOOGLE_REDIRECT_URI`         | `http://localhost:8000/auth/google/callback` | OAuth callback URL registered with Google. |

> `CORS_ORIGINS` is a JSON array, e.g. `["http://localhost:3000"]`.

## Setup

### Windows (PowerShell)

```powershell
# From the vulnscope/ directory
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"

copy .env.example .env

# Create tables via migrations
alembic upgrade head

# Run the API
uvicorn app.main:app --reload
```

Then open http://127.0.0.1:8000/docs

> If you use [uv](https://github.com/astral-sh/uv): `uv venv` then
> `uv pip install -e ".[dev]"`.

### Linux / macOS

```bash
# From the vulnscope/ directory
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

cp .env.example .env

alembic upgrade head

uvicorn app.main:app --reload
```

Then open http://127.0.0.1:8000/docs

### Docker (Windows and Linux)

```bash
# From the vulnscope/ directory
docker compose up --build
```

The stack starts 5 services: `db` (Postgres), `redis`, `zap` (OWASP ZAP),
`api` (FastAPI), and `celery_worker`.

- API: http://localhost:8000/docs
- Health: http://localhost:8000/health -> `{"status":"ok"}`
- ZAP: http://localhost:8080 (ZAP UI/API)
- Postgres data is persisted in the `pgdata` volume.

The API container runs `alembic upgrade head` before starting uvicorn, so the
schema is created automatically against Postgres.

### Start the app (Docker Compose)

```bash
# From the project root (the folder containing docker-compose.yml)
docker compose up --build -d
```

This builds and starts all services in the background: `db` (Postgres),
`redis`, `zap` (OWASP ZAP), `api` (FastAPI), and `celery_worker`.

- API: http://localhost:8000
- Login: http://localhost:8000/auth/login
- API docs: http://localhost:8000/docs
- Health: http://localhost:8000/health -> `{"status":"ok"}`

Stop the stack with `docker compose down`.

### Restore the database from backup

A full database dump is included at the project root as
`vulnscope_database_backup.sql` (all tables + data). To restore it into the
Postgres container:

```bash
# 1. Start the database (and redis) first
docker compose up -d db redis

# 2. Restore the dump into the vulnscope database
docker exec -i vulnscope-db-1 psql -U vulnscope -d vulnscope < vulnscope_database_backup.sql

# 3. Bring up the rest of the stack
docker compose up -d
```

The dump contains all tables (`users`, `targets`, `scans`, `vulnerabilities`,
`cert_watches`, `scheduled_scans`, plus `alembic_version`) and their current
data. Restoring is optional — the schema is also auto-created by
`alembic upgrade head` on first start if you prefer a clean database.

## Running tests

```bash
# From the vulnscope/ directory
pytest
```

Tests use a temporary SQLite database and FastAPI's `TestClient`; no external
services are required. Outbound HTTP in verification tests is mocked.

## Linting

```bash
ruff check .
```

## How to use the app

### What you'll need before you start

- Docker + Docker Compose installed and running, OR Python 3.11+ with `uvicorn` installed.
- A website you own (or have explicit written permission to test). VulnScope will not let you scan a domain until you prove ownership.
- About 5–10 minutes for setup and your first verification.

---

### Step 0 — Start the app

**Option A: Docker Compose (recommended)**

```bash
# From the project root (the folder containing docker-compose.yml)
docker compose up --build -d
```

This starts 5 services: `db` (Postgres), `redis`, `zap` (OWASP ZAP), `api` (FastAPI), and `celery_worker`. Wait for all containers to report `healthy`.

**Option B: Local (no Docker)**

```bash
python -m venv .venv
.\.venv\Scripts\Activate.ps1          # Windows
# source .venv/bin/activate           # Linux/macOS

pip install -e ".[dev]"
cp .env.example .env
alembic upgrade head
uvicorn app.main:app --reload
```

Open http://localhost:8000 in your browser. The login page is at http://localhost:8000/auth/login.

---

### Step 1 — Create an account

1. Go to http://localhost:8000/auth/register.
2. Enter a username, email, and password (minimum 8 characters), then click **Register**.
3. You're logged in and taken to the Dashboard.

**Alternative: Sign in with Google**
- On the login or register page, click **"Continue with Google"**.
- Sign in with any Gmail account. VulnScope creates an account for you automatically on first login and redirects you to the Dashboard.

---

### Step 2 — Add a target (the website you want to scan)

On the Dashboard:

1. In the **"Add website URL"** field, type your target domain, e.g. `https://example.com` or `https://testphp.vulnweb.com`.
2. Check the box: **"I confirm I have authorization to scan this domain."** (Required — VulnScope will not proceed without it.)
3. Click **Start Scan →**.

VulnScope creates a `Target` record and generates a one-time verification token. A **verification panel** appears below the form with three tabs: **File Upload**, **DNS TXT**, and **HTML Meta Tag**.

---

### Step 3 — Verify ownership (required before scanning)

VulnScope blocks all scanning until you prove you own (or control) the target. Choose any one of the three methods below. Each tab shows your token in a copyable box with a **Copy** button.

#### Method A — File Upload (recommended for beginners)

1. Copy the token from the File Upload tab.
2. Log into your website's hosting control panel (cPanel, Plesk, FTP, etc.).
3. Open your site's **root folder** — usually named `public_html`, `www`, or `httpdocs`.
4. Create a new plain-text file named exactly: `{token}.txt` (replace `{token}` with your actual token).
5. Paste the token inside the file — the **entire body must be exactly the token**, no extra spaces or newlines.
6. Save the file and make sure it's publicly reachable at `https://yourdomain.com/{token}.txt`.
7. Click **Verify & Start Scan**.

> Need help? Click "Need help? Show step-by-step instructions" under the File Upload tab for a numbered walkthrough.

#### Method B — DNS TXT Record (use if you can't upload files)

1. Copy the token from the DNS TXT tab.
2. Log into your domain registrar or DNS host (GoDaddy, Namecheap, Cloudflare, etc.).
3. Open **DNS Management** or **DNS Zone Editor**.
4. Add a new record:
   - **Type:** `TXT`
   - **Name/Host:** `_vulnscope` (or `_vulnscope.yourdomain.com`)
   - **Value/Content:** paste the token
   - **TTL:** leave default (e.g. 3600)
5. Save the record. DNS changes may take **5–30 minutes** to propagate worldwide.
8. Click **Verify & Start Scan**. If it fails immediately, wait a few minutes and try again.

#### Method C — HTML Meta Tag (use if you edit site code)

1. Copy the meta tag from the HTML Meta tab (it looks like `<meta name="vulnscope-site-verification" content="...">`).
2. Open your website's homepage file (usually `index.html`).
3. Find the `<head>` section near the top of the file.
4. Paste the meta tag inside `<head>`, right below your `<title>` tag.
5. Save the file and upload it to your server (overwrite the live `index.html`).
6. Click **Verify & Start Scan**.

#### After verification

- VulnScope checks **File → DNS → Meta Tag** in order. Any one exact match verifies the target.
- If all three fail, the API returns **HTTP 400** with the message: *"Verification failed. We could not find the token via File, DNS, or Meta Tag."*
- Once verified, the token panel disappears and the scan starts automatically. Results appear in 1–3 minutes; the dashboard auto-refreshes when the scan completes.

---

### Step 4 — View scan results

**Dashboard cards** (top of the page):
- **Total Scans** — number of scans you've run.
- **Issues Found** — total vulnerabilities across all your scans.
- **Sites Secure %** — percentage of scanned targets with no findings.

**Severity breakdown:**
- Critical / High / Medium / Low / Info counts with color-coded dots.

**Vulnerability donut chart** — visual split of findings by severity.

**Recent Scans widget** — last few scans with status (✓ completed, ! failed, … running).

**Scan History** page — full list of all your scans with target, status, date, and a **Details →** link.

**Scan Details** page — for each vulnerability you'll see:
- Name and CVE ID (if matched)
- CVSS score and severity
- Affected target URL
- Recommended fix (remediation code where available)

---

### Step 5 — Export a report

From a scan's **Details** page or the **Reports** page, download:

| Format | URL pattern |
|--------|-------------|
| PDF | `/scans/{scan_id}/report?format=pdf` |
| HTML | `/scans/{scan_id}/report?format=html` |
| JSON | `/scans/{scan_id}/report?format=json` |

PDF reports include risk summaries, CVE links, evidence, and remediation code — useful for sharing with stakeholders.

---

### Step 6 — CertWatch (SSL/TLS certificate monitoring)

CertWatch watches your domains for certificate expiry **before** an outage happens — independent of vulnerability scanning.

1. Click **CertWatch** in the sidebar.
2. Click **Add Domain**, enter a domain (e.g. `example.com`), and submit.
3. The table shows: Domain, Issuer, Expiry Date, Days Left, and Status.
4. Click **Refresh All** or the per-domain **Re-check** button to check certificates on demand.

> CertWatch relies on an external API integration (bring-your-own API key). If you haven't configured one, adding a domain still records it for tracking.

---

### Step 7 — Admin Panel (admins only)

If your account has the `admin` role, you'll see **Admin Panel** in the sidebar:

- **Users** table — all registered users, their roles, target count, and scan count.
- **System statistics** — total scans, total issues, sites secure %, etc.
- You can **promote or demote** users to admin.

To become an admin, an existing admin must update your `role` in the database, or you can run the provided seed script:

```bash
docker exec vulnscope-api-1 python seed_demo.py
```
(This promotes `johneludini@gmail.com` to admin and sets the password to `password123`.)

---

### Common scenarios & troubleshooting

| Problem | Likely cause | Fix |
|---------|-------------|-----|
| "Target not verified" (403) when starting a scan | You skipped Step 3 | Complete one of the three verification methods first. |
| Verification fails for all 3 methods | Token file/TXT/meta tag doesn't exactly match | Double-check there are no trailing spaces/newlines; ensure the file is reachable over HTTPS; wait for DNS propagation (5–30 min). |
| Scan stays "running" for a long time | ZAP active scan is crawling | Large sites take longer. Results appear when the scan completes; the dashboard auto-refreshes. |
| "Scan failed" with an error message | ZAP couldn't reach the target | Confirm the URL is publicly reachable from the internet (not localhost/private IPs — the SSRF guard blocks those). |
| Login page loops back to login | Invalid credentials or missing JWT_SECRET | Check your email/password; in production set `JWT_SECRET` in `.env`. |
| CertWatch shows no data | No domains added yet | Add a domain on the CertWatch page, then click Re-check. |

### Security reminders

- **Only scan domains you own or have explicit permission to test.** VulnScope enforces ownership verification for exactly this reason.
- Outbound verification fetches are protected by an SSRF guard — private/loopback/reserved IP addresses are rejected before any request is made.
- Passwords are hashed with bcrypt; JWTs expire after 30 minutes by default. Set `JWT_SECRET` in production.

---


| Method | Path                    | Auth | Description                                        |
| ------ | ----------------------- | ---- | -------------------------------------------------- |
| GET    | `/`                     | no   | Redirect to dashboard or login                     |
| GET    | `/health`               | no   | Liveness probe -> `{"status":"ok"}`                |
| POST   | `/auth/register`        | no   | Create a user, returns a JWT                        |
| POST   | `/auth/login`           | no   | OAuth2 password form, returns a JWT                 |
| GET    | `/auth/google`          | no   | Redirect to Google OAuth login                      |
| GET    | `/auth/google/callback` | no   | Google OAuth callback (find-or-create user, set JWT) |
| GET    | `/users/me`             | yes  | Current user                                        |
| POST   | `/targets`              | yes  | Create a target, returns token + verification info  |
| POST   | `/targets/{id}/verify`  | yes  | Run ownership verification                          |
| GET    | `/targets`              | yes  | List the current user's targets                     |
| POST   | `/scans/{target_id}`    | yes  | Start a ZAP scan for a verified target              |
| GET    | `/scans/{scan_id}`      | yes  | Get scan status and findings                        |
| GET    | `/certwatch`            | yes  | List monitored domains and certificate status       |
| POST   | `/certwatch`            | yes  | Add a domain to CertWatch monitoring                |
| DELETE | `/certwatch/{id}`       | yes  | Remove a domain from monitoring                     |
| POST   | `/certwatch/{id}/check` | yes  | Re-check a domain's certificate now                 |
| GET    | `/scheduled-scans`      | yes  | List scheduled/recurring scans                      |
| POST   | `/scheduled-scans`      | yes  | Create a recurring scan schedule for a verified target |
| GET    | `/admin/users`          | admin| List all users                                      |
| GET    | `/admin/stats`          | admin| System statistics                                   |
| GET    | `/scans/{scan_id}/report`| yes | Export scan report (PDF/HTML/JSON)                  |
| GET    | `/scans/{scan_id}/compare` | yes | Compare findings with a baseline scan              |

## Ownership verification

- **File upload**: the platform fetches `https://<host>/<token>.txt` (then tries
  HTTP if needed). Verification succeeds only for HTTP 200 with a response body
  exactly matching the token, with no extra whitespace.
- **DNS TXT**: performs a DNS lookup for `_vulnscope.<host>` using `dnspython`;
  verification succeeds only when a TXT record exactly matches the token.
- **HTML meta tag**: fetches the HTTPS homepage and parses its `<head>` for
  the tag `<meta name="vulnscope-site-verification" content="<token>">`.

The dashboard presents these methods in tabs, with a copyable token and
method-specific instructions. The Verify & Start Scan button calls
`POST /targets/{id}/verify`, which checks file, DNS, and then the meta tag. Any
one exact match verifies the target; if all checks fail, the API returns HTTP
400 with a combined failure message. Scanning remains blocked until
verification succeeds.

### SSRF protection

All outbound HTTP fetches go through `app/services/ownership.py`, which rejects
non-`http(s)` schemes and any host that resolves to private, loopback,
link-local, reserved, multicast, or otherwise non-public IP addresses before
fetching. Redirect targets are checked by the same guard before following them.

> Residual risk: DNS rebinding between address validation and the HTTP
> connection. The guard validates each URL, including every redirect target,
> before the request.

## Scanning

Scanning is orchestrated by Celery and performed by the OWASP ZAP sidecar:

1. `POST /scans/{target_id}` creates a `Scan` record (status `pending`) and
   enqueues the Celery task `run_zap_scan(scan_id, target.url)`. The target
   must pass ownership verification first; unverified targets are rejected.
2. The Celery worker (`celery_worker` service) runs the task:
   - sets the scan to `running`,
   - runs a ZAP spider (crawl) on the target URL and waits for completion,
   - runs a ZAP active scan and waits for completion,
   - fetches the alerts and persists each as a `Vulnerability` linked to the scan,
   - marks the scan `completed` (or `failed` on error).
3. `GET /scans/{scan_id}` returns the scan status and any vulnerabilities found.

All ZAP API calls are isolated in `app/services/zap_client.py`; the task logic
lives in `app/services/tasks.py`. ZAP runs in daemon mode
(`zap.sh -daemon -host 0.0.0.0 -port 8080 ...`) and is reachable at
`http://zap:8080` from the API and worker containers.

Active recurring schedules are restored when the API starts. Schedules for
unverified targets are paused and require verification before they can run.

## Security notes

- Passwords are hashed with bcrypt; minimum length 8 enforced at the schema layer.
- JWTs are HS256 with a 30-minute expiry by default.
- No secrets are stored in source. `JWT_SECRET` must be provided via the
  environment in production; the app refuses to start without it.
- CORS is closed by default (no wildcard).
- All `/targets` routes require authentication, and users can only access their
  own targets.

## What IS built (this phase)

- **Auth** — OAuth2 password flow + JWT, bcrypt password hashing, "Continue with Google" OAuth 2.0 login
- **Target ownership verification** — token file, DNS TXT (`_vulnscope.<host>`), and homepage HTML meta tag methods, with SSRF checks on requests and redirects
- **Vulnerability scanning** — OWASP ZAP sidecar orchestrated by Celery + Redis; spider + active scan; findings persisted as Vulnerability records
- **CVE / CVSS / vulnerability data** — Best-effort keyword searches against NVD for CVSS vectors, CWE IDs, vendor advisories, exploit-reference tags, and published/modified dates. ZAP alert names are not product/version identifiers, so returned CVEs are candidates rather than confirmed matches; CISA KEV is not queried.
- **Reporting** — PDF (WeasyPrint), HTML, and JSON exports with risk summaries, CVE links, evidence, remediation code
- **Dashboard** — Server-rendered Jinja2 UI with real-time stats, 7-day trend sparklines, vulnerability donut chart, recent scans, and severity breakdown
- **Ownership verification** — Dashboard tabs for file, DNS TXT, and HTML meta tag proofs; verification succeeds if any method matches the generated token
- **Admin features** — User management, global scan/target listing, system statistics, role promotion
- **Scheduled/recurring scans** — Cron-based schedules with APScheduler, pause/resume, next-run tracking, startup restoration, and verified-target enforcement
- **Scan comparison/diff** — Compare two scans for the same target: added/removed/changed vulnerabilities with risk/CVSS delta
- **CertWatch (SSL/TLS monitoring)** — Monitor domains for certificate expiry, issuer, days remaining, and SSL grade via an external CertWatch API integration (bring-your-own API key); add/remove watches and re-check on demand
- **Google OAuth 2.0 login** — "Continue with Google" button on login/register; users can sign in with any Gmail account. Creates accounts automatically on first login.
- **Web UI** — Server-rendered login, register, dashboard, CertWatch, reports, settings, developers, and admin pages with animated transparent logo, password visibility toggle, and a full-screen background image slideshow (7 landscape + 7 portrait images, orientation-aware, 8s crossfade)

## What's NOT built yet

The following are **intentionally not implemented** and are planned for future phases:

- **Notifications** — email/Slack/webhook alerts for scan completion or critical findings