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

### 1. Start the app

**With Docker:**
```bash
docker compose up --build -d
```
Then open http://localhost:8000 and log in (or register).

### 2. Create an account

- Go to http://localhost:8000/auth/register (or /auth/login if you already have an account).
- Alternatively, click **"Continue with Google"** to sign in with any Gmail account (an account is created automatically on first login).

### 3. Add a target (website you want to scan)

On the Dashboard / New Scan page:

1. Enter your website URL (e.g. `https://example.com`).
2. Check the authorization box (confirm you own or have permission to test the domain).
3. Click **Start Scan**.
4. VulnScope creates a target and generates a verification token. A verification panel appears with three tabs.

### 4. Verify ownership (required before scanning)

Choose one of three methods in the verification panel:

**A) File Upload**
- Click **"Need help? Show step-by-step instructions"** under the File Upload tab for a walkthrough.
- Copy the token, create a file named `{token}.txt` in your site's root folder (e.g. `public_html` or `www`), paste the token inside exactly (no extra spaces/newlines), save it, then click **Verify & Start Scan**.

**B) DNS TXT Record**
- Copy the token.
- Log into your domain registrar (GoDaddy, Namecheap, Cloudflare, etc.) → DNS Management / Zone Editor.
- Add a new record: Type `TXT`, Name/Host `_vulnscope` (or `_vulnscope.yourdomain.com`), Value/Content = the token.
- Save. DNS changes may take 5–30 minutes to propagate, then click **Verify & Start Scan**.

**C) HTML Meta Tag**
- Copy the meta tag shown (e.g. `<meta name="vulnscope-site-verification" content="...">`).
- Open your site's main page file (usually `index.html`).
- Paste the meta tag inside the `<head>` section, right below your `<title>` tag.
- Save, upload to your server, then click **Verify & Start Scan**.

Verification checks File → DNS → Meta Tag in order. Any one exact match verifies the target; scanning stays blocked until verification succeeds.

### 5. Start and view scans

Once verified:

1. Click **Verify & Start Scan** — the scan begins and results appear in 1–3 minutes.
2. The dashboard auto-refreshes when a running scan completes.
3. View findings on the Dashboard (stats, severity donut, recent scans) or in **Scan History**.
4. Click **Details →** on any scan for the full vulnerability list with CVSS scores, risk levels, and remediation code.

### 6. Export a report

From a scan's detail view or the Reports page:

- PDF: `/scans/{scan_id}/report?format=pdf`
- HTML: `/scans/{scan_id}/report?format=html`
- JSON: `/scans/{scan_id}/report?format=json`

### 7. CertWatch (SSL/TLS monitoring)

- Go to **CertWatch** in the sidebar.
- Add a domain (e.g. `example.com`) to monitor its certificate expiry, issuer, and days remaining.
- Use **Re-check** to check a domain's certificate on demand. CertWatch relies on an external API integration (bring-your-own API key).

### Admin Panel (admins only)

- Users with the `admin` role see **Admin Panel** in the sidebar.
- View all users, targets, scans, and system statistics; promote/demote users.

---

## API overview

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