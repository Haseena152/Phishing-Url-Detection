# Phishing URL Detection Platform

A privacy-conscious Flask application for checking visible URL structure, understanding warning signs, and learning safer browsing habits. The application does **not** visit the submitted address. Its local rules return **Safe-looking**, **Suspicious**, or **High Risk** and explain their findings.

> **Important:** “Safe-looking” is not a guarantee. Rule-based checks can produce false positives and false negatives. Independently verify important links and do not enter credentials based only on this tool's result.

## Features

- Professional responsive home page, dashboard, navigation, dark/light themes, and security-awareness content.
- Local URL analysis using the existing Python detector. It checks HTTP/HTTPS, suspicious words, unusual length, `@`, IP-based hosts, domain hyphens, nested subdomains, and punycode labels.
- Three result categories only. No risk score or score progress bar is displayed.
- Plain-English explanations, recommended actions, copyable results, and downloadable PDF reports.
- QR image decoding in memory. PNG/JPG/WEBP uploads are validated and limited to 4 MB; decoded addresses are analyzed but never opened.
- Searchable, category/date-filterable SQLite history with pagination and individual/all-history deletion.
- Anonymous browser-scoped history. Records, reports, dashboard counts, and deletion are filtered by a random identity held in a signed HTTP-only session cookie.
- Optional VirusTotal lookup of an existing report. It is disabled without a server-side API key and requires explicit per-scan consent. It never requests a new VirusTotal scan.
- CSRF protection, security response headers, input validation, upload limits, rate limiting, parameterized SQL, safe error pages, and structured server logging.
- Public-deployment configuration using environment variables and Waitress, with documented persistent database and shared rate-limit storage requirements.

## Project layout

```text
Phishing_URL_Detection/
├── app.py
├── detector.py
├── history_db.py
├── serve.py
├── requirements.txt
├── .env.example
├── .gitignore
├── README.md
├── instance/                 # Local SQLite database; ignored by Git
├── templates/
│   ├── base.html
│   ├── home.html
│   ├── dashboard.html
│   ├── index.html
│   ├── qr_scanner.html
│   ├── history.html
│   ├── reports.html
│   ├── result.html
│   ├── threat_intelligence.html
│   ├── awareness.html
│   ├── about.html
│   ├── contact.html
│   ├── privacy.html
│   └── error.html
├── static/
│   ├── app.js
│   └── style.css
└── tests/
    ├── test_app.py
    └── test_detector.py
```

### Application architecture

- `app.py` defines the Flask routes, session identity, security headers, CSRF, rate limits, QR validation, report generation, and optional reputation lookups.
- `detector.py` validates URL text and applies the local heuristic rules. It makes no network requests.
- `history_db.py` owns SQLite schema initialization, legacy migration, sensitive-value redaction, per-browser queries, pagination, and deletion.
- `templates/` contains the responsive pages; `static/` contains local CSS and JavaScript. No third-party font or script service is required.
- `serve.py` starts the app using Waitress. The Flask development server is available only for local development.

## Windows setup and local run

Open the project folder in VS Code, then open **Terminal → New Terminal** and run:

```powershell
cd C:\Users\Haseena\Desktop\Phishing_URL_Detection
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
Copy-Item .env.example .env
python serve.py
```

Waitress listens on **http://127.0.0.1:5001/** by default. Stop the server with **Ctrl+C** in its terminal. If that port is occupied, check which process owns it before choosing another free port:

```powershell
$env:PORT = "5002"
python serve.py
```

Then open **http://127.0.0.1:5002/**. The `PORT` setting applies to `serve.py`. For this project, use Waitress rather than starting the Flask development server with `python app.py`.

Select `.venv` as the VS Code interpreter with **Ctrl+Shift+P → Python: Select Interpreter**. If PowerShell blocks activation, open a Command Prompt terminal and use `.venv\Scripts\activate.bat` instead.

When `FLASK_SECRET_KEY` is blank in local development, the app generates a stable random key in the ignored `instance/.flask_secret_key` file. Keep this file private; deleting or replacing it invalidates existing browser sessions.

## Pages and routes

| Page | Route | Purpose |
|---|---|---|
| Home | `/home` | Platform overview and URL scan shortcut |
| Dashboard | `/` or `/dashboard` | Private category counts, distribution, activity chart, recent scans |
| URL scanner | `/scanner` | Analyze typed URL text |
| QR scanner | `/qr-scanner` | Decode and analyze QR images |
| Scan history | `/history` | Search, category/date filters, pagination, details, deletion |
| Detailed result | `/scan/<id>` | Findings, recommendations, PDF and optional external lookup |
| PDF reports | `/reports` | List and download this browser's saved reports |
| Threat intelligence | `/threat-intelligence` | Explain optional VirusTotal configuration and consent |
| Security awareness | `/awareness` | Phishing examples and practical safety advice |
| About | `/about` | Method, limitations, and privacy model |
| Contact / feedback | `/contact` | Configured maintainer email, if supplied |
| Privacy policy | `/privacy` | Local data handling and external lookup information |
| Health | `/healthz` | Minimal readiness response for hosting checks |

## URL analysis

The scanner accepts HTTP(S) addresses and can add `https://` to a bare domain. It checks for:

- Missing HTTPS (HTTPS itself does not prove legitimacy).
- Suspicious words such as `login`, `verify`, `update`, `password`, and `account`.
- Unusually long addresses, `@` user-information syntax, and IP-address hosts.
- Multiple domain hyphens and deeply nested subdomains.
- Punycode domain labels, which can encode look-alike characters.

The detector returns a category and reasons. Some existing internal weighting remains part of its implementation, but **numerical scores/ranges are not displayed in the interface or PDF**. A URL may be legitimate despite a warning or malicious despite looking ordinary.

## Database and privacy

By default, SQLite is created at `instance/scan_history.sqlite3`. Set `DATABASE_PATH` to choose another file. Every new row has an `owner_id` associated with a random anonymous browser identity in a signed Flask session. History searches, dashboard metrics, details, PDFs, and deletion all require that identity. There are no accounts or password collection.

This privacy model is browser-scoped, not account-based: clearing browser cookies creates a new identity and the old history cannot be recovered from that browser. Scan rows are retained until the visitor deletes them or the deployment operator applies its own retention policy.

The `scans` table contains `id`, redacted `url`, `status`, JSON-encoded `reasons_json`, local-offset ISO `scanned_at`, and `owner_id`. Indexes support private history and date queries. The session cookie is HTTP-only, SameSite=Lax, and valid for 30 days; production also marks it Secure.

Before saving, the application removes URL user information and fragments and redacts query values whose key names resemble tokens, passwords, contact details, or other sensitive values. Other path/query text may remain. The submitted address is analyzed before this storage-only redaction; avoid scanning confidential links.

On an older database, migration adds an owner column and marks previous unowned rows as `legacy`. The public app hides those rows instead of assigning them to an arbitrary visitor. Back up the database before migration. The inspected project database was empty when this update began.

The application does not intentionally log submitted URL text or API keys. Hosting providers and reverse proxies may maintain their own access logs; review their retention settings and include them in the deployment's privacy notice.

## Optional VirusTotal lookup

The local scanner works without any API key. To enable VirusTotal existing-report lookups:

1. Obtain and use an API key according to VirusTotal's terms and usage limits.
2. Set `VIRUSTOTAL_API_KEY` as a server environment variable (never in HTML, JavaScript, or a committed file).
3. On a scan detail page, check the consent box and submit the lookup.

Only after that consent, the server sends the stored, potentially redacted URL and its API key in a server-side request to VirusTotal. It checks an **existing report only**; a missing report is not treated as safe and is not submitted for a new scan. Provider results may be incomplete or wrong. No VirusTotal request occurs when the key is absent or consent is not provided. Google Safe Browsing is not currently integrated.

## Tests

Install the requirements and run:

```powershell
python -m unittest discover -s tests -v
```

Tests cover all pages, three categories, URL validation and punycode, CSRF, private history isolation, legacy migration, date/search/category filtering, pagination, individual and bulk deletion, PDFs, QR decoding and upload validation, security headers, production-configuration checks, rate limiting, and consent-controlled VirusTotal behavior.

## Production deployment guide

Do not expose `python app.py`; it uses Flask's development server. `serve.py` uses Waitress, which works on Windows and Linux. A public deployment also requires HTTPS termination, a persistent private disk for SQLite, and shared Redis storage for rate limits.

### 1. Prepare persistent services

- Choose a host that supports a persistent volume. Mount it at a private path such as `/var/data`; ephemeral container filesystems can lose the SQLite database on restart or redeploy.
- Provision a private Redis service for rate-limit counters. Production mode deliberately rejects the development-only in-memory rate-limit backend.
- Configure a TLS/HTTPS endpoint through the host or a trusted reverse proxy. Do not expose the database file or Redis port publicly.

### 2. Configure server-side environment

Set these values in the hosting provider's secret/environment settings, not in source control:

```text
APP_ENV=production
FLASK_SECRET_KEY=<unique random secret, at least 32 characters>
DATABASE_PATH=/var/data/scan_history.sqlite3
TRUSTED_HOSTS=your-real-domain.example
RATELIMIT_STORAGE_URI=redis://<private-redis-host>:6379/0
PORT=<port supplied by the host, or 8080>
```

Generate a secret locally with:

```powershell
python -c "import secrets; print(secrets.token_hex(32))"
```

Optionally set `VIRUSTOTAL_API_KEY` and `CONTACT_EMAIL`. If the service is behind a reverse proxy, set `TRUSTED_PROXY_HOPS` only to the exact number of trusted proxy hops documented by the host. Incorrectly trusting forwarded headers can undermine IP-based rate limits and host/protocol checks. Set `TRUSTED_HOSTS` to the actual host names used for the site.

### 3. Install and start

On a Linux host:

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python serve.py
```

`serve.py` binds to `0.0.0.0` in production and reads the platform's `PORT`. Keep the process under the host's service manager, configure its health check to `GET /healthz`, and terminate TLS at the provider or trusted proxy. Ensure the SQLite path is on the persistent mounted volume and backups are encrypted and access-controlled.

### 4. Operations and backup

- Back up SQLite using the SQLite backup API or a database-aware snapshot; do not copy a live database file blindly if the host uses SQLite WAL mode.
- Test restoring a backup before relying on it.
- Keep secrets in the host's secret manager, rotate API keys when needed, and do not commit `.env`.
- Monitor application and reverse-proxy logs without recording full submitted URLs.
- Review rate limits for the service's expected traffic and keep Redis private.
- Publish the hosting provider's privacy/retention terms alongside this application's privacy page.
- Run the full tests after configuration or dependency changes.

## Security notes and limitations

- Submitted URLs are never automatically visited or fetched by local analysis.
- QR images are validated, limited in size/dimensions, decoded in memory, and not retained.
- CSRF tokens protect state-changing forms. SQL values use parameter binding.
- Response headers include a Content Security Policy, frame protection, MIME-sniffing protection, a restrictive permissions policy, and a referrer policy. Production adds secure cookies and HSTS.
- Rate limits are applied to general requests and more strictly to URL scans, QR uploads, and external lookups. Production requires shared Redis rate-limit storage.
- The app has no user accounts. Private history is tied to a browser cookie; cookie loss means history loss. Session-cookie security depends on a strong secret and HTTPS in production.
- SQLite is suitable for a small educational deployment, not a high-volume multi-writer service. Consider a managed database if usage grows.
- Rule-based checks cannot assess page content, DNS, certificates, or complete reputation. External services can have their own blind spots and privacy implications.

## Future improvements

- Add optional account-based history if recovery or multi-device access is needed, with a privacy-reviewed authentication design.
- Add a managed database and retention/backup automation for larger deployments.
- Consider another reputation provider only after documenting data disclosure, consent, API terms, and failure behavior.
- Measure detector precision and recall on a carefully labeled dataset before making stronger claims.
- Add accessibility and visual regression checks for supported browsers.

## College viva: short explanation

“This Flask platform analyzes URL text locally with clear rules and shows Safe-looking, Suspicious, or High Risk with explanations. It never opens the submitted site. SQLite stores minimized scan history scoped to an anonymous browser session, while CSRF, upload limits, rate limiting, and response headers improve security. QR images can be decoded locally, reports are generated as PDFs, and VirusTotal is optional only with explicit consent. The tool is educational: its rules can be wrong and a Safe-looking result is never a guarantee.”
