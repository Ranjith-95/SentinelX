# SentinelX X — Local Web & API Security Assessment Platform

A portfolio-grade educational project with a polished dashboard, loopback-only passive web checks, OpenAPI metadata review, scan history, heuristic risk triage, and JSON/PDF reports.

> **Honest scope:** This release is a passive assessment platform, not a full exploitation framework. It does not perform SQL injection/XSS payload attacks, authenticated IDOR/BOLA testing, AI inference, or automatic OWASP ZAP execution. Those are future research modules.

## Requirements
- Python 3.10+
- Windows, Linux, or macOS

## Windows quick start
```powershell
cd SentinelX_X
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
uvicorn backend.main:app --host 127.0.0.1 --port 8000
```
Open **http://127.0.0.1:8000**. API docs: **http://127.0.0.1:8000/docs**.

If PowerShell blocks activation, run `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass`, then activate again.

## Linux / macOS
```bash
cd SentinelX_X
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

## Local lab example
Run a local web app you own, then assess `http://127.0.0.1:PORT`. For a deliberately vulnerable training app, use the official OWASP Juice Shop Docker instructions and bind its port to `127.0.0.1` only. Never expose the lab port publicly.

## Tests
```bash
pytest -q
```

## GitHub
```bash
git init
git add .
git commit -m "Initial SentinelX X release"
git branch -M main
git remote add origin YOUR_REPOSITORY_URL
git push -u origin main
```

## Current capabilities
- Strict loopback target validation
- Bounded same-origin page crawl (maximum 12 pages)
- HTTP security-header and cookie-attribute review
- Common OpenAPI/Swagger document discovery and declared-security review
- SQLite assessment history
- Heuristic risk score (not CVSS)
- JSON and PDF exports
- Responsive dark dashboard

## Safety and limitations
Only scan systems you own or have explicit permission to assess. This release restricts targets to `localhost`, `127.0.0.1`, and `::1`; it is not designed for public targets. It does not follow redirects. Findings are indicators requiring manual validation, not proof of exploitability.

## Project structure
```text
backend/       FastAPI application, scope, scanners, risk, database
frontend/      Dashboard HTML/CSS/JS
tests/         Scope, risk, API tests
docs/          Architecture notes
```
