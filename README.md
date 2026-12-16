# Phishing Email Analyzer

A self-hosted tool that takes a suspicious email (`.eml` file or pasted source) and tells you whether it is phishing — and **why**. It:

- **Parses headers** and rebuilds the delivery route (Received hops, originating IP, timing anomalies).
- **Checks SPF, DKIM and DMARC** — both the results your mail provider recorded at delivery and an independent live re-check (real DKIM signature verification, DMARC alignment).
- **Extracts every URL** from text, HTML, PDF and HTML attachments; unwraps Microsoft Safe Links, Proofpoint and Google redirects; detects look-alike and homograph domains (`paypa1.com`, Cyrillic `аррӏе.com`), link-text mismatches, IP links, risky TLDs, shorteners, free-hosting phishing pages and more.
- **Inspects attachments** without opening them: true file type vs. extension, double extensions, RTL-override tricks, macros, encrypted archives, archive contents, PDF JavaScript/launch actions, HTML smuggling and local login pages.
- **Checks indicators against threat intelligence** — free feeds and DNS block lists out of the box, plus optional free-tier APIs.
- **Gives a verdict** (Likely safe / Suspicious / Likely phishing / Malicious) with a 0–100 risk score where every point is traceable to a finding and its evidence.

Everything is free: open-source libraries, free feeds, free API tiers, runs locally.

| Intake | Report |
|---|---|
| ![Upload or paste a suspicious email](docs/screenshot-intake.jpg) | ![Verdict band with risk ruler; each part of the email is shown with its findings as margin notes](docs/screenshot-report.jpg) |

## How it fits together

```text
Browser ──► Next.js frontend (UI + /api proxy, strict CSP)
                 │  server-side only, API key injected here
                 ▼
            FastAPI backend (127.0.0.1) ──► analysis engine ──► DNS (SPF/DKIM/DMARC, block lists)
                                                         └──► threat intel (local feeds, optional APIs)
```

The browser never talks to the Python API directly and never receives an API key. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the full design, data model, scoring model and threat model.

## Quick start (Windows, PowerShell)

Requirements: Python 3.12+ and Node.js 20+.

**1. Backend**

```powershell
cd backend
py -m venv .venv
.\.venv\Scripts\python -m pip install -r requirements.txt
Copy-Item .env.example .env
.\.venv\Scripts\python -m phishanalyzer serve
```

The API listens on `http://127.0.0.1:8000`. Free phishing feeds download automatically in the background on first start.

**2. Frontend** (second terminal)

```powershell
cd frontend
npm ci
Copy-Item .env.example .env.local
npm run build
npm run start
```

Open **http://localhost:3000** and drop in an email. Sample emails are in [`samples/`](samples) (regenerate with `python -m tests.make_samples` from `backend/`; add `--all` for attachment-based samples).

On macOS/Linux use `python3 -m venv .venv`, `.venv/bin/python …` and `cp` instead of `Copy-Item`.

### Getting an email's source

| Client | How |
|---|---|
| Gmail | Open the email → More (⋮) → **Show original** → Download original |
| Outlook | Open the email → More actions → View → **View message source** → copy everything |
| Apple Mail | View → Message → **Raw Source**, or drag the email to the desktop |
| Thunderbird | **Ctrl+U**, or File → Save As |

Outlook `.msg` files are not supported — save as `.eml` or paste the source.

## Command line

```powershell
cd backend
.\.venv\Scripts\python -m phishanalyzer analyze ..\samples\01_credential_phish_lookalike.eml
.\.venv\Scripts\python -m phishanalyzer analyze suspicious.eml --json      # full JSON report
.\.venv\Scripts\python -m phishanalyzer analyze suspicious.eml --offline   # no DNS, no online lookups
.\.venv\Scripts\python -m phishanalyzer feeds update                       # refresh threat feeds now
```

`analyze` exits with code `0` for "Likely safe" and `1` otherwise, so it can be scripted.

## Threat intelligence (all free)

Works with **no keys at all**: OpenPhish and Phishing.Database feeds (stored in `backend/data/feeds`, refreshed every 6 h) and the Spamhaus/SURBL/SpamCop DNS block lists. Add any of these free keys to `backend/.env` for more coverage:

| Provider | What it checks | Free key |
|---|---|---|
| VirusTotal | URLs, attachment hashes | https://www.virustotal.com/gui/join-us (4 lookups/min) |
| Google Safe Browsing | URLs | https://developers.google.com/safe-browsing (non-commercial) |
| AbuseIPDB | Sending IP | https://www.abuseipdb.com/register |
| abuse.ch (URLhaus + MalwareBazaar) | URLs, attachment hashes | https://auth.abuse.ch/ |

Lookups only: files and emails are **never uploaded** anywhere — only URLs, domains, IPs and SHA-256 hashes are queried. Spamhaus refuses queries from big public resolvers (8.8.8.8, 1.1.1.1); the UI reports this instead of guessing, and you can set `DNS_NAMESERVERS` to your own resolver.

## Configuration

Backend settings live in `backend/.env` (template: [`backend/.env.example`](backend/.env.example)); frontend settings in `frontend/.env.local` (template: [`frontend/.env.example`](frontend/.env.example)). The most important ones:

| Setting | Default | Purpose |
|---|---|---|
| `API_KEYS` (backend) / `BACKEND_API_KEY` (frontend) | empty | Shared secret between frontend and backend. **Set it** whenever the backend is reachable by anything other than the local frontend. |
| `DNS_CHECKS` | `true` | Live SPF/DKIM/DMARC and block-list queries. Turn off if you don't want the sender's DNS server to see lookups. |
| `INTEL_ONLINE_LOOKUPS` | `true` | Master switch for all API providers. |
| `MAX_EMAIL_BYTES` | 10 MB | Maximum email size (keep frontend and backend in sync). |
| `RATE_LIMIT_PER_MINUTE` | 30 | Analyses per client per minute. |
| `TRUST_PROXY_HEADERS` (frontend) | `false` | Only set `true` behind a reverse proxy that overwrites `X-Forwarded-For`. |

## Docker

```powershell
Copy-Item .env.example .env    # then set API_KEY (and optional intel keys)
docker compose up --build
```

Only the frontend is published, on `127.0.0.1:3000`. Containers run as non-root with a read-only filesystem, all capabilities dropped and `no-new-privileges`.

## Security model (summary)

- **Email content is never rendered or executed.** HTML is parsed with the standard-library tokenizer into plain text; the UI shows only text, links are defanged and never clickable, remote images are never loaded.
- **The tool never visits URLs from the email** — no crawling, no SSRF, no tipping off attackers.
- **Strict CSP** with per-request nonces (no `unsafe-inline` scripts or styles in production), plus `X-Frame-Options: DENY`, `nosniff`, `no-referrer`, COOP/CORP, and `no-store` on every API response.
- **Abuse resistance:** streaming body-size limits (not just `Content-Length`), one file per upload, MIME part/depth/header caps, archives listed but never extracted, bounded decompression for PDFs, linear-time regexes, bounded worker concurrency and timeouts, per-client rate limiting.
- **Access control:** backend bound to `127.0.0.1`, optional API keys compared in constant time, host-header allow-list against DNS rebinding, no CORS by default, cross-site requests to the frontend proxy rejected (CSRF).
- **Privacy:** emails are analyzed in memory and not stored (uploads over 1 MB are briefly spooled to a temp file that is deleted when the request ends); logs contain only request ID, size, verdict and timing — never addresses, URLs or content.
- **Supply chain:** pinned dependencies; `pip-audit`, `npm audit` and `bandit` report no known issues at the time of writing.

## Development

```powershell
cd backend
.\.venv\Scripts\python -m pip install -r requirements-dev.txt
.\.venv\Scripts\python -m pytest            # 102 tests, fully offline
.\.venv\Scripts\ruff check phishanalyzer tests
.\.venv\Scripts\bandit -r phishanalyzer -c pyproject.toml
.\.venv\Scripts\pip-audit -r requirements.txt
```

```powershell
cd frontend
npx tsc --noEmit
npm run lint
npm audit
```

## Limitations

- Re-verified DKIM can fail for old messages (keys rotate) or messages altered by the mail client; the delivery-time result is shown next to it and takes precedence.
- Images are not OCR'd and QR codes are not decoded; QR-code lures are detected from the surrounding text.
- Heuristics can produce false positives on unusual but legitimate mail (for example, newsletters that send through several services). Every point of the score is explained so you can judge each finding.
