# Phishing Email Analyzer — Architecture & System Design

## 1. Goals

| Goal | How it is met |
|---|---|
| Parse any real-world email (`.eml` / raw source) | Hardened `email` parser (stdlib, `compat32` policy) with size, part-count and depth limits |
| Verify sender authenticity | SPF (`pyspf`), DKIM (`dkimpy`), DMARC (own implementation on `dnspython` + Public Suffix List), plus the receiving server's own `Authentication-Results` |
| Extract every indicator | URLs from text, HTML (`href`, `src`, `form action`, meta-refresh), PDF/HTML attachments; attachments with hashes, true file type, archive listings |
| Check indicators against threat intel | Free, keyless feeds by default (OpenPhish, Phishing.Database, Spamhaus/SURBL/SpamCop DNSBLs); optional free-tier API keys (VirusTotal, Google Safe Browsing, AbuseIPDB, URLhaus, MalwareBazaar) |
| Give a clear, explainable verdict | Rule-based weighted scoring, every point traceable to a finding with evidence |
| Zero cost | Only open-source libraries, free feeds, free API tiers; runs locally |
| The tool itself must not be an attack surface | See the threat model in section 7 |

## 2. High-level architecture

```mermaid
flowchart LR
    U[Analyst browser] -->|HTTPS / same-origin| FE[Next.js frontend<br/>React UI + route handlers]
    FE -->|server-side fetch<br/>X-API-Key, 127.0.0.1 only| API[FastAPI backend]
    CLI[CLI: python -m phishanalyzer] --> ENG
    API --> ENG[Analysis engine]
    ENG --> P[Parser]
    ENG --> H[Header analyzer]
    ENG --> A[Auth: SPF / DKIM / DMARC]
    ENG --> L[URL analyzer]
    ENG --> T[Attachment analyzer]
    ENG --> C[Content analyzer]
    ENG --> I[Threat-intel manager]
    ENG --> S[Scoring & verdict]
    A -->|DNS| DNS[(DNS resolver)]
    I --> F[(Local feed cache<br/>data/feeds)]
    I -->|DNS| BL[(DNSBLs)]
    I -->|HTTPS, lookup only| EXT[(Optional APIs<br/>VT / GSB / AbuseIPDB / abuse.ch)]
```

* The browser never talks to the Python API directly. The Next.js route handler (`/api/analyze`) is a thin, size-limited proxy that injects the backend API key server-side, so no secret ever reaches the browser and the backend can stay bound to `127.0.0.1`.
* The analysis engine is a plain Python library. The REST API and the CLI are two thin front doors to the same code.

## 3. Analysis pipeline

```mermaid
sequenceDiagram
    participant FE as Frontend proxy
    participant API as FastAPI
    participant E as Engine (worker thread)
    participant I as Intel manager (async)
    FE->>API: POST /api/v1/analyze (multipart, ≤10 MB)
    API->>API: auth, rate limit, size limit, form limits
    API->>E: parse + static analysis (bounded thread pool)
    E-->>API: ParsedEmail + findings + indicators
    par DNS auth checks
        API->>E: SPF / DKIM / DMARC (thread, timeouts)
    and Threat intel
        API->>I: URLs, domains, IPs, hashes
        I-->>API: hits (cached, rate-limited)
    end
    API->>API: score findings → verdict
    API-->>FE: AnalysisReport (JSON, no raw HTML)
```

Stages:

1. **Parse** (`analysis/parser.py`) — bytes → `ParsedEmail`: decoded headers, addresses, text/HTML bodies, attachments, embedded `message/rfc822` messages. Hard limits: 10 MB input, 300 MIME parts, nesting depth 12, 1 000 headers, 16 KB per header value.
2. **Headers** (`analysis/headers.py`) — Received-chain reconstruction (hops, IPs, delays, out-of-order timestamps), originating IP, From / Reply-To / Return-Path / Message-ID consistency, display-name spoofing, brand impersonation, freemail checks.
3. **Authentication** (`analysis/auth.py`) — parses the *topmost* `Authentication-Results`/`Received-SPF` (written by the recipient's provider; Microsoft 365's variant without an authserv-id is handled), then independently re-evaluates SPF (connecting IP + envelope sender, via `pyspf`, which uses the system resolver), DKIM (every signature; a missing key is `permerror`, a DNS failure `temperror`, a changed body `fail`), DMARC (policy discovery through the organizational domain, strict/relaxed alignment).
4. **URLs** (`analysis/urls.py`) — extraction, de-duplication, unwrapping of security rewriters (Microsoft SafeLinks, Proofpoint URLDefense v2/v3, Google redirects), and ~20 heuristics (IP hosts, punycode/homographs, look-alike brand domains, anchor-text mismatch, shorteners, risky TLDs, free hosting, open redirects, credential paths…).
5. **Attachments** (`analysis/attachments.py`) — MD5/SHA-1/SHA-256, magic-byte type detection vs. extension, double extensions, RTL-override, dangerous types, macro detection (OOXML `vbaProject.bin`, OLE VBA streams), encrypted archives, archive listings (central directory only — never decompressed), PDF active content, HTML smuggling / credential forms.
6. **Content** (`analysis/content.py`) — urgency, credential-harvesting, payment/BEC, reward, generic-greeting and call-back-scam language; HTML forms, scripts, hidden text, tracking pixels, zero-width characters, QR-code lures; a BEC combination rule (executive title or money request from a personal webmail account).
7. **Threat intel** (`intel/`) — every provider implements one interface; results are cached (TTL) and throttled per provider so free-tier quotas are never exceeded.
8. **Scoring** (`analysis/scoring.py`) — findings are de-duplicated by rule id (a rule fires once, with all evidence), weights summed, trust signals subtract a little, capped at 100. Confirmed threat-intel hits force a `malicious` verdict.

## 4. Verdict model

| Score | Verdict | Meaning |
|---|---|---|
| 0–19 | `safe` | No meaningful indicators |
| 20–44 | `suspicious` | Some risk indicators — verify out of band |
| 45–69 | `likely_phishing` | Several strong indicators |
| 70–100 or intel hit | `malicious` | Phishing / malware with high confidence |

Severity weights (defaults, tunable in `scoring.py`): `info` 0, `low` ≈5, `medium` ≈10–15, `high` ≈20–30, `critical` ≥40. Every finding carries `rule_id`, `category`, `severity`, `score`, `title`, `description`, `evidence[]`.

## 5. Threat-intel providers (all zero cost)

| Provider | Indicator | Needs key? | Notes |
|---|---|---|---|
| OpenPhish community feed | URL | No | Downloaded to `data/feeds`, refreshed every 6 h; loaded in the background so the API starts instantly |
| Phishing.Database (active domains) | Domain | No | ~400 k domains; shared-hosting hosts are excluded to avoid false positives |
| Spamhaus ZEN / DBL, SURBL, SpamCop | IP / domain (DNS) | No | Free for low-volume use; Spamhaus refuses big public resolvers — those error codes are detected and reported, never treated as a hit |
| URLhaus (abuse.ch) | URL / host | Free Auth-Key | Lookup API |
| MalwareBazaar (abuse.ch) | File hash | Free Auth-Key | Hash lookup only — files are never uploaded |
| VirusTotal v3 | URL / domain / hash | Free key | 4 req/min enforced by a token bucket; lookup only, never submits |
| Google Safe Browsing v4 | URL | Free key | Batched lookup |
| AbuseIPDB v2 | IP | Free key | Originating IP reputation |

Privacy switches: `INTEL_ONLINE_LOOKUPS=false` keeps everything local except DNS; `DNS_CHECKS=false` disables SPF/DKIM/DMARC/DNSBL queries (these can tip off an attacker who watches their own DNS server).

## 6. Data model (API response, abridged)

```text
AnalysisReport
├─ id, analyzed_at, duration_ms, input_sha256
├─ verdict { level, score, summary, top_reasons[] }
├─ message { subject, from, reply_to[], return_path, to[], cc[], date, message_id, ... }
├─ headers { hops[], originating_ip, raw[] (truncated) }
├─ authentication { spf, dkim[], dmarc, reported{spf,dkim,dmarc,arc}, connecting_ip, ip_source }
├─ urls[] { url, defanged, host, registrable_domain, sources[], anchor_texts[], unwrapped_from, flags[], intel[] }
├─ attachments[] { filename, declared_type, detected_type, size, md5, sha1, sha256, entropy, flags[], archive_entries[], intel[] }
├─ body { text_preview, has_html, has_text, html_forms, scripts, ... }
├─ findings[] { rule_id, category, severity, score, title, description, evidence[] }
├─ intel_providers[] { name, enabled, status, detail }
├─ embedded_reports[] (forwarded-as-attachment emails, depth ≤ 2)
└─ warnings[]
```

The report never contains raw HTML. The UI renders only plain text through React (auto-escaped) and shows URLs defanged (`hxxps://evil[.]com`) and non-clickable.

## 7. Threat model & security controls

| Threat | Control |
|---|---|
| Malicious email executes in the analyst's browser (XSS, tracking pixels, remote content) | HTML is never rendered. Text extraction is done server-side with the stdlib `HTMLParser`; the UI uses no `dangerouslySetInnerHTML`; strict nonce-based CSP (`default-src 'self'`, `img-src 'self' data:`, `connect-src 'self'`, `frame-ancestors 'none'`) |
| Analyst accidentally visits a phishing link | URLs are shown defanged and as text only, never as links |
| The tool fetches attacker URLs (SSRF, tipping off the attacker, drive-by) | The backend **never** contacts hosts from the email. Only fixed threat-intel endpoints over HTTPS with certificate verification |
| Resource exhaustion (zip bombs, MIME bombs, huge headers, ReDoS) | Streaming body-size limit (ASGI middleware, not just `Content-Length`), Starlette form limits (`max_files=1`), MIME part/depth/header caps, archives are listed not extracted, all regexes are linear and run on size-capped input, bounded thread pool, per-stage timeouts |
| Abuse of the API | Optional API-key auth (constant-time compare), per-client rate limit, `TrustedHostMiddleware` (blocks DNS-rebinding), no CORS by default, backend bound to `127.0.0.1` |
| CSRF against the frontend proxy | Route handler rejects cross-origin `Origin` headers and non-POST methods |
| Secret leakage | Keys live in `.env` (git-ignored), never sent to the browser (no `NEXT_PUBLIC_` variables), never logged, never in error messages; provider status exposes only `enabled: true/false` |
| Sensitive data leakage | Emails are processed in memory and not stored; logs contain only request id, size, verdict and timing (the HTTP client's own request logging is silenced because lookup URLs contain indicators; unhandled errors log the exception type only); `Cache-Control: no-store` on all API responses |
| Trojan Source / hidden characters in code | No literal bidi or zero-width characters in source files — they are written as escape sequences (bandit B613 runs clean) |
| Information leakage via errors | Generic error bodies; stack traces only in server logs |
| Malicious feed content | Feeds are parsed as plain lines, size-capped, validated, written atomically; downloaded over HTTPS only |
| Vulnerable dependencies | Minimal, pinned dependencies; `pip-audit`, `npm audit` and `bandit` run as part of verification |
| Header/MIME parser bugs | `compat32` policy (most battle-tested path) + `getaddresses(strict=True)`; every stage wrapped so one malformed part degrades to a warning, not a crash |

## 8. Project layout

```text
backend/
  phishanalyzer/
    config.py            settings from env / .env (pydantic-settings)
    models.py            pydantic response models
    engine.py            orchestrates the pipeline
    cli.py               command-line interface
    analysis/            parser, headers, auth, urls, attachments, content, domains, brands, scoring
    intel/               provider base, cache, rate limiter, feeds, DNSBL, API providers, manager
    api/                 FastAPI app, routes, security middleware
  tests/                 pytest suite + sample emails
frontend/
  src/app/               Next.js App Router pages and route handlers (proxy)
  src/components/        report UI
  src/lib/               types, formatting helpers
  src/proxy.ts           per-request CSP nonce + security headers
docs/ARCHITECTURE.md     this document
samples/                 synthetic test emails (python -m tests.make_samples)
docker-compose.yml       backend (unpublished) + frontend on 127.0.0.1:3000, non-root, read-only FS
```

## 9. Known limits (by design)

* Re-verified DKIM can fail on old mail (key rotation) or on messages modified by the mail client; the receiving server's original result is shown next to it and weighted higher.
* SPF/DMARC re-evaluation uses today's DNS, which may differ from delivery time.
* Images are not OCR'd and QR codes are not decoded (would require native libraries); QR-code lures are detected from text context instead.
* Outlook `.msg` files are not supported — save as `.eml` or paste the source ("Show original" / "View message source").
