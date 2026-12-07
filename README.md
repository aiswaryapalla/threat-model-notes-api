# Threat model: Notes API

A STRIDE threat model of the Notes API used as the target in [`devsecops-pipeline`](https://github.com/aiswaryapalla/devsecops-pipeline), written the way I would run one for a feature team: scope, data flow, trust boundaries, threats per element, a risk rating, and mitigations someone can turn into tickets.

| | |
|---|---|
| **System** | Notes API: Flask service, SQLite store, S3 bucket for attachments, admin network check endpoint |
| **Method** | STRIDE per element, risk = likelihood × impact (1 to 3 each) |
| **Frameworks referenced** | OWASP API Security Top 10 (2023), CWE, MITRE ATT&CK |
| **Status** | Version 1.1. Every testable threat was checked against the running app (section 7) |

## 1. Scope and assumptions

**In scope:** the public API (`/notes`, `/search`, `/health`), the admin endpoint (`/admin/ping`), the database, the attachments bucket, the container image and the CI/CD pipeline that builds it.

**Out of scope:** the identity provider that issues tokens, AWS account security, end-user devices.

**Assumptions**

- A1. Tokens are opaque bearer tokens issued by a separate service. Anyone holding one is treated as that user.
- A2. The API sits behind a TLS-terminating load balancer. Traffic inside the VPC is plain HTTP.
- A3. Notes may contain personal data, so a leak is a reportable privacy incident.
- A4. The admin endpoint is meant for operators but is exposed on the same listener as the public API.
- A5. There is no browser front end yet. Clients call the API with a bearer token in the `Authorization` header; no cookies are used. Section 5 covers what that means for browser-side attacks.

## 2. Data flow diagram

```mermaid
flowchart LR
    subgraph Internet["Internet (untrusted)"]
        U[User / browser]
        A[Attacker]
    end
    subgraph Edge["Trust boundary 1: edge"]
        LB[Load balancer<br/>TLS termination]
    end
    subgraph App["Trust boundary 2: application VPC"]
        API[Notes API<br/>Flask container]
        DB[(SQLite<br/>notes, users)]
    end
    subgraph AWS["Trust boundary 3: AWS services"]
        S3[(S3 attachments)]
    end
    subgraph CI["Trust boundary 4: build"]
        GH[GitHub Actions] --> REG[(Container registry)]
    end
    U -- HTTPS + bearer token --> LB
    A -. HTTPS .-> LB
    LB -- HTTP --> API
    API -- SQL --> DB
    API -- AWS SDK --> S3
    REG -- image --> API
    OP[Operator] -- POST /admin/ping --> LB
```

## 3. Assets

| Asset | Why it matters |
|---|---|
| Note contents | Personal data (A3); confidentiality is the primary goal |
| Password hashes | Reused passwords make a hash leak an account-takeover risk elsewhere |
| Flask secret key | Signs sessions; a leak allows forged sessions |
| Host running the container | Command execution here reaches the VPC and the instance role |
| Build pipeline | Whoever controls the build controls what runs in production |

## 4. Threats

Risk: **H** = 6 to 9, **M** = 3 to 4, **L** = 1 to 2 (likelihood × impact).

| # | Element | STRIDE | Threat | Planted flaw | L | I | Risk |
|---|---|---|---|---|---|---|---|
| T1 | `GET /notes/{id}` | Information disclosure | Any signed-in user reads any note by changing the ID (BOLA, OWASP API1:2023) | VULN-4 | 3 | 3 | **H** |
| T2 | `GET /notes/{id}` | Information disclosure | SQL injection through the path parameter. A `UNION SELECT` reads any table, including password hashes (verified). Writes are not possible here: Python's `sqlite3` runs one statement per call, so stacked queries like `; DROP TABLE` fail (verified) | VULN-3 | 3 | 3 | **H** |
| T3 | `POST /admin/ping` | Elevation of privilege | Command injection gives a shell in the container (verified, even though the slim image has no `ping` binary). From there, the instance role's credentials are reachable unless IMDSv2 with a hop limit of 1 blocks containers | VULN-6 | 3 | 3 | **H** |
| T4 | `POST /admin/ping` | Spoofing | Endpoint has no authentication at all; anyone can reach operator functionality (API5:2023) | A4 | 3 | 2 | **H** |
| T5 | `GET /search` | Information disclosure | Reflected XSS: input comes back unescaped as `text/html` (verified). Not exploitable through a malicious link today, because browsers never add an `Authorization` header to a navigation, so the victim gets 401 (verified). It becomes exploitable if a front end inserts the response with `innerHTML`, or if auth moves to cookies | VULN-5 | 1 | 2 | **L** |
| T6 | Bearer tokens | Spoofing | Static tokens never expire and cannot be revoked; one leak is permanent access | A1 | 2 | 3 | **H** |
| T7 | Users table | Information disclosure | Unsalted MD5 hashes leaked via T2 crack instantly (verified: one fell to a 5-word list). API tokens are not derived from passwords, so the damage is password reuse on other systems, not API access | VULN-2 | 2 | 2 | **M** |
| T8 | App config | Spoofing | Secret key is hard-coded in source. The app does not use Flask sessions today, so nothing is signed with it yet; it becomes a forged-session risk the day sessions or flash messages are added | VULN-1 | 1 | 1 | **L** |
| T9 | Runtime | Information disclosure | Debug mode returns an interactive traceback with source code for any malformed request (verified). The `/console` is locked by the Werkzeug debugger PIN (verified), so code execution needs the PIN as well | VULN-7 | 3 | 2 | **H** |
| T10 | Container image | Tampering | Known CVEs in dependencies and an end-of-life base image | VULN-8, VULN-9 | 2 | 2 | **M** |
| T11 | S3 attachments | Information disclosure | All four Block Public Access flags are explicitly disabled. ACLs are already off by default for buckets created since April 2023, so the exposure path is a bucket policy granting `Principal: "*"`, which nothing would then stop | VULN-10 | 2 | 3 | **H** |
| T12 | All endpoints | Denial of service | No rate limiting; ID enumeration for T1 and brute force are unthrottled (API4:2023) | none | 3 | 1 | **M** |
| T13 | All endpoints | Repudiation | Access logs record method and path but not who made the request (verified), so T1 abuse cannot be traced to an account | none | 3 | 2 | **H** |
| T14 | Build pipeline | Tampering | Actions are pinned to tags, and tags are mutable: during this project the `trivy-action` tag `0.28.0` disappeared upstream and broke the build. A moved tag could equally run attacker code in the build | none | 1 | 3 | **M** |
| T15 | LB to API hop | Information disclosure | Tokens cross the VPC in plain HTTP (A2) | A2 | 1 | 2 | **L** |

### Attack paths worth calling out

**T4 → T3: unauthenticated remote code execution.** The admin endpoint needs no token, and its input reaches a shell. One request from anywhere on the internet runs commands in the container (verified). This is the first thing to fix.

**T2 → everything in the database.** SQL injection needs any valid token and returns every note directly; there is no need to take over another account. T13 means nobody would know which notes were read.

Version 1.0 of this model claimed a path T2 → T7 → T6 (crack hashes, then hold working credentials). Testing showed it does not hold: API tokens are not derived from passwords, so cracked passwords do not grant API access.

## 5. Front end (browser) view

There is no browser front end yet (A5), but the browser decides which of these threats are exploitable, so each was checked from the client side as well:

| Question | Answer today | What would change it |
|---|---|---|
| CSRF: can another site make a victim's browser call the API? | No. Auth is a bearer header, which browsers never attach automatically | Moving to cookie auth without `SameSite` and CSRF tokens |
| Reflected XSS through a malicious link (T5)? | No. The navigation carries no token and gets 401 (verified) | A front end that fetches `/search` and inserts the HTML with `innerHTML`, or cookie auth |
| Can another site's JavaScript read API responses? | No. The API sends no CORS headers, so browsers block cross-origin reads | Adding a permissive `Access-Control-Allow-Origin` |
| Token theft by XSS (T6)? | Not applicable until a front end exists | A front end that keeps the token in `localStorage`. Keep it in memory, or use an `HttpOnly` cookie plus CSRF protection |
| Security headers | No `Content-Security-Policy` or `X-Content-Type-Options` (verified) | Add them before any front end ships |

## 6. Mitigations

| Threat | Mitigation | Owner | Verify with |
|---|---|---|---|
| T1 | Scope every query by `owner_id`; return 404 for others' objects | Dev | `verify_threats.py` T1 (Alice reads Bob's note → 404) |
| T2 | Parameterized queries only; typed route parameter `<int:id>` | Dev | Semgrep rule + `verify_threats.py` T2 |
| T3 | Remove shell; validate input as an IP address; argument list, timeout | Dev | Semgrep `subprocess-shell-true` + `verify_threats.py` T3 as operator |
| T4 | Move admin routes to an internal listener; require an operator role | Dev, Platform | DAST against public URL returns 404 |
| T5 | Template rendering with auto-escaping; `Content-Security-Policy` header; never `innerHTML` in a future front end | Dev | `verify_threats.py` T5 |
| T6 | Short-lived JWTs (15 min) with refresh and revocation | Identity team | Token TTL check in integration tests |
| T7 | scrypt/argon2 via Werkzeug or `argon2-cffi`; rehash on next login | Dev | Unit test on hash format |
| T8 | Secret from AWS Secrets Manager; rotate; Gitleaks on full history | Dev, Platform | Gitleaks stage |
| T9 | Gunicorn in the image; debug never enabled by config | Dev | Semgrep `flask debug` rule |
| T10 | Python 3.12 slim base, non-root user, Dependabot, Trivy gate on HIGH+ | Platform | Trivy stage in enforce mode |
| T11 | All four S3 public access block flags on; account-level block too; set `aws_s3_bucket_ownership_controls` to `BucketOwnerEnforced` explicitly | Platform | Checkov stage |
| T12 | Rate limit per token at the load balancer or with `flask-limiter` | Platform | Load test |
| T13 | Structured access log (`user`, `note_id`, `result`) shipped to the SIEM; alert on one user reading many notes | Dev, SecOps | Log assertion in integration test |
| T14 | Pin actions to full commit SHAs and let Dependabot update them; restrict `GITHUB_TOKEN` permissions per job | Platform | Workflow review, OpenSSF Scorecard |
| T15 | TLS to the container or a service mesh with mTLS | Platform | Network config review |

## 7. Verification

[`verify/verify_threats.py`](verify/verify_threats.py) attacks a running copy of the API and reports, per threat, whether the attack worked. It was run against the vulnerable app from `devsecops-pipeline` (Flask 2.2.2 and Werkzeug 2.2.2, matching its Dockerfile) and against a build with the mitigations above applied:

| Threat | Vulnerable build | Fixed build |
|---|---|---|
| T1 BOLA | Confirmed: Alice read Bob's note (200) | Blocked (404) |
| T2 SQL injection | Confirmed: password hash read via `UNION` | Blocked (404) |
| T2 stacked write (`; DROP TABLE`) | Not possible (500, table intact) | Not possible |
| T3 command injection | Confirmed, with no token at all | Blocked, even as operator (400) |
| T4 unauthenticated admin | Confirmed (200) | Blocked (403) |
| T5 reflected XSS | Reflected unescaped; a link gets 401 | Escaped |
| T6 static tokens | Confirmed | Still present (identity team) |
| T7 hash cracking | Confirmed via T2 | Nothing to crack |
| T9 debug traceback | Confirmed, source shown; console PIN-locked | No traceback (404) |
| T12 no rate limit | 100 requests in 0.2 s, no 429 | Still present (platform) |

```bash
# the app pins old, vulnerable packages on purpose, so give it its own environment
python -m venv /tmp/appenv && /tmp/appenv/bin/pip install -r devsecops-pipeline/app/requirements.txt
(cd devsecops-pipeline/app && /tmp/appenv/bin/python app.py &)

pip install -r requirements.txt
python verify/verify_threats.py http://127.0.0.1:5000
```

The same check runs in CI on every push ([`.github/workflows/verify.yml`](.github/workflows/verify.yml)).

T6 and T12 still reproduce on the fixed build. That is expected: their fixes belong to the identity service and the load balancer, not the application code. T8, T11, T13, T14 and T15 are configuration or process threats, checked by reading the code, the Terraform, the access logs and the workflow.

## 8. Residual risk

After the mitigations above, the main residual risk is insider access to note contents through legitimate admin tooling. That needs a business decision (encrypt notes per user, or accept and monitor via T13), not a code fix.

## 9. Review triggers

Revisit this model when the API adds sharing between users, a new data store, file uploads to S3 directly from browsers, or a change in how tokens are issued.

## License

MIT
