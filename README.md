# Threat model: Notes API

A STRIDE threat model of the Notes API used as the target in [`devsecops-pipeline`](https://github.com/aiswaryapalla/devsecops-pipeline), written the way I would run one for a feature team: scope, data flow, trust boundaries, threats per element, a risk rating, and mitigations someone can turn into tickets.

| | |
|---|---|
| **System** | Notes API: Flask service, SQLite store, S3 bucket for attachments, admin network check endpoint |
| **Method** | STRIDE per element, risk = likelihood × impact (1 to 3 each) |
| **Frameworks referenced** | OWASP API Security Top 10 (2023), CWE, MITRE ATT&CK |
| **Status** | Version 1.0, design as built in the pipeline repo |

## 1. Scope and assumptions

**In scope:** the public API (`/notes`, `/search`, `/health`), the admin endpoint (`/admin/ping`), the database, the attachments bucket, the container image and the CI/CD pipeline that builds it.

**Out of scope:** the identity provider that issues tokens, AWS account security, end-user devices.

**Assumptions**

- A1. Tokens are opaque bearer tokens issued by a separate service. Anyone holding one is treated as that user.
- A2. The API sits behind a TLS-terminating load balancer. Traffic inside the VPC is plain HTTP.
- A3. Notes may contain personal data, so a leak is a reportable privacy incident.
- A4. The admin endpoint is meant for operators but is exposed on the same listener as the public API.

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
| T2 | `GET /notes/{id}` | Tampering, Information disclosure | SQL injection through the path parameter dumps or alters the database | VULN-3 | 3 | 3 | **H** |
| T3 | `POST /admin/ping` | Elevation of privilege | Command injection gives a shell in the container, then the instance role | VULN-6 | 2 | 3 | **H** |
| T4 | `POST /admin/ping` | Spoofing | Endpoint has no authentication at all; anyone can reach operator functionality (API5:2023) | A4 | 3 | 2 | **H** |
| T5 | `GET /search` | Spoofing, Information disclosure | Reflected XSS runs script in a victim's browser and steals their token | VULN-5 | 2 | 2 | **M** |
| T6 | Bearer tokens | Spoofing | Static tokens never expire and cannot be revoked; one leak is permanent access | A1 | 2 | 3 | **H** |
| T7 | Users table | Information disclosure | Unsalted MD5 hashes crack in seconds once the table leaks (via T2) | VULN-2 | 2 | 2 | **M** |
| T8 | App config | Spoofing | Hard-coded secret key in source lets anyone with repo access forge sessions | VULN-1 | 2 | 2 | **M** |
| T9 | Runtime | Information disclosure, Elevation of privilege | Debug mode exposes the Werkzeug console, which can run code | VULN-7 | 2 | 3 | **H** |
| T10 | Container image | Tampering | Known CVEs in dependencies and an end-of-life base image | VULN-8, VULN-9 | 2 | 2 | **M** |
| T11 | S3 attachments | Information disclosure | Public access block disabled; one bad ACL exposes every attachment | VULN-10 | 2 | 3 | **H** |
| T12 | All endpoints | Denial of service | No rate limiting; ID enumeration for T1 and brute force are unthrottled (API4:2023) | none | 3 | 1 | **M** |
| T13 | All endpoints | Repudiation | No audit log of who read which note, so T1 cannot be investigated after the fact | none | 3 | 2 | **H** |
| T14 | Build pipeline | Tampering | A compromised third-party GitHub Action or base image runs in the build | none | 1 | 3 | **M** |
| T15 | LB to API hop | Information disclosure | Tokens cross the VPC in plain HTTP (A2) | A2 | 1 | 2 | **L** |

### Attack path worth calling out

T2 → T7 → T6: SQL injection dumps the users table, weak hashes crack offline, and the attacker holds working credentials that never expire. Each step is a medium-sized issue alone. Together they are a full account takeover with no log trail (T13). Fixing T2 breaks the chain fastest; fixing T13 makes it detectable.

## 5. Mitigations

| Threat | Mitigation | Owner | Verify with |
|---|---|---|---|
| T1 | Scope every query by `owner_id`; return 404 for others' objects | Dev | Exploit test (Alice reads Bob's note → 404) |
| T2 | Parameterized queries only; typed route parameter `<int:id>` | Dev | Semgrep rule + exploit test |
| T3 | Remove shell; validate input as an IP address; argument list, timeout | Dev | Semgrep `subprocess-shell-true` |
| T4 | Move admin routes to an internal listener; require an operator role | Dev, Platform | DAST against public URL returns 404 |
| T5 | Template rendering with auto-escaping; `Content-Security-Policy` header | Dev | ZAP baseline |
| T6 | Short-lived JWTs (15 min) with refresh and revocation | Identity team | Token TTL check in integration tests |
| T7 | scrypt/argon2 via Werkzeug or `argon2-cffi`; rehash on next login | Dev | Unit test on hash format |
| T8 | Secret from AWS Secrets Manager; rotate; Gitleaks on full history | Dev, Platform | Gitleaks stage |
| T9 | Gunicorn in the image; debug never enabled by config | Dev | Semgrep `flask debug` rule |
| T10 | Python 3.12 slim base, non-root user, Dependabot, Trivy gate on HIGH+ | Platform | Trivy stage in enforce mode |
| T11 | All four S3 public access block flags on; account-level block too | Platform | Checkov stage |
| T12 | Rate limit per token at the load balancer or with `flask-limiter` | Platform | Load test |
| T13 | Structured access log (`user`, `note_id`, `result`) shipped to the SIEM; alert on one user reading many notes | Dev, SecOps | Log assertion in integration test |
| T14 | Pin actions to commit SHAs; restrict `GITHUB_TOKEN` permissions per job | Platform | Workflow review, OpenSSF Scorecard |
| T15 | TLS to the container or a service mesh with mTLS | Platform | Network config review |

## 6. Residual risk

After the mitigations above, the main residual risk is insider access to note contents through legitimate admin tooling. That needs a business decision (encrypt notes per user, or accept and monitor via T13), not a code fix.

## 7. Review triggers

Revisit this model when the API adds sharing between users, a new data store, file uploads to S3 directly from browsers, or a change in how tokens are issued.

## License

MIT
