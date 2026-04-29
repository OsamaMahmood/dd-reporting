# Security Report — sample-app

**Generated:** 2026-04-29 08:24:25 UTC
**Source:** https://defectdojo.example.com
**Product ID:** 9999
**Business criticality:** high
**Platform:** web
**Lifecycle:** production
**Numeric grade:** 78
**SLA thresholds:** Critical 7d · High 30d · Medium 90d · Low 365d *(Default SLA)*
## Product description

A demo product used to preview the report layout. This text is rendered exactly as it would be from a real DefectDojo product description field.

## Executive summary

| Metric | Count |
|---|---:|
| Active engagements | 2 |
| Tests | 6 |
| Active findings | 7 |
| KEV (known exploited) | 1 |
| SLA breached | 1 |
| Critical | 1 |
| High | 3 |
| Medium | 1 |
| Low | 1 |
| Info | 1 |
| Risk-accepted (excluded above) | 1 |

### Top 7 riskiest findings

*Ranked by severity, KEV exposure, EPSS, then age.*

| # | Finding | Severity | SLA | EPSS | Age | Engagement / Test |
|---:|---|---|---|---:|---:|---|
| 1 | SQL injection in user search endpoint **[KEV]** *[Fix]* | Critical | BREACHED by 2d | 94.2% | 14d | Q2 Pre-release Scan / SAST Scan |
| 2 | lodash <4.17.21 — prototype pollution *[Fix]* | High | On track (28d left) | 42.2% | 2d | Continuous Monitoring / Dependency Scan |
| 3 | Hardcoded JWT signing key | High | On track (16d left) | 8.3% | 14d | Q2 Pre-release Scan / SAST Scan |
| 4 | S3 bucket allows public read *[Fix]* | High | Due in 1d | — | 14d | Q2 Pre-release Scan / IAC Scan |
| 5 | Insecure use of MD5 for password hashing | Medium | On track (76d left) | 0.2% | 14d | Q2 Pre-release Scan / SAST Scan |
| 6 | Security group allows 0.0.0.0/0 on SSH *[Fix]* | Low | On track (256d left) | 0.1% | 14d | Q2 Pre-release Scan / IAC Scan |
| 7 | Server header exposes nginx version *[Fix]* | Info | No SLA | — | 2d | Continuous Monitoring / DAST Scan |


### Finding age distribution

| Age bucket | Total | Critical | High | Medium | Low | Info |
|---|---:|---:|---:|---:|---:|---:|
| 0–30 days | 7 | 1 | 3 | 1 | 1 | 1 |
| 30–90 days | 0 | 0 | 0 | 0 | 0 | 0 |
| 90–180 days | 0 | 0 | 0 | 0 | 0 | 0 |
| 180+ days | 0 | 0 | 0 | 0 | 0 | 0 |


## Risk acceptance

*Findings below are formally risk-accepted and excluded from the active findings counts.*


### Legacy MD5 deferral — Q2

- **Decision:** Accept
- **Accepted by:** Jane Smith (CISO)
- **Expires:** 2026-09-30
- **Created:** 2026-04-20
- **Findings:** 1

Migration to argon2id is **scheduled** for Q3. We have compensating controls: rate limiting on login, alerting on credential-stuffing patterns, and forced rotation on next login.

| Severity | Title | Engagement / Test |
|---|---|---|
| Medium | Insecure use of MD5 for password hashing | Q2 Pre-release Scan / SAST Scan |




---

## Engagement: Q2 Pre-release Scan

- **Status:** In Progress
- **Version:** 2.4.0
- **Window:** 2026-04-01 → 2026-04-30
- **Branch/Tag:** release/2.4
- **Commit:** `a1b2c3d4e5f6`
- **Build:** ci-1842
- **Tests:** 3

Pre-release security review for the Q2 release branch.


### SAST Scan
- **Scan type:** SAST Scan
- **Window:** 2026-04-15 → 2026-04-15
- **Branch/Tag:** release/2.4
- **Commit:** `a1b2c3d4e5f6`
- **Active findings:** 3


**Scan delta** (latest: 2026-04-15, branch `release/2.4`, `a1b2c3d4` — 2 import(s) total)

| New | Reactivated | Closed | Untouched |
|---:|---:|---:|---:|
| 2 | 1 | 1 | 1 |



#### [Critical] SQL injection in user search endpoint **[KEV]** *[Fix available]*
| | |
|---|---|
| Severity | Critical (S0) |
| SLA | BREACHED by 2d |
| Age | 14 days |
| CWE | [CWE-89](https://cwe.mitre.org/data/definitions/89.html) |
| CVSSv3 | 9.8 |
| CVSSv4 | 9.3 |
| EPSS | 94.2% (p99.8) |
| Scanner confidence | 95 |
| File | `app/handlers/users.py`:142 |
| Component | users-api @ 2.4.0 |
| Service | users-api |
| Endpoints affected | 3 |
| Discovered | 2026-04-15 |
| Last reviewed | 2026-04-26 |
| Type | Static |

**Remediation status**

- Fix available in version `2.4.1`- Planned remediation: 2026-05-05 (target version `2.4.1`)- Effort: Low

**Description**

User-supplied input is concatenated directly into a SQL query in the `/api/users/search` endpoint. An attacker can inject arbitrary SQL and exfiltrate data from the `users` and `sessions` tables.

The vulnerable code path:

```python
def search_users(query):
    sql = f"SELECT * FROM users WHERE name LIKE '%{query}%'"
    return db.execute(sql)
```


**Severity justification**

Confirmed exploitable on staging. Public CVE with active exploitation in the wild.

**Impact**

**Full database read**, possible write, credential theft.

**Steps to reproduce**

1. Send: `GET /api/users/search?q=' OR 1=1 --`
2. Observe full user table returned in the response.
3. Iterate to extract `sessions` and `password_hashes`.


**Static evidence**

- Source file: `app/handlers/users.py`:142- Source: `search_users(query)`
- Sink: `db.execute(raw_sql)`

**Mitigation**

- Use parameterized queries (the project's ORM helper).
- Add a regression test that asserts the query is parameterized.
- Apply input validation at the request boundary.

**References**

- [OWASP A03 — Injection](https://owasp.org/Top10/A03_2021-Injection/)
- [CWE-89](https://cwe.mitre.org/data/definitions/89.html)

**Jira:** [SEC-1138](https://jira.example.com/browse/SEC-1138)


**Notes (2)**

- **alice** · 2026-04-26: Confirmed exploitable on staging. Patch in `release/2.4.1` blocks the vector — verifying tomorrow.
- **bob** · 2026-04-27 *(private)*: Customer SOC also flagged this — keeping at Critical.

*Tags: sast, injection, owasp-a03*


#### [High] Hardcoded JWT signing key
| | |
|---|---|
| Severity | High (S1) |
| SLA | On track (16d left) |
| Age | 14 days |
| CWE | [CWE-798](https://cwe.mitre.org/data/definitions/798.html) |
| CVSSv3 | 7.5 |
| CVSSv4 | 8.2 |
| EPSS | 8.3% (p81.2) |
| Scanner confidence | 80 |
| File | `app/auth/jwt.py`:12 |
| Component | auth @ 2.4.0 |
| Discovered | 2026-04-15 |
| Last reviewed | 2026-04-20 |
| Type | Static |

**Remediation status**

- Planned remediation: 2026-05-10- Effort: Medium

**Description**

A JWT signing key is hardcoded as a module-level constant. Anyone with read access to the repo can forge valid tokens.


**Impact**

Authentication bypass for any user.



**Static evidence**

- Source file: `app/auth/jwt.py`:12- Source: `JWT_SECRET`

**Mitigation**

Move the key to the secrets manager and rotate it.





*Tags: sast, secret*


#### [Medium] Insecure use of MD5 for password hashing
| | |
|---|---|
| Severity | Medium (S2) |
| SLA | On track (76d left) |
| Age | 14 days |
| CWE | [CWE-327](https://cwe.mitre.org/data/definitions/327.html) |
| CVSSv3 | 5.3 |
| CVSSv4 |  |
| EPSS | 0.2% (p23.1) |
| Scanner confidence | 60 |
| File | `app/auth/legacy.py`:47 |
| Component | auth @ 2.4.0 |
| Discovered | 2026-04-15 |
| Type | Static |

**Remediation status**

- Effort: High

**Description**

Password verification path falls back to MD5 hashes.


**Impact**

Faster offline cracking if the user table is leaked.




**Mitigation**

Migrate remaining MD5 hashes to argon2id on next login.





*Tags: sast, crypto*



### IAC Scan
- **Scan type:** IAC Scan
- **Window:** 2026-04-15 → 2026-04-15
- **Branch/Tag:** release/2.4
- **Commit:** `a1b2c3d4e5f6`
- **Active findings:** 2


**Scan delta** (latest: 2026-04-15, branch `release/2.4`, `a1b2c3d4` — 1 import(s) total)

| New | Reactivated | Closed | Untouched |
|---:|---:|---:|---:|
| 1 | 0 | 0 | 1 |



#### [High] S3 bucket allows public read *[Fix available]*
| | |
|---|---|
| Severity | High (S1) |
| SLA | Due in 1d |
| Age | 14 days |
| CWE | [CWE-732](https://cwe.mitre.org/data/definitions/732.html) |
| CVSSv3 | 7.2 |
| CVSSv4 |  |
| Scanner confidence | 100 |
| File | `infra/storage.tf`:33 |
| Component | infra |
| Discovered | 2026-04-15 |
| Last reviewed | 2026-04-22 |
| Type | Static |

**Remediation status**

- Fix available in version `main`- Effort: Low

**Description**

Terraform module sets acl = "public-read" on a bucket holding user uploads.


**Impact**

Any user file is readable by anyone on the internet.




**Mitigation**

Set acl = "private" and serve via signed URLs.





**Notes (1)**

- **alice** · 2026-04-22: Cleared change ticket. Awaiting Terraform PR review.

*Tags: iac, terraform, aws*


#### [Low] Security group allows 0.0.0.0/0 on SSH *[Fix available]*
| | |
|---|---|
| Severity | Low (S3) |
| SLA | On track (256d left) |
| Age | 14 days |
| CWE | [CWE-284](https://cwe.mitre.org/data/definitions/284.html) |
| CVSSv3 | 3.7 |
| CVSSv4 |  |
| EPSS | 0.1% (p13.1) |
| Scanner confidence | 90 |
| File | `infra/network.tf`:88 |
| Component | infra |
| Discovered | 2026-04-15 |
| Type | Static |

**Remediation status**

- Fix available- Effort: Low

**Description**

Bastion SG opens port 22 to the world.


**Impact**

Increased brute-force surface area.




**Mitigation**

Restrict to the office VPN CIDR.





*Tags: iac, terraform*



### Secret Scan
- **Scan type:** Secret Scan
- **Window:** 2026-04-15 → 2026-04-15
- **Branch/Tag:** release/2.4
- **Commit:** `a1b2c3d4e5f6`
- **Active findings:** 0


**Scan delta** (latest: 2026-04-15, branch `release/2.4`, `a1b2c3d4` — 1 import(s) total)

| New | Reactivated | Closed | Untouched |
|---:|---:|---:|---:|
| 0 | 0 | 2 | 0 |


> No active findings were identified for this test.


---

## Engagement: Continuous Monitoring

- **Status:** In Progress
- **Version:** main
- **Window:** 2026-01-01 → 2026-12-31
- **Branch/Tag:** main
- **Commit:** `9f8e7d6c5b4a`
- **Build:** ci-1843
- **Tests:** 3

Daily automated scans on the main branch.


### DAST Scan
- **Scan type:** DAST Scan
- **Window:** 2026-04-27 → 2026-04-27
- **Branch/Tag:** main
- **Commit:** `9f8e7d6c5b4a`
- **Active findings:** 1


**Scan delta** (latest: 2026-04-27, branch `main`, `9f8e7d6c` — 1 import(s) total)

| New | Reactivated | Closed | Untouched |
|---:|---:|---:|---:|
| 1 | 0 | 0 | 2 |



#### [Info] Server header exposes nginx version *[Fix available]*
| | |
|---|---|
| Severity | Info (S4) |
| SLA | No SLA |
| Age | 2 days |
| CWE | [CWE-200](https://cwe.mitre.org/data/definitions/200.html) |
| CVSSv3 | 0.0 |
| CVSSv4 |  |
| Scanner confidence | 100 |
| Service | edge-nginx |
| Endpoints affected | 1 |
| Discovered | 2026-04-27 |
| Type | Dynamic |

**Remediation status**

- Fix available- Effort: Low

**Description**

All responses include `Server: nginx/1.21.6`.


**Impact**

Minor information disclosure that aids fingerprinting.

**Steps to reproduce**

curl -I https://app.example.com/

**Dynamic evidence**

- URL: `https://app.example.com/`


**Mitigation**

Set `server_tokens off` in nginx.conf.





*Tags: dast*



### Dependency Scan
- **Scan type:** Dependency Scan
- **Window:** 2026-04-27 → 2026-04-27
- **Branch/Tag:** main
- **Commit:** `9f8e7d6c5b4a`
- **Active findings:** 1


**Scan delta** (latest: 2026-04-27, branch `main`, `9f8e7d6c` — 1 import(s) total)

| New | Reactivated | Closed | Untouched |
|---:|---:|---:|---:|
| 1 | 0 | 2 | 2 |



#### [High] lodash <4.17.21 — prototype pollution *[Fix available]*
| | |
|---|---|
| Severity | High (S1) |
| SLA | On track (28d left) |
| Age | 2 days |
| CWE | [CWE-1321](https://cwe.mitre.org/data/definitions/1321.html) |
| CVE | CVE-2021-23337 |
| CVSSv3 | 7.2 |
| CVSSv4 | 7.8 |
| EPSS | 42.2% (p97.4) |
| Scanner confidence | 100 |
| File | `package-lock.json` |
| Component | lodash @ 4.17.20 |
| Discovered | 2026-04-27 |
| Type | Static |

**Remediation status**

- Fix available in version `4.17.21`- Planned remediation: 2026-05-02 (target version `4.17.21`)- Effort: Low

**Description**

Lodash versions before 4.17.21 are vulnerable to command injection via template.


**Impact**

RCE in code paths that compile lodash templates from untrusted input.




**Mitigation**

Bump lodash to ^4.17.21.

**References**

https://nvd.nist.gov/vuln/detail/CVE-2021-23337

**Jira:** [SEC-1141](https://jira.example.com/browse/SEC-1141)


*Tags: sca, npm*



### Container Scan
- **Scan type:** Container Scan
- **Window:** 2026-04-27 → 2026-04-27
- **Branch/Tag:** main
- **Commit:** `9f8e7d6c5b4a`
- **Active findings:** 0


**Scan delta** (latest: 2026-04-27, branch `main` — 1 import(s) total)

| New | Reactivated | Closed | Untouched |
|---:|---:|---:|---:|
| 0 | 0 | 0 | 2 |


> No active findings were identified for this test.

