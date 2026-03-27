# Scorecard Reference

Use these exact category names and urgency meanings.

## Score Meanings

| Score | Label | Meaning | Priority |
| --- | --- | --- | --- |
| `0` | Clean | No material issue found | No action |
| `1-2` | Minor weakness | Low priority, fix eventually | Fix eventually |
| `3-4` | Needs cleanup | Moderate weakness | Schedule cleanup |
| `5-6` | Real risk | Meaningful risk | Prioritize |
| `7-8` | High risk | High risk, fix soon | Fix soon |
| `9-10` | Immediate problem | Fix now | Fix now |

## Required Categories

| Category | Check for | Score high when |
| --- | --- | --- |
| Authentication | Password hashing, session management, JWT storage, brute-force controls, password reset, MFA readiness | Passwords are mishandled, tokens sit in browser storage, no rate limiting exists, or sessions barely expire |
| Authorization and tenant isolation | IDORs, ownership checks, role bypass, admin route exposure, org/workspace scoping | Changing an ID reaches someone else’s data or admin and tenant boundaries are sloppy |
| Input handling and injection risk | SQL or NoSQL injection, command injection, template injection, unsafe deserialization, unvalidated input | Raw queries or shell calls trust user input, or backend code trusts frontend validation |
| Cross-site scripting and frontend trust | `dangerouslySetInnerHTML`, raw HTML rendering, reflected or stored XSS, weak sanitization, unsafe markdown | User content can become executable script or session theft is plausible |
| API and backend exposure | Unauthenticated endpoints, debug routes, verbose errors, GraphQL introspection, unrestricted internal APIs, rate limits, CORS | Sensitive routes are public, APIs leak too much, or abuse is cheap |
| Secrets and configuration hygiene | Hardcoded keys, exposed `.env`, repo leaks, unsafe defaults, mixed prod and dev config, leaked service tokens | Secrets land in the repo or client bundle, or environments bleed together |
| Dependency and supply chain risk | Known vulnerable packages, abandoned packages, typosquats, excessive package count, risky install scripts, pinning | Critical vulns exist, packages are ancient, or untrusted dependencies have deep reach |
| Data protection and privacy exposure | PII over-collection, unsafe logs, plaintext sensitive data, weak encryption assumptions, exposed backups, retention gaps | Sensitive customer data appears in logs or responses, or deletion and export flows are unsafe |
| Infrastructure and deployment posture | HTTPS enforcement, cookie flags, CSP and HSTS, open ports, storage config, containers, environment separation, CI secrets | Deployment is porous, browser hardening is missing, or staging and prod are messy |
| Monitoring, abuse resistance, and recovery | Audit logs, alerting, failed-login monitoring, anomaly detection, backups, incident readiness, lockouts, throttling | You would not know you were attacked, recovery is improvised, or bot abuse is trivial |

## Factor Model

Score each category on five internal factors from `0` to `10`.

- `severity`: How bad is it if the issue is real?
- `likelihood`: How plausible is exploitation in this codebase?
- `exposure`: How reachable is the issue from the outside?
- `blast_radius`: Does it affect one user or the whole system?
- `confidence`: How strong is the evidence?

Recommended formula:

```text
score = round(
  (severity * 0.30) +
  (likelihood * 0.25) +
  (exposure * 0.20) +
  (blast_radius * 0.15) +
  (confidence * 0.10)
)
```

## Clamp Rules

- If a proven exploit path exists, minimum score is `8`.
- If cross-tenant data access exists, minimum score is `9`.
- If public secret exposure exists, minimum score is `9`.
- If the issue is theoretical with weak evidence, maximum score is `4` unless the pattern repeats.

## Overall Posture

Recommended overall score:

```text
overall = round((average_category_score * 0.70) + (highest_category_score * 0.30))
if highest_category_score >= 9: overall = max(overall, 9)
elif highest_category_score >= 7: overall = max(overall, 7)
```

| Overall score | Aggregate label | Grade |
| --- | --- | --- |
| `0-2` | Demo-safe | `A` |
| `3-4` | MVP-safe with caution | `B` |
| `5-6` | Customer-risky | `C` |
| `7-8` | Breach-prone | `D` |
| `9-10` | Accident waiting to happen | `F` |
