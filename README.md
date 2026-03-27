# security-vibe-audit

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Node](https://img.shields.io/badge/node-%3E%3D20-brightgreen.svg)](https://nodejs.org/)
[![CI](https://github.com/lawrencekuok/security-vibe-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/lawrencekuok/security-vibe-audit/actions)

A Claude Code skill + MCP security scanner that audits vibe-coded apps for real vulnerabilities — not generic OWASP filler.

Point it at a repo. Get a founder-readable security report with scores, evidence, exploit scenarios, and a prioritized fix plan.

## What you get

A 10-category scorecard with weighted scoring, clamp rules, and concrete evidence:

| Category | Score | Priority | Evidence |
| --- | --- | --- | --- |
| Authorization and tenant isolation | **9** | Fix now | `prisma.project.findUnique({ where: { id } })` with no orgId filter |
| Secrets and configuration hygiene | **9** | Fix now | `COPY .env /app/.env` bakes secrets into container image |
| Authentication | **8** | Fix soon | `localStorage.setItem('auth_token', token)` |
| Cross-site scripting and frontend trust | **8** | Fix soon | `dangerouslySetInnerHTML={{ __html: html }}` unsanitized |
| API and backend exposure | **6** | Prioritize | API routes lack auth middleware, no rate limiting |
| Monitoring, abuse resistance, and recovery | **6** | Prioritize | No Sentry, no audit logs, no rate limiting |

Plus exploit scenarios, a today/this-week/this-month fix plan, and a blunt "How bad is this really?" paragraph.

> **[See the full sample report](examples/sample-report.md)**

## Quick start

### As a Claude Code skill

Copy this directory into your project or reference it as a skill:

```bash
# From your project root
claude --skill /path/to/security-vibe-audit
```

Then ask Claude to audit your app:

```
Audit this repo for security issues using the security-vibe-audit skill.
```

### As a standalone MCP server

Build and connect the scanner to any MCP client:

```bash
cd mcp-server
npm install
npm run build
```

Add to your MCP client config (Claude Desktop, Claude Code, etc.):

```json
{
  "mcpServers": {
    "security-vibe-audit-scanner": {
      "command": "node",
      "args": ["/absolute/path/to/security-vibe-audit/mcp-server/dist/index.js"]
    }
  }
}
```

### Run tests

```bash
cd mcp-server
npm test
```

## Scanner tools

The MCP server exposes 11 deterministic, non-destructive scanner tools:

| Tool | What it checks |
| --- | --- |
| `scan_repo_structure` | Framework, routes, auth entry points, config files, database layer |
| `scan_dependencies` | Vulnerable, abandoned, or risky packages; npm audit |
| `scan_secrets` | API keys, tokens, credentials, service-role keys in repo |
| `scan_auth_patterns` | JWT storage, cookie flags, password hashing, rate limiting, MFA |
| `scan_authorization_paths` | IDOR, tenant scoping, ownership guards, admin route protection |
| `scan_input_validation` | SQL/NoSQL injection, command injection, unsafe deserialization |
| `scan_frontend_xss` | dangerouslySetInnerHTML, raw HTML, unsafe markdown, missing sanitization |
| `scan_api_surface` | Unauthenticated endpoints, CORS, debug routes, verbose errors |
| `scan_deploy_posture` | Docker hardening, security headers, CI secrets, environment separation |
| `scan_observability_recovery` | Audit logs, alerting, abuse controls, backup signals |
| `run_dynamic_smoke_tests` | Non-destructive GET probes against a local dev server |

Every tool returns structured JSON with file paths, line numbers, evidence, coverage, and limits.

## How it works

The skill runs a 6-phase workflow:

1. **Recon** — identify stack, routes, auth model, trust boundaries
2. **Static audit** — run all scanner tools, collect evidence
3. **Targeted reasoning** — merge findings, upgrade/downgrade severity based on exploit chains
4. **Dynamic verification** — probe a running local app (optional, GET-only, non-destructive)
5. **Scoring** — 5-factor weighted model with clamp rules (proven exploit >= 8, cross-tenant >= 9)
6. **Report** — founder-readable output with scorecard, findings, fix plan, and honest assessment

The scanner is deterministic (regex + AST heuristics). The LLM layer adds reasoning: merging overlapping signals, building exploit chains, and writing the human report. If the scanner isn't available, the skill falls back to manual repo inspection with reduced confidence.

## Scoring model

Each category is scored on 5 factors (severity, likelihood, exposure, blast radius, evidence confidence) using weighted averaging with clamp rules:

- Proven exploit path: minimum score **8**
- Cross-tenant data access: minimum score **9**
- Public secret exposure: minimum score **9**
- Weak theoretical evidence: maximum score **4** (unless pattern repeats)

Overall posture uses a 70/30 blend of average and highest category score. See [references/scorecard.md](references/scorecard.md) for the full model.

## What this is (and isn't)

This is an **AI-assisted security audit tool** for vibe-coded apps, startup SaaS, internal tools, and small web apps.

**Good at:**
- Finding the vibe-coding classics: shallow auth, frontend-only authorization, route handlers that trust the client, weak tenant scoping, secrets in repos, package sprawl, missing abuse controls
- Producing founder-readable reports with prioritized remediation
- Giving you a structured starting point, not a wall of CVE numbers

**Not a replacement for:**
- Semgrep, CodeQL, or Snyk for deep static analysis at scale
- Gitleaks or TruffleHog for comprehensive secret scanning with live verification
- Professional penetration testing for high-stakes applications
- Runtime application security (WAF, RASP)

Use this as a first pass to find the worst problems fast, then bring in specialized tools for depth.

## Project structure

```
SKILL.md                  # Claude Code skill — audit workflow and reporting contract
references/
  scorecard.md            # 10-category scoring model with factor weights and clamp rules
  mcp-tools.md            # MCP tool contract — inputs, outputs, call order
  report-schema.md        # Internal JSON shape and final report format
  mcp-install.md          # MCP server setup instructions
scripts/
  score_vibe_audit.py     # Score normalization (Python 3.8+, no deps)
  render_vibe_audit_report.py  # Markdown report renderer
mcp-server/
  src/                    # TypeScript source
  dist/                   # Compiled JavaScript
  test/                   # Tests + intentionally vulnerable sample app
examples/
  sample-audit.json       # Example audit data
  sample-report.md        # Rendered sample report
```

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for how to add scanners, run tests, and submit PRs.

## Security

See [SECURITY.md](SECURITY.md) for responsible disclosure of vulnerabilities in the MCP server code.

## License

[MIT](LICENSE)
