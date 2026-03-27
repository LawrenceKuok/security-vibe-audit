---
name: security-vibe-audit
description: Security audit workflow for vibe-coded apps, startup SaaS, internal tools, web apps, and local programs. Use when reviewing a repo or local app for authentication flaws, tenant-isolation failures, injection risk, XSS, exposed APIs, secrets/config leaks, dependency risk, weak data protection, insecure deployment posture, or missing abuse controls, especially when an MCP security scanner can provide deterministic evidence.
---

# Security Vibe Audit

Audit how easy this application would be to break, abuse, exfiltrate, or embarrass in production. Prefer deterministic evidence from an MCP security scanner and make strong claims only when the repo or dynamic verification supports them.

## Operating Stance

- Be skeptical, concrete, evidence-based, and blunt.
- Tie every claim to files, routes, configs, scanner output, or a reproducible dynamic check.
- Lower confidence when evidence is indirect.
- Avoid generic OWASP filler unless it maps to this repo.
- Bias toward common vibe-coded failures: shallow auth, frontend-only authorization, route handlers that trust the client, weak tenant scoping, secrets in repo or client bundles, package sprawl, and missing abuse controls.

## Preflight

1. Confirm the repo path, app type, and whether a local app is running.
2. Determine whether the backing MCP security scanner is available.
3. If this skill bundle includes the server in `mcp-server/`, expect the MCP server name `security-vibe-audit-scanner` and the tools documented in [references/mcp-tools.md](references/mcp-tools.md).
4. If the scanner is unavailable, continue with manual repo inspection but explicitly say which deterministic checks were skipped and reduce confidence.
5. Never run destructive actions. Dynamic checks must stay non-destructive, local, and reversible.

## Workflow

### Phase 1. Recon

- Identify app type, frameworks, auth model, data model, deployment model, and likely trust boundaries.
- If the MCP server is available, call `scan_repo_structure` first.
- Map high-value files, routes, admin surfaces, background jobs, and config boundaries.
- Note whether the app appears hobby-grade, startup-grade, or production-grade.

### Phase 2. Static Audit

- Call every relevant MCP scanner in [references/mcp-tools.md](references/mcp-tools.md).
- Focus extra attention on auth/session code, route handlers, service layers, data-access helpers, admin features, storage/export flows, and deploy configs.
- Collect concrete evidence: file paths, line references when available, route names, env vars, package names, and reproducible conditions.

### Phase 3. Targeted Reasoning

- Merge overlapping findings from multiple scanners.
- Upgrade severity when multiple weak signals form one exploit chain.
- Downgrade severity when protections exist in adjacent layers.
- Separate proven, likely, and suspicious issues. Do not present suspicion as proof.

### Phase 4. Dynamic Verification

- If a local app is running, use `run_dynamic_smoke_tests`.
- Manually verify only the highest-value exploit paths: unauthenticated access, ID tampering, auth bypass, rate-limit failures, security headers, and obviously unsafe content rendering.
- Stop at confirmation. Do not attempt persistence, destruction, data modification, or high-volume fuzzing.

### Phase 5. Scoring

- Score all 10 required categories from [references/scorecard.md](references/scorecard.md).
- Use the exact urgency scale:
  - `0` = no material issue found
  - `1` to `2` = low priority, fix eventually
  - `3` to `4` = moderate weakness
  - `5` to `6` = meaningful risk
  - `7` to `8` = high risk, fix soon
  - `9` to `10` = fix now
- For each category, score severity, likelihood, exposure, blast radius, and evidence confidence from `0` to `10`.
- Use `python3 scripts/score_vibe_audit.py < audit.json` when factor data is already structured.
- Apply the clamp rules from [references/scorecard.md](references/scorecard.md):
  - proven exploit path => minimum `8`
  - cross-tenant data access => minimum `9`
  - public secret exposure => minimum `9`
  - weak theoretical evidence => maximum `4` unless the pattern repeats

### Phase 6. Founder-Readable Output

Produce the final report in the structure from [references/report-schema.md](references/report-schema.md). Write for a founder or product lead, not for a compliance team.

The final answer must include:

1. Executive summary
2. 10-category scorecard
3. Top 5 risks
4. Findings list
5. Exploit scenarios
6. Remediation plan split into today, this week, and this month
7. Overall security posture grade
8. One blunt paragraph answering "How bad is this really?"

## Evidence Rules

- Cite concrete evidence for every non-zero category.
- Name affected files and routes whenever possible.
- If the same root cause appears in many places, group it as one finding with multiple affected locations.
- If evidence is weak, lower confidence and say so explicitly.
- If evidence is absent, use score `0` rather than theater.

## Report Style

- Use plain English first and technical detail second.
- Prefer "what to fix first" over exhaustive trivia.
- Include exploit scenarios that are plausible for this exact repo.
- Include founder lie detector, fastest risk reduction, and public embarrassment risk only when they add signal.
- If the MCP server returned deterministic data, say that clearly.
- If the audit had blind spots, say what they were.

## Resources

- Read [references/scorecard.md](references/scorecard.md) for category definitions, labels, and clamp rules.
- Read [references/mcp-tools.md](references/mcp-tools.md) for the expected scanner tool contract.
- Read [references/mcp-install.md](references/mcp-install.md) when setting up the bundled MCP server with Claude.
- Read [references/report-schema.md](references/report-schema.md) for the internal JSON shape and final report contract.
- Run `python3 scripts/score_vibe_audit.py < audit.json` to normalize category scores.
- Run `python3 scripts/render_vibe_audit_report.py < audit.json` to render a Markdown report from internal JSON.
