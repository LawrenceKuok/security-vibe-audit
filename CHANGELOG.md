# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [0.1.0] - 2025-07-01

### Added

- Claude Code skill with 6-phase audit workflow (SKILL.md)
- MCP server with 11 deterministic scanner tools:
  - `scan_repo_structure` — framework, routes, auth entry points
  - `scan_dependencies` — vulnerable, abandoned, and risky packages
  - `scan_secrets` — API keys, tokens, embedded credentials
  - `scan_auth_patterns` — session, JWT, password, rate-limit weaknesses
  - `scan_authorization_paths` — IDOR, tenant scoping, role bypass
  - `scan_input_validation` — SQL injection, command injection, unsafe deserialization
  - `scan_frontend_xss` — dangerouslySetInnerHTML, raw HTML, unsafe markdown
  - `scan_api_surface` — unauthenticated endpoints, CORS, debug routes
  - `scan_deploy_posture` — Docker, headers, CI, environment separation
  - `scan_observability_recovery` — audit logs, alerting, abuse controls
  - `run_dynamic_smoke_tests` — non-destructive GET probes against local dev server
- 10-category security scorecard with weighted factor model and clamp rules
- Python scripts for score normalization and Markdown report rendering
- Founder-readable report format with executive summary, scorecard, findings, remediation plan, and "How bad is this really?" section
- Reference docs for scorecard, MCP tool contract, report schema, and install guide
- Test suite with intentionally vulnerable sample app fixtures
