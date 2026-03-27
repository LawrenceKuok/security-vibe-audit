# MCP Tool Contract

Use this skill with a scanner-oriented MCP server named `security-vibe-audit-scanner`. The server should stay deterministic, non-destructive, and evidence-heavy.

The bundled implementation in this skill lives in `mcp-server/` and registers as `security-vibe-audit-scanner`.

## Minimum Tool Behavior

- Return structured JSON, not prose-only summaries.
- Include `summary`, `findings`, `evidence`, `coverage`, and `limits` whenever possible.
- Include file paths and line references for code findings.
- Include route names, methods, and auth assumptions for API findings.
- Report what was checked, what was skipped, and why.
- Never mutate data, create persistence, or run destructive probes.

## Recommended Call Order

1. `scan_repo_structure`
2. `scan_dependencies`
3. `scan_secrets`
4. `scan_api_surface`
5. `scan_auth_patterns`
6. `scan_authorization_paths`
7. `scan_input_validation`
8. `scan_frontend_xss`
9. `scan_deploy_posture`
10. `scan_observability_recovery`
11. `run_dynamic_smoke_tests` when a local app is running

## Tool List

| Tool | Purpose | Inputs | Minimum outputs |
| --- | --- | --- | --- |
| `scan_repo_structure` | Identify framework, routes, auth entry points, config files, env usage, database layer | `repo_path` | `stack_summary`, `route_map`, `likely_auth_points`, `high_value_files` |
| `scan_dependencies` | Parse manifests and flag vulnerable, stale, or risky packages | `manifest_paths` or `repo_path` | `package_risk_table`, `critical_or_high`, `abandoned_packages`, `risky_scripts` |
| `scan_secrets` | Detect keys, tokens, embedded credentials, leaked cloud secrets | `repo_path`, optional `file_globs` | findings with `file`, `line`, `secret_type`, `severity`, `why_it_matters` |
| `scan_auth_patterns` | Inspect login, session, token, password-reset, and MFA readiness | `repo_path`, optional `auth_files` | auth weaknesses with evidence, cookie flags, token storage, expiry, rate-limit coverage |
| `scan_authorization_paths` | Check ownership guards, org/workspace scoping, role enforcement | `repo_path`, optional `route_map` | likely IDORs, privilege-escalation points, missing tenant filters, admin bypass gaps |
| `scan_input_validation` | Detect injection and trust-boundary problems | `repo_path` | unsafe query building, shell execution risks, missing schema validation, validation coverage estimate |
| `scan_frontend_xss` | Inspect rendering sinks and frontend trust boundaries | `repo_path` | XSS exposure list, unsafe HTML or markdown paths, query-param reflection notes |
| `scan_api_surface` | Enumerate endpoints and classify exposure | `repo_path`, optional `base_url` | endpoint exposure map, auth requirements, rate-limit notes, error leakage, CORS findings |
| `scan_deploy_posture` | Review deployment and infra hardening | `repo_path` | cookie/header findings, config mistakes, environment-separation issues, CI secret-handling notes |
| `scan_observability_recovery` | Review audit trails, backup hints, alerting, abuse controls | `repo_path` | resilience evidence, missing alerts, missing audit logs, weak throttling, backup/recovery gaps |
| `run_dynamic_smoke_tests` | Run safe local verification against a dev server | `base_url`, optional `route_hints` | reproducible unauthenticated access tests, tampering checks, rate-limit checks, header inspection |

## Output Quality Rules

- Prefer false negatives over fake confidence.
- Mark findings as `proven`, `likely`, or `suspicious`.
- When coverage is partial, say which folders, routes, or configs were out of scope.
- When a tool cannot decide, return evidence fragments instead of inflated severity.
