# security-vibe-audit

A Claude Code skill plus a local MCP security scanner for auditing vibe-coded apps, startup SaaS repos, internal tools, and small web apps.

## What is in this repo

- `SKILL.md`: the audit workflow and reporting contract
- `references/`: the scorecard, MCP tool contract, report schema, and install notes
- `scripts/`: Python helpers for score normalization and Markdown report rendering
- `mcp-server/`: a TypeScript MCP server that exposes the deterministic scanner tools

## Included MCP tools

- `scan_repo_structure`
- `scan_dependencies`
- `scan_secrets`
- `scan_auth_patterns`
- `scan_authorization_paths`
- `scan_input_validation`
- `scan_frontend_xss`
- `scan_api_surface`
- `scan_deploy_posture`
- `scan_observability_recovery`
- `run_dynamic_smoke_tests`

## Quick start

Build the MCP server:

```bash
cd mcp-server
npm install
npm run build
```

Point Claude Desktop at the built server:

```json
{
  "mcpServers": {
    "security-vibe-audit-scanner": {
      "command": "node",
      "args": [
        "/absolute/path/to/security-vibe-audit/mcp-server/dist/index.js"
      ]
    }
  }
}
```

The detailed setup notes live in `references/mcp-install.md`.

## Verification

```bash
cd mcp-server
npm test
```
