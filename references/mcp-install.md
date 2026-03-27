# MCP Install Reference

The bundled MCP server lives in `mcp-server/`.

## Build

```bash
cd mcp-server
npm install
npm run build
```

## Local Development

```bash
cd mcp-server
npm run dev
```

## Claude Desktop MCP Config

Use the built server with a config shaped like this:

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

If you prefer running from source while iterating:

```json
{
  "mcpServers": {
    "security-vibe-audit-scanner": {
      "command": "npm",
      "args": ["run", "dev"],
      "cwd": "/absolute/path/to/security-vibe-audit/mcp-server"
    }
  }
}
```

## Exposed Tools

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
