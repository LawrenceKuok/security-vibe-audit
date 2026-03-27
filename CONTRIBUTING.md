# Contributing

Thanks for your interest in improving security-vibe-audit. This guide covers the most common contributions.

## Quick Start

```bash
git clone https://github.com/lawrencekuok/security-vibe-audit.git
cd security-vibe-audit/mcp-server
npm install
npm test
```

## Adding a Scanner

Each scanner follows the same pattern. To add a new one:

1. **Write the scan function** in `mcp-server/src/lib/scanner.ts`:

```typescript
export async function scanNewThing(repoPath: string): Promise<ToolResult> {
  const ctx = await getRepoContext(repoPath);
  const findings: Finding[] = [];

  // Your detection logic here — use regexMatches(), findTextFiles(), etc.

  return response({
    summary: "What this scanner checked",
    findings,
    coverage: { files_checked: ctx.textFiles.length },
    limits: ctx.limits,
  });
}
```

2. **Register the tool** in `mcp-server/src/index.ts`:

```typescript
server.registerTool("scan_new_thing", {
  title: "Scan New Thing",
  description: "What this scanner detects.",
  inputSchema: repoPathSchema.shape,
}, async ({ repo_path }) => scanNewThing(repo_path));
```

3. **Add a test fixture** if needed — put intentionally vulnerable files in `mcp-server/test/fixtures/sample-app/`.

4. **Add a test** in `mcp-server/test/scanner.test.mjs`:

```javascript
test("scan_new_thing detects the expected pattern", async () => {
  const result = await scanNewThing(repoPath);
  const findings = result.structuredContent.findings;
  assert.equal(findings.some((f) => /expected pattern/.test(f.title)), true);
});
```

5. **Document the tool** in `references/mcp-tools.md` — add a row to the tool table with purpose, inputs, and minimum outputs.

6. **Build and test**:

```bash
cd mcp-server
npm run build
npm test
```

## Adding a Scorecard Category

Edit `references/scorecard.md` to add a new row to the Required Categories table. Update the report schema in `references/report-schema.md` if the JSON shape changes.

## Python Scripts

The scoring and rendering scripts in `scripts/` use only the Python standard library (3.8+). No external dependencies.

```bash
# Score normalization
python3 scripts/score_vibe_audit.py examples/sample-audit.json --pretty

# Markdown report rendering
python3 scripts/render_vibe_audit_report.py examples/sample-audit.json
```

## Code Style

- TypeScript: strict mode, no `any` types, ESM imports
- Python: standard library only, type hints, PEP 8
- Commit messages: short imperative summary (e.g., "add scan_new_thing scanner")

## Pull Requests

1. Fork the repo and create a feature branch
2. Make your changes with tests
3. Run `npm test` in the mcp-server directory
4. Open a PR with a clear description of what changed and why

## Reporting Issues

- **Scanner pattern gaps** (missed detection, false positive): open a regular issue
- **Security vulnerabilities** in the MCP server code: see [SECURITY.md](SECURITY.md)
