import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";

import {
  runDynamicSmokeTests,
  scanApiSurface,
  scanAuthPatterns,
  scanAuthorizationPaths,
  scanDependencies,
  scanDeployPosture,
  scanFrontendXss,
  scanInputValidation,
  scanObservabilityRecovery,
  scanRepoStructure,
  scanSecrets,
} from "./lib/scanner.js";

const repoPathSchema = z.object({
  repo_path: z.string().min(1).describe("Absolute or relative path to the repository to scan."),
});

const server = new McpServer(
  {
    name: "security-vibe-audit-scanner",
    version: "0.1.0",
  },
  {
    capabilities: {
      tools: {},
    },
  },
);

server.registerTool(
  "scan_repo_structure",
  {
    title: "Scan Repo Structure",
    description: "Identify framework, routes, auth entry points, config files, env usage, and the likely database layer.",
    inputSchema: repoPathSchema.shape,
  },
  async ({ repo_path }) => scanRepoStructure(repo_path),
);

server.registerTool(
  "scan_dependencies",
  {
    title: "Scan Dependencies",
    description: "Parse manifests and flag heuristic supply-chain risks. Optionally run npm audit when requested.",
    inputSchema: {
      repo_path: z.string().min(1),
      manifest_paths: z.array(z.string()).optional(),
      include_audit: z.boolean().optional(),
    },
  },
  async ({ repo_path, manifest_paths, include_audit }) =>
    scanDependencies(repo_path, manifest_paths ?? [], include_audit ?? false),
);

server.registerTool(
  "scan_secrets",
  {
    title: "Scan Secrets",
    description: "Detect API keys, tokens, embedded credentials, and other likely secret exposures.",
    inputSchema: {
      repo_path: z.string().min(1),
      file_globs: z.array(z.string()).optional(),
    },
  },
  async ({ repo_path, file_globs }) => scanSecrets(repo_path, file_globs ?? []),
);

server.registerTool(
  "scan_auth_patterns",
  {
    title: "Scan Auth Patterns",
    description: "Inspect login, session, token, rate-limit, reset-flow, and MFA-related code paths.",
    inputSchema: {
      repo_path: z.string().min(1),
      auth_files: z.array(z.string()).optional(),
    },
  },
  async ({ repo_path, auth_files }) => scanAuthPatterns(repo_path, auth_files ?? []),
);

server.registerTool(
  "scan_authorization_paths",
  {
    title: "Scan Authorization Paths",
    description: "Inspect route handlers and service layers for ownership checks, tenant scoping, and privileged-route protection.",
    inputSchema: repoPathSchema.shape,
  },
  async ({ repo_path }) => scanAuthorizationPaths(repo_path),
);

server.registerTool(
  "scan_input_validation",
  {
    title: "Scan Input Validation",
    description: "Detect raw queries, command execution paths, unsafe deserialization, and missing request validation.",
    inputSchema: repoPathSchema.shape,
  },
  async ({ repo_path }) => scanInputValidation(repo_path),
);

server.registerTool(
  "scan_frontend_xss",
  {
    title: "Scan Frontend XSS",
    description: "Inspect frontend rendering sinks and unsafe markdown or raw HTML usage.",
    inputSchema: repoPathSchema.shape,
  },
  async ({ repo_path }) => scanFrontendXss(repo_path),
);

server.registerTool(
  "scan_api_surface",
  {
    title: "Scan API Surface",
    description: "Enumerate routes, flag broad CORS, debug surfaces, and sensitive endpoints without clear auth hints.",
    inputSchema: repoPathSchema.shape,
  },
  async ({ repo_path }) => scanApiSurface(repo_path),
);

server.registerTool(
  "scan_deploy_posture",
  {
    title: "Scan Deploy Posture",
    description: "Inspect Docker, hosting, CI, and edge hardening signals for deployment weaknesses.",
    inputSchema: repoPathSchema.shape,
  },
  async ({ repo_path }) => scanDeployPosture(repo_path),
);

server.registerTool(
  "scan_observability_recovery",
  {
    title: "Scan Observability Recovery",
    description: "Inspect logging, alerting, abuse controls, and recovery clues.",
    inputSchema: repoPathSchema.shape,
  },
  async ({ repo_path }) => scanObservabilityRecovery(repo_path),
);

server.registerTool(
  "run_dynamic_smoke_tests",
  {
    title: "Run Dynamic Smoke Tests",
    description: "Run safe GET-based checks against a local dev server for auth exposure, headers, and verbose errors.",
    inputSchema: {
      base_url: z.string().url(),
      route_hints: z.array(z.string()).optional(),
      max_requests: z.number().int().min(1).max(20).optional(),
    },
  },
  async ({ base_url, route_hints, max_requests }) =>
    runDynamicSmokeTests(base_url, route_hints ?? [], max_requests ?? 8),
);

async function main() {
  const transport = new StdioServerTransport();
  await server.connect(transport);
}

main().catch((error) => {
  process.stderr.write(`security-vibe-audit-mcp failed: ${error instanceof Error ? error.stack ?? error.message : String(error)}\n`);
  process.exit(1);
});
