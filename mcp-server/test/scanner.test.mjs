import test from "node:test";
import assert from "node:assert/strict";
import path from "node:path";

import { clearRepoContextCache } from "../dist/lib/repo.js";
import {
  scanAuthPatterns,
  scanAuthorizationPaths,
  scanDeployPosture,
  scanFrontendXss,
  scanRepoStructure,
  scanSecrets,
} from "../dist/lib/scanner.js";

const repoPath = path.resolve("test/fixtures/sample-app");

test.beforeEach(() => {
  clearRepoContextCache(repoPath);
});

test("scan_repo_structure detects framework and route map", async () => {
  const result = await scanRepoStructure(repoPath);
  const payload = result.structuredContent;

  assert.equal(payload.stack_summary.frameworks.includes("Next.js"), true);
  assert.equal(
    payload.route_map.some((route) => route.path === "/api/projects/:id" && route.method === "GET"),
    true,
  );
});

test("scan_auth_patterns flags browser token storage", async () => {
  const result = await scanAuthPatterns(repoPath);
  const weaknesses = result.structuredContent.auth_weaknesses;

  assert.equal(
    weaknesses.some((finding) => finding.title === "JWT or auth token stored in browser storage"),
    true,
  );
});

test("scan_authorization_paths flags missing tenant scoping", async () => {
  const result = await scanAuthorizationPaths(repoPath);
  const findings = result.structuredContent.likely_idors;

  assert.equal(findings.some((finding) => /IDOR/.test(finding.title)), true);
});

test("scan_secrets catches service-role credential patterns", async () => {
  const result = await scanSecrets(repoPath);
  const findings = result.structuredContent.findings;

  assert.equal(findings.some((finding) => finding.secret_type === "Service role key"), true);
});

test("scan_frontend_xss catches dangerous html sinks", async () => {
  const result = await scanFrontendXss(repoPath);
  const findings = result.structuredContent.xss_exposure_list;

  assert.equal(findings.some((finding) => /Raw HTML rendering sink/.test(finding.title)), true);
});

test("scan_deploy_posture catches weak container defaults", async () => {
  const result = await scanDeployPosture(repoPath);
  const findings = result.structuredContent.deployment_hardening_findings;

  assert.equal(findings.some((finding) => /weak defaults/i.test(finding.title)), true);
});
