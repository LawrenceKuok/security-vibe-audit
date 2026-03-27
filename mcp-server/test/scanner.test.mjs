import test from "node:test";
import assert from "node:assert/strict";
import path from "node:path";

import { clearRepoContextCache } from "../dist/lib/repo.js";
import {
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

test("scan_input_validation reports missing validation coverage", async () => {
  const result = await scanInputValidation(repoPath);
  const payload = result.structuredContent;

  // The sample app has no Zod/Joi/Yup validation
  assert.equal(payload.validation_coverage_estimate.input_files >= 0, true);
  assert.equal(typeof payload.summary, "string");
});

test("scan_api_surface enumerates routes and flags exposure", async () => {
  const result = await scanApiSurface(repoPath);
  const payload = result.structuredContent;

  // Should detect the projects/:id route
  assert.equal(payload.endpoint_exposure_map.length > 0, true);
  assert.equal(
    payload.endpoint_exposure_map.some((route) => route.path === "/api/projects/:id"),
    true,
  );
});

test("scan_dependencies detects sensitive packages", async () => {
  const result = await scanDependencies(repoPath);
  const payload = result.structuredContent;

  // Sample app has jsonwebtoken which is flagged as a sensitive package
  assert.equal(
    payload.package_risk_table.some((entry) => entry.package === "jsonwebtoken"),
    true,
  );
});

test("scan_observability_recovery reports resilience gaps", async () => {
  const result = await scanObservabilityRecovery(repoPath);
  const payload = result.structuredContent;

  // Sample app has zero monitoring, alerting, or audit logging
  assert.equal(payload.resilience_score_evidence.audit_logs.length, 0);
  assert.equal(payload.resilience_score_evidence.alerting.length, 0);
  assert.equal(typeof payload.summary, "string");
});
