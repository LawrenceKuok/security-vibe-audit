import { execFile } from "node:child_process";
import { promisify } from "node:util";
import path from "node:path";

import { getRepoContext, type RepoContext, type RepoFile } from "./repo.js";

const execFileAsync = promisify(execFile);

export interface EvidenceItem {
  file?: string;
  line?: number;
  route?: string;
  reason: string;
  snippet?: string;
}

export interface Finding {
  title: string;
  severity: "low" | "medium" | "high" | "critical";
  confidence: number;
  category?: string;
  file?: string;
  line?: number;
  route?: string;
  summary: string;
  why_it_matters?: string;
  fix?: string;
}

export interface RouteInfo {
  method: string;
  path: string;
  file: string;
  auth_hints: string[];
}

function toLines(text: string): string[] {
  return text.split(/\r?\n/);
}

function lineNumberForIndex(text: string, index: number): number {
  return text.slice(0, index).split(/\r?\n/).length;
}

function excerptForLine(text: string, lineNumber: number): string {
  const lines = toLines(text);
  return (lines[lineNumber - 1] ?? "").trim();
}

function dedupeBy<T>(items: T[], keyFn: (item: T) => string): T[] {
  const seen = new Set<string>();
  const deduped: T[] = [];

  for (const item of items) {
    const key = keyFn(item);
    if (seen.has(key)) {
      continue;
    }
    seen.add(key);
    deduped.push(item);
  }

  return deduped;
}

function asArray(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((item): item is string => typeof item === "string") : [];
}

function packageJsonDependencies(ctx: RepoContext): Map<string, string> {
  const dependencies = new Map<string, string>();

  for (const packageJson of ctx.packageJsons) {
    for (const section of ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"]) {
      const raw = packageJson.data[section];
      if (!raw || typeof raw !== "object") {
        continue;
      }

      for (const [name, version] of Object.entries(raw as Record<string, unknown>)) {
        if (typeof version === "string") {
          dependencies.set(name, version);
        }
      }
    }
  }

  return dependencies;
}

function findTextFiles(ctx: RepoContext, matcher: (file: RepoFile) => boolean): RepoFile[] {
  return ctx.textFiles.filter((file) => file.text && matcher(file));
}

function regexMatches(
  files: RepoFile[],
  regex: RegExp,
  makeReason: (match: RegExpExecArray, file: RepoFile) => string,
): EvidenceItem[] {
  const matches: EvidenceItem[] = [];

  for (const file of files) {
    if (!file.text) {
      continue;
    }

    const expression = new RegExp(regex.source, regex.flags.includes("g") ? regex.flags : `${regex.flags}g`);
    let match: RegExpExecArray | null;
    while ((match = expression.exec(file.text))) {
      const line = lineNumberForIndex(file.text, match.index);
      matches.push({
        file: file.relPath,
        line,
        reason: makeReason(match, file),
        snippet: excerptForLine(file.text, line),
      });
    }
  }

  return matches;
}

function authHintsForContent(text: string): string[] {
  const hints: string[] = [];
  const checks: Array<[RegExp, string]> = [
    [/\b(getServerSession|requireAuth|auth\(|withAuth|verifyAuth|clerkMiddleware)\b/i, "auth middleware or session helper"],
    [/\b(role|isAdmin|requireRole|adminOnly|authorize)\b/i, "role or authorization keyword"],
    [/\b(rateLimit|ratelimit|throttle|slowDown)\b/i, "rate limiting keyword"],
    [/\b(cookie|session|jwt|token)\b/i, "session or token keyword"],
  ];

  for (const [regex, label] of checks) {
    if (regex.test(text)) {
      hints.push(label);
    }
  }

  return hints;
}

function routePathFromNextApp(file: RepoFile): string | null {
  const match = file.relPath.match(/(?:^|\/)(?:src\/)?app\/api\/(.+)\/route\.[^.]+$/);
  if (!match) {
    return null;
  }

  return `/api/${match[1]}`
    .replace(/\/page$/, "")
    .replace(/\[(\.\.\.)?([^\]]+)\]/g, (_full, rest, name) => (rest ? `:${name}*` : `:${name}`));
}

function routePathFromNextPages(file: RepoFile): string | null {
  const match = file.relPath.match(/(?:^|\/)(?:src\/)?pages\/api\/(.+)\.[^.]+$/);
  if (!match) {
    return null;
  }

  return `/api/${match[1].replace(/index$/, "").replace(/\[(\.\.\.)?([^\]]+)\]/g, (_full, rest, name) => (rest ? `:${name}*` : `:${name}`))}`
    .replace(/\/+$/, "")
    .replace(/^$/, "/api");
}

export function enumerateRoutes(ctx: RepoContext): RouteInfo[] {
  const routes: RouteInfo[] = [];

  for (const file of ctx.textFiles) {
    if (!file.text) {
      continue;
    }

    const nextAppPath = routePathFromNextApp(file);
    if (nextAppPath) {
      const methodMatches = [...file.text.matchAll(/export\s+(?:async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD)\b/g)];
      const methods = methodMatches.length > 0 ? methodMatches.map((match) => match[1]) : ["GET"];
      for (const method of methods) {
        routes.push({
          method,
          path: nextAppPath,
          file: file.relPath,
          auth_hints: authHintsForContent(file.text),
        });
      }
      continue;
    }

    const nextPagesPath = routePathFromNextPages(file);
    if (nextPagesPath) {
      routes.push({
        method: "ANY",
        path: nextPagesPath,
        file: file.relPath,
        auth_hints: authHintsForContent(file.text),
      });
    }

    const regexes: Array<[RegExp, (match: RegExpExecArray) => RouteInfo]> = [
      [
        /\b(?:app|router|server|fastify)\.(get|post|put|patch|delete|options|head|all)\(\s*["'`]([^"'`]+)["'`]/g,
        (match) => ({
          method: match[1].toUpperCase(),
          path: match[2],
          file: file.relPath,
          auth_hints: authHintsForContent(file.text!),
        }),
      ],
      [
        /@(Get|Post|Put|Patch|Delete|Options|Head)\(\s*["'`]([^"'`]+)["'`]\s*\)/g,
        (match) => ({
          method: match[1].toUpperCase(),
          path: match[2],
          file: file.relPath,
          auth_hints: authHintsForContent(file.text!),
        }),
      ],
      [
        /@(app|router)\.(get|post|put|patch|delete|options|head)\(\s*["'`]([^"'`]+)["'`]/g,
        (match) => ({
          method: match[2].toUpperCase(),
          path: match[3],
          file: file.relPath,
          auth_hints: authHintsForContent(file.text!),
        }),
      ],
    ];

    for (const [regex, formatter] of regexes) {
      let match: RegExpExecArray | null;
      while ((match = regex.exec(file.text))) {
        routes.push(formatter(match));
      }
    }
  }

  return dedupeBy(routes, (route) => `${route.method}:${route.path}:${route.file}`);
}

function detectStack(ctx: RepoContext): Record<string, unknown> {
  const dependencies = packageJsonDependencies(ctx);
  const frameworks: string[] = [];
  const data_layers: string[] = [];
  const deployment: string[] = [];
  const auth_models: string[] = [];
  const languages = new Set<string>();

  for (const file of ctx.files) {
    switch (file.extension) {
      case ".ts":
      case ".tsx":
      case ".js":
      case ".jsx":
        languages.add("TypeScript/JavaScript");
        break;
      case ".py":
        languages.add("Python");
        break;
      case ".rb":
        languages.add("Ruby");
        break;
      case ".php":
        languages.add("PHP");
        break;
      case ".go":
        languages.add("Go");
        break;
      case ".rs":
        languages.add("Rust");
        break;
      case ".java":
      case ".kt":
        languages.add("JVM");
        break;
      default:
        break;
    }
  }

  const frameworkDeps: Array<[string, string]> = [
    ["next", "Next.js"],
    ["react", "React"],
    ["vite", "Vite"],
    ["express", "Express"],
    ["fastify", "Fastify"],
    ["@nestjs/core", "NestJS"],
    ["hono", "Hono"],
    ["@remix-run/node", "Remix"],
    ["svelte", "Svelte"],
    ["nuxt", "Nuxt"],
    ["django", "Django"],
    ["flask", "Flask"],
    ["fastapi", "FastAPI"],
    ["rails", "Rails"],
    ["laravel", "Laravel"],
  ];

  for (const [dependency, label] of frameworkDeps) {
    if (dependencies.has(dependency)) {
      frameworks.push(label);
    }
  }

  const dataDeps: Array<[string, string]> = [
    ["@prisma/client", "Prisma"],
    ["drizzle-orm", "Drizzle"],
    ["mongoose", "Mongoose"],
    ["sequelize", "Sequelize"],
    ["typeorm", "TypeORM"],
    ["knex", "Knex"],
    ["pg", "Postgres client"],
    ["mysql2", "MySQL client"],
    ["better-sqlite3", "SQLite"],
    ["supabase", "Supabase"],
    ["firebase", "Firebase"],
  ];

  for (const [dependency, label] of dataDeps) {
    if (dependencies.has(dependency)) {
      data_layers.push(label);
    }
  }

  const authDeps: Array<[string, string]> = [
    ["next-auth", "NextAuth session auth"],
    ["@clerk/nextjs", "Clerk hosted auth"],
    ["jsonwebtoken", "JWT token auth"],
    ["lucia", "Lucia auth"],
    ["passport", "Passport auth"],
    ["firebase-admin", "Firebase admin auth"],
    ["@supabase/supabase-js", "Supabase auth"],
  ];

  for (const [dependency, label] of authDeps) {
    if (dependencies.has(dependency)) {
      auth_models.push(label);
    }
  }

  const deployFiles: Array<[RegExp, string]> = [
    [/vercel\.json$/i, "Vercel"],
    [/netlify\.toml$/i, "Netlify"],
    [/fly\.toml$/i, "Fly.io"],
    [/render\.(yaml|yml)$/i, "Render"],
    [/dockerfile$/i, "Docker"],
    [/docker-compose/i, "Docker Compose"],
    [/nginx/i, "Nginx"],
    [/\.github\/workflows\//i, "GitHub Actions"],
  ];

  for (const file of ctx.files) {
    for (const [regex, label] of deployFiles) {
      if (regex.test(file.relPath)) {
        deployment.push(label);
      }
    }
  }

  return {
    languages: [...languages],
    frameworks: dedupeBy(frameworks, (item) => item),
    data_layers: dedupeBy(data_layers, (item) => item),
    deployment: dedupeBy(deployment, (item) => item),
    auth_models: dedupeBy(auth_models, (item) => item),
  };
}

function highValueFiles(ctx: RepoContext): string[] {
  const ranked = ctx.files
    .filter((file) =>
      /(auth|session|token|login|password|middleware|route|api|admin|config|env|prisma|drizzle|schema|docker|vercel|netlify|render|workflow)/i.test(
        file.relPath,
      ),
    )
    .map((file) => ({
      file: file.relPath,
      score: /(auth|session|password|middleware|admin|route|api)/i.test(file.relPath) ? 2 : 1,
    }))
    .sort((left, right) => right.score - left.score || left.file.localeCompare(right.file))
    .slice(0, 20)
    .map((item) => item.file);

  return ranked;
}

function authPointFiles(ctx: RepoContext): string[] {
  const points = findTextFiles(
    ctx,
    (file) => /(auth|login|session|token|password|reset|middleware)/i.test(file.relPath),
  )
    .slice(0, 20)
    .map((file) => file.relPath);

  return points;
}

function classifySeverity(level: number): Finding["severity"] {
  if (level >= 0.9) {
    return "critical";
  }
  if (level >= 0.75) {
    return "high";
  }
  if (level >= 0.5) {
    return "medium";
  }
  return "low";
}

function findRateLimitSignals(ctx: RepoContext): EvidenceItem[] {
  return regexMatches(ctx.textFiles, /\b(rateLimit|ratelimit|slowDown|throttle|upstash\/ratelimit)\b/gi, () => "Rate limiting keyword found");
}

function routeSecurityKeyword(pathname: string): boolean {
  return /(admin|billing|invoice|export|user|users|account|tenant|workspace|org|organization|project|target|internal|debug)/i.test(
    pathname,
  );
}

function hasValidationKeywords(text: string): boolean {
  return /\b(zod|joi|yup|valibot|superstruct|class-validator|pydantic|marshmallow|schema)\b/i.test(text);
}

function hasOwnershipKeywords(text: string): boolean {
  return /\b(userId|ownerId|orgId|tenantId|workspaceId|accountId|companyId|session\.user|currentUser|auth\.user|getServerSession|requireAuth)\b/i.test(
    text,
  );
}

function hasAdminKeywords(text: string): boolean {
  return /\b(isAdmin|adminOnly|requireRole|role\s*===|permission|authorize|rbac)\b/i.test(text);
}

function summarizeEvidence(items: EvidenceItem[], limit = 3): string {
  if (items.length === 0) {
    return "No concrete evidence found.";
  }

  return items
    .slice(0, limit)
    .map((item) => {
      const target = item.file ? `${item.file}${item.line ? `:${item.line}` : ""}` : item.route ?? "unknown";
      return `${target} - ${item.reason}`;
    })
    .join("; ");
}

function response(summary: string, payload: Record<string, unknown>) {
  return {
    content: [{ type: "text" as const, text: summary }],
    structuredContent: payload,
  };
}

export async function scanRepoStructure(repoPath: string) {
  const ctx = await getRepoContext(repoPath);
  const routes = enumerateRoutes(ctx);
  const stackSummary = detectStack(ctx);
  const likelyAuthPoints = authPointFiles(ctx);
  const highValue = highValueFiles(ctx);

  const summary = `Detected ${routes.length} route candidates across ${ctx.textFiles.length} scanned text files. Framework hints: ${(
    stackSummary.frameworks as string[]
  ).join(", ") || "none obvious"}.`;

  return response(summary, {
    summary,
    stack_summary: stackSummary,
    route_map: routes,
    likely_auth_points: likelyAuthPoints,
    high_value_files: highValue,
    coverage: {
      files_scanned: ctx.textFiles.length,
      total_files_seen: ctx.files.length,
      routes_detected: routes.length,
    },
    limits: ctx.limits,
  });
}

export async function scanDependencies(repoPath: string, manifestPaths: string[] = [], includeAudit = false) {
  const ctx = await getRepoContext(repoPath);
  const deps = packageJsonDependencies(ctx);
  const manifests =
    manifestPaths.length > 0
      ? manifestPaths
      : ctx.files
          .map((file) => file.relPath)
          .filter((file) =>
            /(package\.json|package-lock\.json|pnpm-lock\.yaml|yarn\.lock|requirements\.txt|pyproject\.toml|pipfile|cargo\.toml|cargo\.lock|gemfile)$/i.test(
              file,
            ),
          );

  const riskTable: Array<Record<string, unknown>> = [];
  const abandonedPackages: string[] = [];
  const riskyScripts: string[] = [];
  const criticalOrHigh: Array<Record<string, unknown>> = [];
  const limits = [...ctx.limits];

  const packageJson = ctx.packageJsons[0]?.data;
  if (packageJson && typeof packageJson.scripts === "object" && packageJson.scripts) {
    for (const [name, value] of Object.entries(packageJson.scripts as Record<string, unknown>)) {
      if (/(preinstall|postinstall|prepare)/i.test(name) && typeof value === "string") {
        riskyScripts.push(`${name}: ${value}`);
      }
    }
  }

  const knownAbandoned = new Set(["request", "node-sass", "left-pad"]);
  const sensitivePackages = new Set(["jsonwebtoken", "marked", "markdown-it", "serialize-javascript", "vm2"]);

  for (const [name, version] of deps.entries()) {
    const reasons: string[] = [];
    let risk = "info";

    if (/^\*|latest|github:|git\+|file:|link:|workspace:/i.test(version)) {
      reasons.push("Version spec is broad or non-registry-based.");
      risk = "medium";
    }

    if (knownAbandoned.has(name)) {
      reasons.push("Package is widely considered abandoned or legacy.");
      risk = "high";
      abandonedPackages.push(name);
    }

    if (sensitivePackages.has(name)) {
      reasons.push("Security-sensitive package; ensure it is current and intentionally used.");
      risk = risk === "high" ? "high" : "medium";
    }

    if (reasons.length > 0) {
      riskTable.push({
        package: name,
        version,
        ecosystem: "npm",
        risk,
        reasons,
      });
    }
  }

  if (deps.size > 200) {
    riskTable.push({
      package: "dependency-count",
      version: deps.size,
      ecosystem: "meta",
      risk: "medium",
      reasons: ["Large package footprint increases supply-chain review surface."],
    });
  }

  if (includeAudit) {
    try {
      const { stdout } = await execFileAsync("npm", ["audit", "--json"], {
        cwd: repoPath,
        maxBuffer: 8 * 1024 * 1024,
      });
      const parsed = JSON.parse(stdout) as Record<string, unknown>;
      const vulnerabilities = parsed.vulnerabilities as Record<string, { severity?: string; via?: unknown[] }> | undefined;

      if (vulnerabilities) {
        for (const [name, info] of Object.entries(vulnerabilities)) {
          const severity = info.severity ?? "unknown";
          if (severity === "high" || severity === "critical") {
            criticalOrHigh.push({
              package: name,
              severity,
              via: Array.isArray(info.via) ? info.via.length : 0,
            });
          }
        }
      }
    } catch (error) {
      limits.push(`npm audit did not complete cleanly: ${(error as Error).message}`);
    }
  } else {
    limits.push("No external vulnerability database was queried. Findings are heuristic unless include_audit=true.");
  }

  const summary = `Parsed ${manifests.length} manifest or lock files and flagged ${riskTable.length} dependency risks.`;

  return response(summary, {
    summary,
    package_risk_table: riskTable,
    critical_or_high: criticalOrHigh,
    abandoned_packages: dedupeBy(abandonedPackages, (item) => item),
    risky_scripts: riskyScripts,
    coverage: {
      manifests_considered: manifests.length,
      packages_seen: deps.size,
    },
    limits,
  });
}

export async function scanSecrets(repoPath: string, fileGlobs: string[] = []) {
  const ctx = await getRepoContext(repoPath);
  const limits = [...ctx.limits];
  const scopedFiles =
    fileGlobs.length > 0
      ? findTextFiles(ctx, (file) => fileGlobs.some((glob) => file.relPath.includes(glob)))
      : ctx.textFiles;

  const secretPatterns: Array<{
    regex: RegExp;
    type: string;
    severity: Finding["severity"];
    reason: string;
  }> = [
    { regex: /AKIA[0-9A-Z]{16}/g, type: "AWS access key", severity: "high", reason: "AWS access key pattern detected." },
    { regex: /ghp_[A-Za-z0-9]{36}/g, type: "GitHub token", severity: "high", reason: "GitHub personal access token pattern detected." },
    { regex: /AIza[0-9A-Za-z\-_]{35}/g, type: "Google API key", severity: "medium", reason: "Google API key pattern detected." },
    { regex: /sk_(live|test)_[0-9A-Za-z]{16,}/g, type: "Stripe key", severity: "high", reason: "Stripe secret key pattern detected." },
    { regex: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g, type: "Private key", severity: "critical", reason: "Private key material detected." },
    { regex: /(SUPABASE_SERVICE_ROLE_KEY|SERVICE_ROLE_KEY)\s*[:=]\s*["'][^"']+["']/g, type: "Service role key", severity: "critical", reason: "Service role credential detected." },
    { regex: /(DATABASE_URL|POSTGRES_URL|MYSQL_URL)\s*[:=]\s*["'][^"']+["']/g, type: "Database credential", severity: "high", reason: "Database connection string with credentials detected." },
  ];

  const findings: Array<Record<string, unknown>> = [];
  for (const file of scopedFiles) {
    if (!file.text) {
      continue;
    }

    for (const pattern of secretPatterns) {
      const expression = new RegExp(pattern.regex.source, pattern.regex.flags.includes("g") ? pattern.regex.flags : `${pattern.regex.flags}g`);
      let match: RegExpExecArray | null;
      while ((match = expression.exec(file.text))) {
        const line = lineNumberForIndex(file.text, match.index);
        findings.push({
          file: file.relPath,
          line,
          secret_type: pattern.type,
          severity: pattern.severity,
          why_it_matters: pattern.reason,
          snippet: excerptForLine(file.text, line),
        });
      }
    }
  }

  const envFiles = ctx.files.filter((file) => path.basename(file.relPath).startsWith(".env")).map((file) => file.relPath);
  const summary = findings.length
    ? `Detected ${findings.length} likely secret exposures across ${dedupeBy(
        findings.map((item) => `${item.file}:${item.line}`),
        (item) => item,
      ).length} locations.`
    : `No obvious secrets matched the built-in patterns across ${scopedFiles.length} scanned files.`;

  if (envFiles.length > 0) {
    limits.push(`Repo contains environment files: ${envFiles.slice(0, 5).join(", ")}`);
  }

  return response(summary, {
    summary,
    findings,
    coverage: {
      files_scanned: scopedFiles.length,
      env_files_seen: envFiles,
    },
    limits,
  });
}

export async function scanAuthPatterns(repoPath: string, authFiles: string[] = []) {
  const ctx = await getRepoContext(repoPath);
  const files =
    authFiles.length > 0
      ? findTextFiles(ctx, (file) => authFiles.includes(file.relPath))
      : findTextFiles(ctx, (file) => /(auth|login|session|token|password|reset|middleware|sign-?in|sign-?up)/i.test(file.relPath));
  const allFiles = authFiles.length > 0 ? files : ctx.textFiles;
  const rateLimitSignals = findRateLimitSignals(ctx);

  const jwtStorage = regexMatches(
    allFiles,
    /\b(localStorage|sessionStorage)\.(setItem|getItem)\([^)]*(token|jwt|auth)/gi,
    () => "Token material is stored in browser storage.",
  );
  const insecureCookies = regexMatches(
    files,
    /\b(?:res\.)?cookie\([^)]*\)/gi,
    () => "Cookie is set without obvious secure flags nearby.",
  ).filter((item) => {
    const file = files.find((candidate) => candidate.relPath === item.file);
    return file?.text ? !/\bhttpOnly\b/i.test(file.text) || !/\bsecure\b/i.test(file.text) || !/\bsameSite\b/i.test(file.text) : false;
  });
  const jwtWithoutExpiry = findTextFiles(ctx, (file) => /jwt|token/i.test(file.relPath) || /\bjsonwebtoken\b/i.test(file.text ?? ""))
    .filter((file) => file.text && /\b(sign|jwt\.sign|createToken)\b/i.test(file.text) && !/\b(expiresIn|maxAge|exp)\b/i.test(file.text))
    .map((file) => ({
      file: file.relPath,
      reason: "Token creation appears without obvious expiry settings.",
    }));
  const weakReset = findTextFiles(ctx, (file) => /(reset|forgot)/i.test(file.relPath))
    .filter((file) => file.text && /\btoken\b/i.test(file.text) && !/\b(expir|ttl|maxAge)\b/i.test(file.text))
    .map((file) => ({
      file: file.relPath,
      reason: "Password reset flow references tokens without obvious expiry handling.",
    }));
  const passwordHashingSignals = regexMatches(ctx.textFiles, /\b(bcrypt|argon2|scrypt|pbkdf2)\b/gi, () => "Password hashing library reference found.");
  const mfaSignals = regexMatches(ctx.textFiles, /\b(webauthn|passkey|totp|otp|authenticator|2fa|mfa)\b/gi, () => "MFA-related keyword found.");

  const findings: Finding[] = [];
  if (jwtStorage.length > 0) {
    findings.push({
      title: "JWT or auth token stored in browser storage",
      severity: "high",
      confidence: 0.92,
      category: "Authentication",
      file: jwtStorage[0].file,
      line: jwtStorage[0].line,
      summary: "JWT or session-like token is persisted in localStorage or sessionStorage.",
      why_it_matters: "Browser-accessible tokens are exposed to XSS and extension leakage.",
      fix: "Prefer httpOnly secure cookies or short-lived tokens with strict rotation.",
    });
  }

  if (insecureCookies.length > 0) {
    findings.push({
      title: "Session cookie flags look incomplete",
      severity: "high",
      confidence: 0.78,
      category: "Authentication",
      file: insecureCookies[0].file,
      line: insecureCookies[0].line,
      summary: "Cookie-setting code appears without all of httpOnly, secure, and sameSite.",
      why_it_matters: "Weak cookie flags increase exposure to script access, cross-site requests, and downgrade risks.",
      fix: "Set httpOnly, secure, and an intentional sameSite policy on auth cookies.",
    });
  }

  if (rateLimitSignals.length === 0 && files.some((file) => /login|signin|auth/i.test(file.relPath))) {
    findings.push({
      title: "No obvious login rate limiting",
      severity: "medium",
      confidence: 0.68,
      category: "Authentication",
      summary: "Login or auth routes exist but no clear rate limiting signal was found.",
      why_it_matters: "Brute-force and credential-stuffing attacks are cheaper when auth endpoints are unthrottled.",
      fix: "Add route-level rate limiting and failed-login detection for sign-in flows.",
    });
  }

  const summary = `Auth scan found ${findings.length} likely weaknesses. Password hashing signals: ${passwordHashingSignals.length}. MFA signals: ${mfaSignals.length}.`;

  return response(summary, {
    summary,
    auth_weaknesses: findings,
    evidence: {
      jwt_storage: jwtStorage,
      insecure_cookies: insecureCookies,
      jwt_without_expiry: jwtWithoutExpiry,
      weak_reset_flow: weakReset,
      password_hashing_signals: passwordHashingSignals,
      rate_limit_signals: rateLimitSignals,
      mfa_signals: mfaSignals,
    },
    coverage: {
      auth_files_scanned: files.length,
    },
    limits: ctx.limits,
  });
}

export async function scanAuthorizationPaths(repoPath: string) {
  const ctx = await getRepoContext(repoPath);
  const routes = enumerateRoutes(ctx);
  const findings: Finding[] = [];
  const evidence: EvidenceItem[] = [];

  const relevantRoutes = routes.filter(
    (route) => /[:\[]id|admin|billing|account|user|users|org|tenant|workspace|project|target|invoice/i.test(route.path),
  );

  for (const route of relevantRoutes) {
    const file = ctx.textFiles.find((candidate) => candidate.relPath === route.file);
    if (!file?.text) {
      continue;
    }

    const hasDataAccess = /\b(findUnique|findFirst|findById|findOne|db\.|prisma\.|sequelize\.|select\s+.+\s+from)\b/i.test(file.text);
    const ownership = hasOwnershipKeywords(file.text);
    const authSignal = authHintsForContent(file.text).length > 0;

    if ((/:\w+/.test(route.path) || /\[[^\]]+\]/.test(route.path)) && hasDataAccess && !ownership) {
      findings.push({
        title: "Likely IDOR or missing tenant scoping",
        severity: routeSecurityKeyword(route.path) ? "critical" : "high",
        confidence: 0.84,
        category: "Authorization and tenant isolation",
        file: route.file,
        route: `${route.method} ${route.path}`,
        summary: "Dynamic route fetches data without obvious ownership or tenant guards.",
        why_it_matters: "Changing identifiers may reveal or mutate another tenant or user record.",
        fix: "Scope every record fetch and mutation by current user, tenant, or organization identifiers.",
      });
      evidence.push({
        file: route.file,
        route: `${route.method} ${route.path}`,
        reason: "Dynamic route plus direct data access without ownership keywords.",
      });
    }

    if (/admin/i.test(route.path) && !hasAdminKeywords(file.text)) {
      findings.push({
        title: "Admin-looking route without clear role enforcement",
        severity: "high",
        confidence: 0.72,
        category: "Authorization and tenant isolation",
        file: route.file,
        route: `${route.method} ${route.path}`,
        summary: "Admin or privileged route lacks obvious role or permission checks.",
        why_it_matters: "Privileged surfaces are risky when authorization is implicit or only front-end enforced.",
        fix: "Add explicit server-side role checks before handling admin routes.",
      });
      evidence.push({
        file: route.file,
        route: `${route.method} ${route.path}`,
        reason: "Admin-looking route with no role-enforcement keywords.",
      });
    }

    if (routeSecurityKeyword(route.path) && !authSignal) {
      findings.push({
        title: "Sensitive-looking route without clear auth guard",
        severity: "medium",
        confidence: 0.65,
        category: "Authorization and tenant isolation",
        file: route.file,
        route: `${route.method} ${route.path}`,
        summary: "Route name suggests customer or admin data, but no obvious auth guard is present in the handler.",
        why_it_matters: "Vibe-coded apps often depend on front-end checks instead of server-side authorization.",
        fix: "Require authenticated context and centralize authz enforcement in the handler or middleware.",
      });
    }
  }

  const summary = `Authorization scan reviewed ${relevantRoutes.length} sensitive or dynamic routes and produced ${findings.length} likely findings.`;

  return response(summary, {
    summary,
    likely_idors: findings,
    evidence,
    coverage: {
      routes_considered: relevantRoutes.length,
      total_routes_seen: routes.length,
    },
    limits: ctx.limits,
  });
}

export async function scanInputValidation(repoPath: string) {
  const ctx = await getRepoContext(repoPath);
  const riskyFiles = findTextFiles(
    ctx,
    (file) => /\.(ts|tsx|js|jsx|py|rb|php|go)$/.test(file.relPath) || /route\./i.test(file.relPath),
  );

  const sqlMatches = regexMatches(
    riskyFiles,
    /\b(queryRawUnsafe|sequelize\.query|cursor\.execute|execute\(|query\()\b|SELECT\s+.+\$\{/gi,
    () => "Potential raw query or interpolated SQL path found.",
  );
  const commandMatches = regexMatches(
    riskyFiles,
    /\b(exec|execSync|spawn|spawnSync|system|popen|subprocess\.run|subprocess\.Popen)\b/gi,
    () => "Command execution primitive found.",
  );
  const deserializationMatches = regexMatches(
    riskyFiles,
    /\b(yaml\.load|pickle\.loads|marshal\.loads|unserialize)\b/gi,
    () => "Unsafe deserialization helper found.",
  );

  const inputFiles = riskyFiles.filter(
    (file) =>
      file.text &&
      /\b(req\.body|request\.body|await\s+request\.json\(|ctx\.request\.body|params\.|searchParams|getQuery|formData\()\b/i.test(file.text),
  );
  const validatedFiles = inputFiles.filter((file) => file.text && hasValidationKeywords(file.text));
  const weakValidationFiles = inputFiles.filter((file) => file.text && !hasValidationKeywords(file.text));

  const findings: Finding[] = [];
  if (sqlMatches.length > 0) {
    findings.push({
      title: "Raw query or SQL interpolation path found",
      severity: "high",
      confidence: 0.8,
      category: "Input handling and injection risk",
      file: sqlMatches[0].file,
      line: sqlMatches[0].line,
      summary: "Application code contains a raw query path that deserves injection review.",
      why_it_matters: "Untrusted input can become SQL if parameterization is missing or bypassed.",
      fix: "Use parameterized queries or ORM-safe APIs and validate all user-controlled inputs.",
    });
  }

  if (commandMatches.length > 0) {
    findings.push({
      title: "Shell or process execution path found",
      severity: "high",
      confidence: 0.78,
      category: "Input handling and injection risk",
      file: commandMatches[0].file,
      line: commandMatches[0].line,
      summary: "Backend code invokes command execution primitives.",
      why_it_matters: "User-controlled input near shell execution can become command injection quickly.",
      fix: "Avoid shell execution when possible; otherwise use fixed argument arrays and strict validation.",
    });
  }

  if (weakValidationFiles.length > 0) {
    findings.push({
      title: "Request parsing without obvious schema validation",
      severity: "medium",
      confidence: 0.67,
      category: "Input handling and injection risk",
      file: weakValidationFiles[0].relPath,
      summary: "Route or handler code consumes request input without a clear schema validation library.",
      why_it_matters: "Frontend validation is not a trust boundary and malformed input often reaches sensitive code paths.",
      fix: "Add server-side schemas at request boundaries and reject unexpected fields.",
    });
  }

  const summary = `Input-validation scan found ${findings.length} likely findings across ${inputFiles.length} input-handling files.`;

  return response(summary, {
    summary,
    injection_findings: findings,
    evidence: {
      raw_query_paths: sqlMatches,
      command_execution_paths: commandMatches,
      unsafe_deserialization_paths: deserializationMatches,
      weak_validation_files: weakValidationFiles.map((file) => file.relPath),
    },
    validation_coverage_estimate: {
      input_files: inputFiles.length,
      validated_files: validatedFiles.length,
      weak_validation_files: weakValidationFiles.length,
    },
    limits: ctx.limits,
  });
}

export async function scanFrontendXss(repoPath: string) {
  const ctx = await getRepoContext(repoPath);
  const frontendFiles = findTextFiles(
    ctx,
    (file) => /\.(tsx|jsx|html|vue|svelte|mdx|js|ts)$/.test(file.relPath),
  );

  const sinkMatches = [
    ...regexMatches(frontendFiles, /\bdangerouslySetInnerHTML\b/g, () => "React dangerous HTML rendering sink found."),
    ...regexMatches(frontendFiles, /\binnerHTML\s*=/g, () => "Direct DOM innerHTML assignment found."),
    ...regexMatches(frontendFiles, /\{@html\b/g, () => "Svelte raw HTML rendering found."),
    ...regexMatches(frontendFiles, /\bv-html\b/g, () => "Vue raw HTML binding found."),
  ];
  const markdownMatches = regexMatches(frontendFiles, /\b(marked|markdown-it|remark-html|showdown)\b/gi, () => "Markdown rendering library found.");
  const sanitizationSignals = regexMatches(frontendFiles, /\b(DOMPurify|sanitizeHtml|xss)\b/gi, () => "Sanitization library signal found.");

  const findings: Finding[] = [];
  if (sinkMatches.length > 0) {
    findings.push({
      title: "Raw HTML rendering sink present in frontend code",
      severity: "high",
      confidence: 0.88,
      category: "Cross-site scripting and frontend trust",
      file: sinkMatches[0].file,
      line: sinkMatches[0].line,
      summary: "Frontend code uses a raw HTML sink.",
      why_it_matters: "If attacker-controlled content reaches this sink, stored or reflected XSS becomes plausible.",
      fix: "Remove the sink or enforce strict sanitization before rendering HTML.",
    });
  }

  if (markdownMatches.length > 0 && sanitizationSignals.length === 0) {
    findings.push({
      title: "Markdown rendering without obvious sanitization",
      severity: "medium",
      confidence: 0.72,
      category: "Cross-site scripting and frontend trust",
      file: markdownMatches[0].file,
      line: markdownMatches[0].line,
      summary: "Markdown rendering library is present without a nearby sanitization signal.",
      why_it_matters: "User-authored markdown often becomes HTML, and unsafe rendering can lead to XSS.",
      fix: "Add explicit HTML sanitization and restrict markdown features that permit raw HTML.",
    });
  }

  const summary = `Frontend XSS scan found ${findings.length} likely findings and ${sinkMatches.length} raw rendering sinks.`;

  return response(summary, {
    summary,
    xss_exposure_list: findings,
    evidence: {
      raw_html_sinks: sinkMatches,
      markdown_renderers: markdownMatches,
      sanitization_signals: sanitizationSignals,
    },
    limits: ctx.limits,
  });
}

export async function scanApiSurface(repoPath: string) {
  const ctx = await getRepoContext(repoPath);
  const routes = enumerateRoutes(ctx);
  const corsMatches = regexMatches(
    ctx.textFiles,
    /(Access-Control-Allow-Origin\s*[:=]\s*["']\*["']|origin\s*:\s*["']\*["'])/gi,
    () => "Broad CORS configuration found.",
  );
  const debugMatches = routes.filter((route) => /(debug|metrics|playground|graphiql|graphql|health|internal)/i.test(route.path));
  const verboseErrors = regexMatches(
    ctx.textFiles,
    /\b(err\.stack|error\.stack|stack:\s*error|res\.status\(\s*500\s*\)\.json\([^)]*error)/gi,
    () => "Verbose error handling pattern found.",
  );

  const endpointExposureMap = routes.slice(0, 200).map((route) => ({
    method: route.method,
    path: route.path,
    file: route.file,
    auth_required: route.auth_hints.some((hint) => /auth|session/.test(hint)),
    rate_limited: route.auth_hints.some((hint) => /rate limiting/.test(hint)),
    sensitive: routeSecurityKeyword(route.path),
  }));

  const findings: Finding[] = [];
  const unauthenticatedSensitive = endpointExposureMap.filter((route) => route.sensitive && !route.auth_required);
  if (unauthenticatedSensitive.length > 0) {
    findings.push({
      title: "Sensitive endpoint without clear auth requirement",
      severity: "high",
      confidence: 0.76,
      category: "API and backend exposure",
      file: unauthenticatedSensitive[0].file,
      route: `${unauthenticatedSensitive[0].method} ${unauthenticatedSensitive[0].path}`,
      summary: "Route name suggests sensitive data or actions, but the handler lacks clear auth hints.",
      why_it_matters: "Public or weakly protected APIs are common in vibe-coded apps and easy to abuse.",
      fix: "Require auth and server-side authorization checks before accessing sensitive routes.",
    });
  }

  if (corsMatches.length > 0) {
    findings.push({
      title: "Broad CORS policy detected",
      severity: "medium",
      confidence: 0.8,
      category: "API and backend exposure",
      file: corsMatches[0].file,
      line: corsMatches[0].line,
      summary: "CORS appears to allow all origins.",
      why_it_matters: "Wide-open CORS can enable untrusted frontends to reach APIs from browsers.",
      fix: "Restrict origins to the known application domains and review credential settings.",
    });
  }

  const summary = `API scan mapped ${routes.length} routes and found ${findings.length} likely exposure issues.`;

  return response(summary, {
    summary,
    endpoint_exposure_map: endpointExposureMap,
    findings,
    evidence: {
      broad_cors: corsMatches,
      debug_endpoints: debugMatches,
      verbose_errors: verboseErrors,
    },
    limits: ctx.limits,
  });
}

export async function scanDeployPosture(repoPath: string) {
  const ctx = await getRepoContext(repoPath);
  const deployFiles = findTextFiles(
    ctx,
    (file) => /(dockerfile|docker-compose|vercel\.json|netlify\.toml|fly\.toml|render\.(yml|yaml)|nginx|\.github\/workflows\/)/i.test(file.relPath),
  );

  const headerSignals = regexMatches(
    ctx.textFiles,
    /\b(Content-Security-Policy|Strict-Transport-Security|X-Frame-Options|X-Content-Type-Options)\b/gi,
    (match) => `${match[1]} header configuration found.`,
  );
  const insecureDocker = regexMatches(
    deployFiles,
    /\bUSER\s+root\b|--privileged|chmod\s+777|:latest\b/gi,
    () => "Potentially weak container or deploy setting found.",
  );
  const copiedEnv = regexMatches(deployFiles, /COPY\s+.*\.env|cp\s+.*\.env/gi, () => "Deploy configuration references copying .env files.");

  const findings: Finding[] = [];
  if (headerSignals.length === 0 && ctx.files.some((file) => /\.(tsx|jsx|html)$/.test(file.relPath))) {
    findings.push({
      title: "No obvious browser hardening headers configured",
      severity: "medium",
      confidence: 0.63,
      category: "Infrastructure and deployment posture",
      summary: "CSP, HSTS, or related hardening headers were not obvious in the repo.",
      why_it_matters: "Missing browser hardening makes XSS and downgrade issues easier to exploit in production.",
      fix: "Add CSP, HSTS, X-Frame-Options, and X-Content-Type-Options at the edge or app server.",
    });
  }

  if (insecureDocker.length > 0) {
    findings.push({
      title: "Container or deploy config contains weak defaults",
      severity: "medium",
      confidence: 0.78,
      category: "Infrastructure and deployment posture",
      file: insecureDocker[0].file,
      line: insecureDocker[0].line,
      summary: "Deployment config includes patterns like root users, broad permissions, or mutable image tags.",
      why_it_matters: "Weak container defaults widen blast radius when the app is compromised.",
      fix: "Drop root where possible, pin images, and remove broad file permissions.",
    });
  }

  const summary = `Deploy posture scan reviewed ${deployFiles.length} infra-related files and found ${findings.length} likely hardening issues.`;

  return response(summary, {
    summary,
    deployment_hardening_findings: findings,
    evidence: {
      header_signals: headerSignals,
      insecure_container_signals: insecureDocker,
      copied_env_signals: copiedEnv,
    },
    limits: ctx.limits,
  });
}

export async function scanObservabilityRecovery(repoPath: string) {
  const ctx = await getRepoContext(repoPath);
  const auditSignals = regexMatches(ctx.textFiles, /\b(auditLog|audit_log|audit trail)\b/gi, () => "Audit log signal found.");
  const alertSignals = regexMatches(ctx.textFiles, /\b(Sentry|Datadog|Honeybadger|PagerDuty|slack webhook|alert)\b/gi, () => "Monitoring or alerting signal found.");
  const backupSignals = regexMatches(ctx.textFiles, /\b(backup|restore|pg_dump|snapshot|disaster recovery)\b/gi, () => "Backup or recovery keyword found.");
  const throttleSignals = findRateLimitSignals(ctx);
  const failedLoginSignals = regexMatches(ctx.textFiles, /\b(failed login|login failed|invalid password|lockout|account locked)\b/gi, () => "Failed-login handling signal found.");

  const findings: Finding[] = [];
  if (auditSignals.length === 0) {
    findings.push({
      title: "No obvious audit logging for sensitive actions",
      severity: "medium",
      confidence: 0.64,
      category: "Monitoring, abuse resistance, and recovery",
      summary: "The repo does not show strong audit-log signals for privileged or customer-sensitive activity.",
      why_it_matters: "You may not know who accessed or changed sensitive data after an incident.",
      fix: "Add immutable audit logs for admin, billing, export, and auth events.",
    });
  }

  if (alertSignals.length === 0) {
    findings.push({
      title: "No obvious production alerting integration",
      severity: "medium",
      confidence: 0.6,
      category: "Monitoring, abuse resistance, and recovery",
      summary: "No clear error monitoring or alerting hook was found.",
      why_it_matters: "Teams often learn about incidents from customers when monitoring is missing.",
      fix: "Add error monitoring and high-signal alerts for auth, billing, and data export failures.",
    });
  }

  if (throttleSignals.length === 0) {
    findings.push({
      title: "Abuse controls look thin",
      severity: "medium",
      confidence: 0.66,
      category: "Monitoring, abuse resistance, and recovery",
      summary: "Rate limiting or throttling signals were not obvious in the repo.",
      why_it_matters: "Spam, scraping, and credential stuffing get cheap when abuse controls are absent.",
      fix: "Add route-level throttling, IP or account heuristics, and bot abuse monitoring.",
    });
  }

  const summary = `Observability scan found ${findings.length} resilience gaps. Audit signals: ${auditSignals.length}, alerting signals: ${alertSignals.length}.`;

  return response(summary, {
    summary,
    resilience_score_evidence: {
      audit_logs: auditSignals,
      alerting: alertSignals,
      backups: backupSignals,
      throttling: throttleSignals,
      failed_login_monitoring: failedLoginSignals,
    },
    findings,
    limits: ctx.limits,
  });
}

function normalizeDynamicPath(input: string): string {
  return input
    .replace(/:\w+\*/g, "sample")
    .replace(/:\w+/g, "1")
    .replace(/\[[^\]]+\]/g, "1")
    .replace(/\/+/g, "/");
}

export async function runDynamicSmokeTests(baseUrl: string, routeHints: string[] = [], maxRequests = 8) {
  const visited: Array<Record<string, unknown>> = [];
  const findings: Finding[] = [];
  const limits: string[] = [];
  const normalizedBase = baseUrl.replace(/\/+$/, "");

  const probePaths = dedupeBy(
    [
      "/",
      "/api/health",
      "/api/me",
      "/api/admin",
      "/admin",
      "/api/users/1",
      ...routeHints.map(normalizeDynamicPath),
    ],
    (item) => item,
  ).slice(0, Math.max(1, maxRequests));

  for (const probePath of probePaths) {
    try {
      const responseValue = await fetch(`${normalizedBase}${probePath}`, {
        method: "GET",
        redirect: "follow",
        signal: AbortSignal.timeout(5000),
        headers: {
          "user-agent": "security-vibe-audit-mcp/0.1.0",
        },
      });

      const text = await responseValue.text();
      const headers = {
        "content-security-policy": responseValue.headers.get("content-security-policy"),
        "strict-transport-security": responseValue.headers.get("strict-transport-security"),
        "x-frame-options": responseValue.headers.get("x-frame-options"),
        "x-content-type-options": responseValue.headers.get("x-content-type-options"),
        "retry-after": responseValue.headers.get("retry-after"),
        "ratelimit-remaining": responseValue.headers.get("ratelimit-remaining"),
      };

      visited.push({
        path: probePath,
        status: responseValue.status,
        headers,
      });

      if (routeSecurityKeyword(probePath) && responseValue.status < 300) {
        findings.push({
          title: "Sensitive route responded successfully without authentication",
          severity: "high",
          confidence: 0.74,
          category: "API and backend exposure",
          route: `GET ${probePath}`,
          summary: "A sensitive-looking route returned a successful response to an anonymous GET request.",
          why_it_matters: "Unauthenticated access to customer or admin data is often exploitable immediately.",
          fix: "Verify auth requirements and route-level authorization on this endpoint.",
        });
      }

      if (/(stack trace|syntaxerror|sqlstate|postgres|exception:|traceback)/i.test(text)) {
        findings.push({
          title: "Dynamic check saw verbose error leakage",
          severity: "medium",
          confidence: 0.71,
          category: "API and backend exposure",
          route: `GET ${probePath}`,
          summary: "Endpoint response included stack-trace or database-error style text.",
          why_it_matters: "Verbose errors help attackers map internals and chain weaknesses faster.",
          fix: "Return sanitized production errors and log details privately.",
        });
      }
    } catch (error) {
      limits.push(`Could not fetch ${probePath}: ${(error as Error).message}`);
    }
  }

  try {
    const rateProbePath = probePaths.find((item) => /(login|auth|signin|signup)/i.test(item)) ?? "/";
    const statuses: number[] = [];
    for (let index = 0; index < 5; index += 1) {
      const probe = await fetch(`${normalizedBase}${rateProbePath}`, {
        method: "GET",
        redirect: "manual",
        signal: AbortSignal.timeout(5000),
      });
      statuses.push(probe.status);
    }

    if (!statuses.includes(429)) {
      limits.push(`No rate-limit response observed after repeated GET requests to ${rateProbePath}. This is suggestive, not proof.`);
    }
  } catch (error) {
    limits.push(`Rate-limit probe failed: ${(error as Error).message}`);
  }

  const summary = `Dynamic smoke tests hit ${visited.length} paths and produced ${findings.length} candidate findings.`;

  return response(summary, {
    summary,
    reproducible_test_results: visited,
    findings,
    limits,
  });
}
