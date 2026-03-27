import { promises as fs } from "node:fs";
import path from "node:path";

export interface RepoFile {
  absPath: string;
  relPath: string;
  extension: string;
  size: number;
  text: string | null;
}

export interface ParsedPackageJson {
  file: string;
  data: Record<string, unknown>;
}

export interface RepoContext {
  repoPath: string;
  files: RepoFile[];
  textFiles: RepoFile[];
  packageJsons: ParsedPackageJson[];
  limits: string[];
}

const MAX_FILES = 5000;
const MAX_TEXT_FILES = 1500;
const MAX_TEXT_FILE_BYTES = 1024 * 1024;
const IGNORED_DIRS = new Set([
  ".git",
  ".hg",
  ".svn",
  "node_modules",
  "dist",
  "build",
  ".next",
  ".nuxt",
  ".turbo",
  ".cache",
  "coverage",
  ".venv",
  "venv",
  "__pycache__",
  "vendor",
  "target",
  ".idea",
  ".vscode",
  ".yarn",
  ".pnpm-store",
  ".dart_tool",
]);

const TEXT_EXTENSIONS = new Set([
  ".js",
  ".jsx",
  ".ts",
  ".tsx",
  ".mjs",
  ".cjs",
  ".json",
  ".yaml",
  ".yml",
  ".toml",
  ".ini",
  ".env",
  ".sh",
  ".bash",
  ".zsh",
  ".py",
  ".rb",
  ".php",
  ".go",
  ".rs",
  ".java",
  ".kt",
  ".kts",
  ".swift",
  ".cs",
  ".html",
  ".css",
  ".scss",
  ".sass",
  ".less",
  ".md",
  ".sql",
  ".graphql",
  ".gql",
  ".txt",
  ".conf",
  ".cfg",
  ".xml",
  ".dockerfile",
  ".properties",
]);

const TEXT_FILENAMES = new Set([
  "dockerfile",
  "procfile",
  "makefile",
  "package.json",
  "package-lock.json",
  "pnpm-lock.yaml",
  "yarn.lock",
  "requirements.txt",
  "pipfile",
  "gemfile",
  "cargo.toml",
  "cargo.lock",
  "pyproject.toml",
  "netlify.toml",
  "vercel.json",
  "fly.toml",
  "render.yaml",
  "render.yml",
]);

const contextCache = new Map<string, Promise<RepoContext>>();

function normalizeRelPath(repoPath: string, absPath: string): string {
  return path.relative(repoPath, absPath).split(path.sep).join("/");
}

function looksLikeTextFile(relPath: string): boolean {
  const base = path.basename(relPath).toLowerCase();
  if (TEXT_FILENAMES.has(base)) {
    return true;
  }

  if (base.startsWith(".env")) {
    return true;
  }

  const extension = path.extname(base);
  return TEXT_EXTENSIONS.has(extension);
}

async function walkRepo(repoPath: string, limits: string[]): Promise<Omit<RepoFile, "text">[]> {
  const queue: string[] = [repoPath];
  const files: Omit<RepoFile, "text">[] = [];

  while (queue.length > 0) {
    const currentDir = queue.pop()!;
    let entries;

    try {
      entries = await fs.readdir(currentDir, { withFileTypes: true });
    } catch {
      continue;
    }

    for (const entry of entries) {
      if (files.length >= MAX_FILES) {
        limits.push(`Repo walk truncated after ${MAX_FILES} files.`);
        return files;
      }

      const absPath = path.join(currentDir, entry.name);
      const relPath = normalizeRelPath(repoPath, absPath);

      if (entry.isDirectory()) {
        if (!IGNORED_DIRS.has(entry.name)) {
          queue.push(absPath);
        }
        continue;
      }

      if (!entry.isFile()) {
        continue;
      }

      let stats;
      try {
        stats = await fs.stat(absPath);
      } catch {
        continue;
      }

      files.push({
        absPath,
        relPath,
        extension: path.extname(entry.name).toLowerCase(),
        size: stats.size,
      });
    }
  }

  return files;
}

async function readText(absPath: string): Promise<string | null> {
  try {
    return await fs.readFile(absPath, "utf8");
  } catch {
    return null;
  }
}

async function createRepoContext(repoPath: string): Promise<RepoContext> {
  const resolved = path.resolve(repoPath);
  const stats = await fs.stat(resolved);

  if (!stats.isDirectory()) {
    throw new Error(`Repo path is not a directory: ${resolved}`);
  }

  const limits: string[] = [];
  const files = await walkRepo(resolved, limits);
  const textCandidates = files.filter(
    (file) => file.size <= MAX_TEXT_FILE_BYTES && looksLikeTextFile(file.relPath),
  );

  if (textCandidates.length > MAX_TEXT_FILES) {
    limits.push(`Text scan truncated after ${MAX_TEXT_FILES} files under ${MAX_TEXT_FILE_BYTES} bytes.`);
  }

  const selectedTextFiles = textCandidates.slice(0, MAX_TEXT_FILES);
  const textFiles = await Promise.all(
    selectedTextFiles.map(async (file) => ({
      ...file,
      text: await readText(file.absPath),
    })),
  );

  const packageJsons: ParsedPackageJson[] = [];
  for (const file of textFiles) {
    if (path.basename(file.relPath) !== "package.json" || !file.text) {
      continue;
    }

    try {
      packageJsons.push({
        file: file.relPath,
        data: JSON.parse(file.text) as Record<string, unknown>,
      });
    } catch {
      limits.push(`Could not parse ${file.relPath} as JSON.`);
    }
  }

  return {
    repoPath: resolved,
    files: files.map((file) => ({ ...file, text: null })),
    textFiles,
    packageJsons,
    limits,
  };
}

export async function getRepoContext(repoPath: string): Promise<RepoContext> {
  const resolved = path.resolve(repoPath);
  let context = contextCache.get(resolved);

  if (!context) {
    context = createRepoContext(resolved);
    contextCache.set(resolved, context);
  }

  return context;
}

export function clearRepoContextCache(repoPath?: string): void {
  if (repoPath) {
    contextCache.delete(path.resolve(repoPath));
    return;
  }

  contextCache.clear();
}
