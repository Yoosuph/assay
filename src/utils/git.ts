import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { normalizePath } from "./glob.js";

export function runGit(args: string[], cwd: string): { ok: boolean; stdout: string; stderr: string } {
  try {
    const stdout = execFileSync("git", args, {
      cwd,
      encoding: "utf8",
      maxBuffer: 50 * 1024 * 1024,
      stdio: ["ignore", "pipe", "pipe"],
    });
    return { ok: true, stdout, stderr: "" };
  } catch (err: unknown) {
    const e = err as { stdout?: string; stderr?: string; message?: string };
    return {
      ok: false,
      stdout: typeof e.stdout === "string" ? e.stdout : "",
      stderr: typeof e.stderr === "string" ? e.stderr : e.message ?? "",
    };
  }
}

const PROJECT_CONFIG_NAMES = [".assay.yml", ".assay.yaml", "assay.config.yml", "assay.config.yaml"];

export function getGitTopLevel(cwd: string): string | null {
  const res = runGit(["rev-parse", "--show-toplevel"], cwd);
  if (res.ok && res.stdout.trim()) {
    return path.resolve(res.stdout.trim());
  }
  return null;
}

export function findRepoRoot(cwd: string): string {
  const startDir = path.resolve(cwd);
  const gitTop = getGitTopLevel(startDir);

  // Walk upward from cwd to gitTop (or filesystem root) looking for a subproject .assay.yml first
  let cur = startDir;
  while (true) {
    for (const cfg of PROJECT_CONFIG_NAMES) {
      if (fs.existsSync(path.join(cur, cfg))) {
        return cur;
      }
    }
    if (gitTop && cur === gitTop) {
      return gitTop;
    }
    const parent = path.dirname(cur);
    if (parent === cur) {
      break;
    }
    cur = parent;
  }

  return gitTop ?? startDir;
}

function getGitSubdirPrefix(projectRoot: string): string {
  const top = getGitTopLevel(projectRoot);
  if (!top) return "";
  const rel = normalizePath(path.relative(top, path.resolve(projectRoot)));
  if (!rel || rel === "." || rel.startsWith("..")) return "";
  return rel;
}

export function isGitRepo(cwd: string): boolean {
  return runGit(["rev-parse", "--is-inside-work-tree"], cwd).ok;
}

export function hasCommits(cwd: string): boolean {
  return runGit(["rev-parse", "--verify", "HEAD"], cwd).ok;
}

export function detectDefaultBaseRef(cwd: string): string | null {
  for (const ref of ["origin/main", "main", "origin/master", "master", "HEAD~1"]) {
    if (runGit(["rev-parse", "--verify", ref], cwd).ok) {
      return ref;
    }
  }
  return null;
}

export function getGitDiff(
  cwd: string,
  opts: { baseRef?: string; staged?: boolean }
): { diffText: string; targetLabel: string; resolvedBaseRef: string | null } {
  if (!isGitRepo(cwd)) {
    return { diffText: "", targetLabel: "working-directory", resolvedBaseRef: null };
  }

  const prefix = getGitSubdirPrefix(cwd);
  const relFlag = prefix ? ["--relative"] : [];

  if (opts.staged) {
    const res = runGit(["diff", "--cached", "--unified=3", "--no-color", ...relFlag], cwd);
    return {
      diffText: res.stdout,
      targetLabel: "staged changes",
      resolvedBaseRef: hasCommits(cwd) ? "HEAD" : null,
    };
  }

  if (opts.baseRef) {
    if (opts.baseRef.includes("...")) {
      const [left, right] = opts.baseRef.split("...");
      const mb = runGit(["merge-base", left || "HEAD", right || "HEAD"], cwd);
      const res = runGit(["diff", "--unified=3", "--no-color", ...relFlag, opts.baseRef], cwd);
      return {
        diffText: res.stdout,
        targetLabel: `diff against ${opts.baseRef}`,
        resolvedBaseRef: mb.ok && mb.stdout.trim() ? mb.stdout.trim() : left || opts.baseRef,
      };
    }

    if (opts.baseRef.includes("..")) {
      const basePart = opts.baseRef.split("..")[0]!;
      const res = runGit(["diff", "--unified=3", "--no-color", ...relFlag, opts.baseRef], cwd);
      return {
        diffText: res.stdout,
        targetLabel: `diff against ${opts.baseRef}`,
        resolvedBaseRef: basePart,
      };
    }

    // Single ref (e.g. `--base origin/main` or `--base main`):
    // Resolve merge-base with HEAD so upstream commits on main never appear as reverse changes in this PR.
    let diffTarget = opts.baseRef;
    if (hasCommits(cwd)) {
      const mb = runGit(["merge-base", opts.baseRef, "HEAD"], cwd);
      if (mb.ok && mb.stdout.trim()) {
        diffTarget = mb.stdout.trim();
      }
    }
    const res = runGit(["diff", "--unified=3", "--no-color", ...relFlag, diffTarget], cwd);
    return {
      diffText: res.stdout,
      targetLabel:
        diffTarget !== opts.baseRef
          ? `diff against ${opts.baseRef} (merge-base ${diffTarget.slice(0, 7)})`
          : `diff against ${opts.baseRef}`,
      resolvedBaseRef: diffTarget,
    };
  }

  // Default: combine staged + unstaged working tree changes against HEAD, plus untracked files.
  // If working tree is clean, fall back to HEAD~1..HEAD if available.
  if (hasCommits(cwd)) {
    const workingRes = runGit(["diff", "HEAD", "--unified=3", "--no-color", ...relFlag], cwd);
    const untrackedRes = runGit(["ls-files", "--others", "--exclude-standard"], cwd);
    const untrackedFiles = untrackedRes.stdout
      .split("\n")
      .map((s) => s.trim())
      .filter(Boolean);

    let combined = workingRes.stdout;
    for (const rel of untrackedFiles) {
      combined += synthesizeAddedFileDiff(cwd, rel);
    }

    if (combined.trim().length > 0) {
      return {
        diffText: combined,
        targetLabel: "working tree (vs HEAD)",
        resolvedBaseRef: "HEAD",
      };
    }

    // Working tree is clean -> compare against HEAD~1 if it exists
    if (runGit(["rev-parse", "--verify", "HEAD~1"], cwd).ok) {
      const lastCommitRes = runGit(["diff", "HEAD~1", "HEAD", "--unified=3", "--no-color", ...relFlag], cwd);
      return {
        diffText: lastCommitRes.stdout,
        targetLabel: "HEAD~1..HEAD",
        resolvedBaseRef: "HEAD~1",
      };
    }
  }

  return { diffText: "", targetLabel: "working tree", resolvedBaseRef: null };
}

export function synthesizeAddedFileDiff(repoRoot: string, relPath: string): string {
  const fullPath = path.join(repoRoot, relPath);
  if (!fs.existsSync(fullPath) || fs.statSync(fullPath).isDirectory()) return "";
  try {
    const buf = fs.readFileSync(fullPath);
    // Skip binary files (null byte check)
    if (buf.includes(0)) return "";
    const content = buf.toString("utf8");
    const lines = content.split("\n");
    const norm = normalizePath(relPath);
    const body = lines.map((l) => `+${l}`).join("\n");
    return [
      `diff --git a/${norm} b/${norm}`,
      `new file mode 100644`,
      `--- /dev/null`,
      `+++ b/${norm}`,
      `@@ -0,0 +1,${lines.length} @@`,
      body,
      "",
    ].join("\n");
  } catch {
    return "";
  }
}

export function getFileAtRef(cwd: string, ref: string, relPath: string): string | null {
  const norm = normalizePath(relPath);
  const prefix = getGitSubdirPrefix(cwd);
  const gitPath = prefix ? `${prefix}/${norm}` : norm;
  const res = runGit(["show", `${ref}:${gitPath}`], cwd);
  if (!res.ok) return null;
  return res.stdout;
}

const DEFAULT_IGNORES = new Set([
  "node_modules",
  ".git",
  "dist",
  "build",
  "coverage",
  ".next",
  ".nuxt",
  ".turbo",
  ".cache",
  "__pycache__",
  ".venv",
  "venv",
  "target",
  "vendor",
  ".assay-cache",
]);

export function walkProjectFiles(repoRoot: string, ignorePatterns: string[] = []): string[] {
  const results: string[] = [];
  const cleanDirPrefixes = ignorePatterns
    .filter((p) => !p.startsWith("!"))
    .map((p) => normalizePath(p).replace(/\/\*\*$/, "").replace(/\/\*$/, ""))
    .filter((p) => p && !/[*?{}]/.test(p));

  function walk(dir: string): void {
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }

    for (const entry of entries) {
      if (DEFAULT_IGNORES.has(entry.name)) continue;
      const fullPath = path.join(dir, entry.name);
      const rel = normalizePath(path.relative(repoRoot, fullPath));
      if (entry.isDirectory()) {
        if (cleanDirPrefixes.some((prefix) => rel === prefix || rel.startsWith(`${prefix}/`))) {
          continue;
        }
        walk(fullPath);
      } else if (entry.isFile()) {
        results.push(rel);
      }
    }
  }

  walk(repoRoot);
  return results.sort();
}
