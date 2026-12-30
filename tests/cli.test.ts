import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";

const CLI_PATH = path.resolve("dist/cli.js");
const DEMO_DIR = path.resolve("examples/fintech-api");
const tempDirs: string[] = [];

afterEach(() => {
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("Assay CLI", () => {
  it("prints version and help cleanly", () => {
    const ver = spawnSync(process.execPath, [CLI_PATH, "--version"], { encoding: "utf8" });
    expect(ver.status).toBe(0);
    expect(ver.stdout.trim()).toMatch(/^\d+\.\d+\.\d+$/);

    const help = spawnSync(process.execPath, [CLI_PATH, "--help"], { encoding: "utf8" });
    expect(help.status).toBe(0);
    expect(help.stdout).toContain("Assay");
    expect(help.stdout).toContain("redteam");
  });

  it("scaffolds .assay.yml, GitHub Action workflow, and agent hook via `assay init`", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "assay-init-"));
    tempDirs.push(dir);

    const res = spawnSync(process.execPath, [CLI_PATH, "init", "--cwd", dir], { encoding: "utf8" });
    expect(res.status).toBe(0);
    expect(fs.existsSync(path.join(dir, ".assay.yml"))).toBe(true);
    expect(fs.existsSync(path.join(dir, ".github/workflows/assay.yml"))).toBe(true);
    expect(fs.existsSync(path.join(dir, "ASSAY_AGENT_HOOK.md"))).toBe(true);
  });

  it("returns exit code 1 (BLOCK) with valid JSON output on fintech-api demo", () => {
    const res = spawnSync(
      process.execPath,
      [CLI_PATH, "check", "--cwd", DEMO_DIR, "--all", "--format", "json"],
      { encoding: "utf8" }
    );
    expect(res.status).toBe(1);
    const parsed = JSON.parse(res.stdout) as { summary: { verdict: string; blockingViolations: number } };
    expect(parsed.summary.verdict).toBe("BLOCK");
    expect(parsed.summary.blockingViolations).toBeGreaterThan(0);
  });

  it("returns exit code 2 on unknown subcommand", () => {
    const res = spawnSync(process.execPath, [CLI_PATH, "nonexistent-cmd"], { encoding: "utf8" });
    expect(res.status).toBe(2);
  });
});
