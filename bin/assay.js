#!/usr/bin/env node
const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");

function resolveAssayBinary() {
  const root = path.resolve(__dirname, "..");
  const ext = process.platform === "win32" ? ".exe" : "";
  const releaseBin = path.join(root, "target", "release", `assay${ext}`);
  const debugBin = path.join(root, "target", "debug", `assay${ext}`);

  if (fs.existsSync(releaseBin)) return releaseBin;
  if (fs.existsSync(debugBin)) return debugBin;

  const build = spawnSync("cargo", ["build", "--release", "--manifest-path", path.join(root, "Cargo.toml")], {
    stdio: "inherit",
  });
  if (build.status !== 0) process.exit(build.status ?? 2);
  return releaseBin;
}

const res = spawnSync(resolveAssayBinary(), process.argv.slice(2), { stdio: "inherit" });
process.exit(res.status ?? 1);
