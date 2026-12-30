import { spawn } from "node:child_process";
import path from "node:path";
import readline from "node:readline";
import { describe, expect, it } from "vitest";

const CLI_PATH = path.resolve("dist/cli.js");
const DEMO_DIR = path.resolve("examples/fintech-api");

async function runMcpSession(
  requests: Array<Record<string, unknown>>
): Promise<Array<Record<string, unknown>>> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [CLI_PATH, "mcp", "--cwd", DEMO_DIR], {
      stdio: ["pipe", "pipe", "pipe"],
    });

    const responses: Array<Record<string, unknown>> = [];
    const expectedCount = requests.filter((r) => r.id !== undefined).length;

    const rl = readline.createInterface({ input: child.stdout });
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      reject(new Error(`MCP server timed out after receiving ${responses.length}/${expectedCount} responses`));
    }, 15000);

    rl.on("line", (line) => {
      const trimmed = line.trim();
      if (!trimmed) return;
      responses.push(JSON.parse(trimmed) as Record<string, unknown>);
      if (responses.length >= expectedCount) {
        clearTimeout(timer);
        rl.close();
        child.kill("SIGTERM");
        resolve(responses);
      }
    });

    child.on("error", (err) => {
      clearTimeout(timer);
      reject(err);
    });

    for (const req of requests) {
      child.stdin.write(JSON.stringify(req) + "\n");
    }
  });
}

describe("Assay MCP stdio server", () => {
  it("handles initialize, tools/list, resources/read, assay_blast_radius, and assay_guard over JSON-RPC 2.0", async () => {
    const responses = await runMcpSession([
      {
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: { protocolVersion: "2024-11-05", capabilities: {}, clientInfo: { name: "vitest", version: "1.0" } },
      },
      { jsonrpc: "2.0", method: "notifications/initialized" },
      { jsonrpc: "2.0", id: 2, method: "tools/list" },
      { jsonrpc: "2.0", id: 3, method: "resources/list" },
      { jsonrpc: "2.0", id: 4, method: "resources/read", params: { uri: "assay://config" } },
      {
        jsonrpc: "2.0",
        id: 5,
        method: "tools/call",
        params: {
          name: "assay_blast_radius",
          arguments: { files: ["src/db/ledgerRepo.js"] },
        },
      },
      {
        jsonrpc: "2.0",
        id: 6,
        method: "tools/call",
        params: {
          name: "assay_guard",
          arguments: { allFiles: true },
        },
      },
    ]);

    expect(responses).toHaveLength(6);

    // 1. initialize
    const initRes = responses.find((r) => r.id === 1)?.result as { serverInfo: { name: string } };
    expect(initRes.serverInfo.name).toBe("assay");

    // 2. tools/list
    const toolsRes = responses.find((r) => r.id === 2)?.result as { tools: Array<{ name: string }> };
    const toolNames = toolsRes.tools.map((t) => t.name);
    expect(toolNames).toEqual(
      expect.arrayContaining(["assay_check", "assay_guard", "assay_diff", "assay_redteam", "assay_blast_radius"])
    );

    // 3. resources/list & resources/read
    const resList = responses.find((r) => r.id === 3)?.result as { resources: Array<{ uri: string }> };
    expect(resList.resources[0]?.uri).toBe("assay://config");

    const resRead = responses.find((r) => r.id === 4)?.result as { contents: Array<{ text: string }> };
    const cfg = JSON.parse(resRead.contents[0]!.text) as { rules: Array<{ id: string }> };
    expect(cfg.rules.some((r) => r.id === "security/tenant-scoped-queries")).toBe(true);

    // 4. assay_blast_radius
    const blastCall = responses.find((r) => r.id === 5)?.result as { content: Array<{ text: string }> };
    const blast = JSON.parse(blastCall.content[0]!.text) as {
      directDependents: string[];
      impactedEntrypoints: string[];
    };
    expect(blast.directDependents).toEqual(
      expect.arrayContaining(["src/services/billingService.js", "src/routes/transfers.js", "src/ui/dashboardWidget.js"])
    );
    expect(blast.impactedEntrypoints).toContain("src/routes/transfers.js");

    // 5. assay_guard
    const guardCall = responses.find((r) => r.id === 6)?.result as { content: Array<{ text: string }> };
    const guard = JSON.parse(guardCall.content[0]!.text) as {
      verdict: string;
      guardrails: Array<{ ruleId: string }>;
    };
    expect(guard.verdict).toBe("BLOCK");
    expect(guard.guardrails.some((g) => g.ruleId === "arch/no-ui-to-db")).toBe(true);
  });
});
