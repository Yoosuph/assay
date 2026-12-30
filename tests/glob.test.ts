import { describe, expect, it } from "vitest";
import { matchAnyGlob, matchGlob, normalizePath } from "../src/utils/glob.js";

describe("glob utilities", () => {
  it("normalizes Windows backslashes and leading ./", () => {
    expect(normalizePath(".\\src\\core\\engine.ts")).toBe("src/core/engine.ts");
    expect(normalizePath("./src/index.ts")).toBe("src/index.ts");
  });

  it("matches *, **, ?, brace expansions {a,b}, and regex special chars", () => {
    expect(matchGlob("src/core/guardrails.ts", "src/**/*.ts")).toBe(true);
    expect(matchGlob("src/guardrails.ts", "src/**/*.ts")).toBe(true);
    expect(matchGlob("src/guardrails.js", "src/**/*.{ts,tsx}")).toBe(false);
    expect(matchGlob("src/guardrails.tsx", "src/**/*.{ts,tsx}")).toBe(true);
    expect(matchGlob("src/a1.ts", "src/a?.ts")).toBe(true);
    expect(matchGlob("src/ab1.ts", "src/a?.ts")).toBe(false);
    expect(matchGlob("src/file+1.test.ts", "src/file+1.test.ts")).toBe(true);
  });

  it("supports negated patterns (!pattern) in matchGlob and matchAnyGlob", () => {
    expect(matchGlob("src/foo.test.ts", "!**/*.test.ts")).toBe(false);
    expect(matchGlob("src/foo.ts", "!**/*.test.ts")).toBe(true);

    expect(matchAnyGlob("src/foo.ts", [])).toBe(false);
    expect(matchAnyGlob("src/foo.ts", ["src/**/*.ts", "!**/*.test.ts"])).toBe(true);
    expect(matchAnyGlob("src/foo.test.ts", ["src/**/*.ts", "!**/*.test.ts"])).toBe(false);
  });
});
