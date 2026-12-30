import type { DiffFile, DiffHunk, DiffLine } from "../types.js";
import { normalizePath } from "../utils/glob.js";

/**
 * Parses standard unified git diff output into structured file diffs, hunks,
 * and exact added/removed line sets.
 */
export function parseUnifiedDiff(diffText: string): DiffFile[] {
  if (!diffText.trim()) return [];

  const files: DiffFile[] = [];
  const lines = diffText.split(/\r?\n/);

  let currentFile: DiffFile | null = null;
  let currentHunk: DiffHunk | null = null;
  let oldLine = 0;
  let newLine = 0;

  const pushCurrent = () => {
    if (currentFile) {
      files.push(currentFile);
    }
  };

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;

    // Start of a new file diff
    if (line.startsWith("diff --git ")) {
      pushCurrent();
      currentHunk = null;

      const match = line.match(/^diff --git a\/(.+?) b\/(.+)$/);
      const oldPath = match ? normalizePath(match[1]!) : null;
      const newPath = match ? normalizePath(match[2]!) : "";

      currentFile = {
        path: newPath,
        oldPath,
        status: "modified",
        isBinary: false,
        additions: 0,
        deletions: 0,
        hunks: [],
        addedLineNumbers: new Set<number>(),
        removedLineNumbers: new Set<number>(),
      };
      continue;
    }

    if (!currentFile) continue;

    if (line.startsWith("new file mode ")) {
      currentFile.status = "added";
      currentFile.oldPath = null;
      continue;
    }
    if (line.startsWith("deleted file mode ")) {
      currentFile.status = "deleted";
      continue;
    }
    if (line.startsWith("rename from ")) {
      currentFile.status = "renamed";
      currentFile.oldPath = normalizePath(line.slice("rename from ".length).trim());
      continue;
    }
    if (line.startsWith("rename to ")) {
      currentFile.status = "renamed";
      currentFile.path = normalizePath(line.slice("rename to ".length).trim());
      continue;
    }
    if (line.startsWith("Binary files ") || line === "GIT binary patch") {
      currentFile.isBinary = true;
      continue;
    }
    if (line.startsWith("--- ")) {
      const p = line.slice(4).trim();
      if (p === "/dev/null") {
        currentFile.status = "added";
        currentFile.oldPath = null;
      } else if (p.startsWith("a/")) {
        currentFile.oldPath = normalizePath(p.slice(2));
      }
      continue;
    }
    if (line.startsWith("+++ ")) {
      const p = line.slice(4).trim();
      if (p === "/dev/null") {
        currentFile.status = "deleted";
      } else if (p.startsWith("b/")) {
        currentFile.path = normalizePath(p.slice(2));
      }
      continue;
    }

    // Hunk header: @@ -oldStart,oldCount +newStart,newCount @@ header
    if (line.startsWith("@@ ")) {
      const hunkMatch = line.match(/^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(.*)$/);
      if (hunkMatch) {
        oldLine = Number.parseInt(hunkMatch[1]!, 10);
        const oldCount = hunkMatch[2] !== undefined ? Number.parseInt(hunkMatch[2], 10) : 1;
        newLine = Number.parseInt(hunkMatch[3]!, 10);
        const newCount = hunkMatch[4] !== undefined ? Number.parseInt(hunkMatch[4], 10) : 1;
        const header = (hunkMatch[5] ?? "").trim();

        currentHunk = {
          oldStart: oldLine,
          oldCount,
          newStart: newLine,
          newCount,
          header,
          lines: [],
        };
        currentFile.hunks.push(currentHunk);
      }
      continue;
    }

    if (!currentHunk) continue;

    if (line.startsWith("\\ No newline at end of file")) {
      continue;
    }

    if (line.startsWith("+")) {
      const diffLine: DiffLine = {
        type: "add",
        content: line.slice(1),
        oldLineNumber: null,
        newLineNumber: newLine,
      };
      currentHunk.lines.push(diffLine);
      currentFile.addedLineNumbers.add(newLine);
      currentFile.additions += 1;
      newLine += 1;
    } else if (line.startsWith("-")) {
      const diffLine: DiffLine = {
        type: "remove",
        content: line.slice(1),
        oldLineNumber: oldLine,
        newLineNumber: null,
      };
      currentHunk.lines.push(diffLine);
      currentFile.removedLineNumbers.add(oldLine);
      currentFile.deletions += 1;
      oldLine += 1;
    } else if (line.startsWith(" ") || line === "") {
      // Only treat empty trailing line as context if still inside hunk bounds
      const expectedTotal =
        currentHunk.lines.filter((l) => l.type !== "add").length < currentHunk.oldCount ||
        currentHunk.lines.filter((l) => l.type !== "remove").length < currentHunk.newCount;
      if (line === "" && !expectedTotal) continue;

      const diffLine: DiffLine = {
        type: "context",
        content: line.startsWith(" ") ? line.slice(1) : "",
        oldLineNumber: oldLine,
        newLineNumber: newLine,
      };
      currentHunk.lines.push(diffLine);
      oldLine += 1;
      newLine += 1;
    }
  }

  pushCurrent();
  return files;
}
