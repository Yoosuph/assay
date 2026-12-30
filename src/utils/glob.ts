/**
 * Lightweight zero-dependency glob matcher supporting *, **, ?, {a,b}, and !negation.
 * Normalized to forward slashes so patterns work identically across OSes.
 */

export function normalizePath(p: string): string {
  return p.replace(/\\/g, "/").replace(/^\.\//, "");
}

function expandBraces(pattern: string): string[] {
  const match = pattern.match(/\{([^{}]+)\}/);
  if (!match || match.index === undefined) return [pattern];
  const prefix = pattern.slice(0, match.index);
  const suffix = pattern.slice(match.index + match[0].length);
  const parts = (match[1] ?? "").split(",");
  const results: string[] = [];
  for (const part of parts) {
    for (const expanded of expandBraces(prefix + part + suffix)) {
      results.push(expanded);
    }
  }
  return results;
}

function singleGlobToRegex(glob: string): RegExp {
  const normalized = normalizePath(glob);
  let regex = "^";
  let i = 0;

  while (i < normalized.length) {
    const ch = normalized[i]!;
    if (ch === "*") {
      if (normalized[i + 1] === "*") {
        // Handle **/ or /** or **
        if (normalized[i + 2] === "/") {
          regex += "(?:.+/)?";
          i += 3;
          continue;
        }
        regex += ".*";
        i += 2;
        continue;
      }
      regex += "[^/]*";
      i += 1;
    } else if (ch === "?") {
      regex += "[^/]";
      i += 1;
    } else if ("\\^$+?.()|[]{}".includes(ch)) {
      regex += "\\" + ch;
      i += 1;
    } else {
      regex += ch;
      i += 1;
    }
  }

  regex += "$";
  return new RegExp(regex);
}

const regexCache = new Map<string, RegExp[]>();

export function matchGlob(filePath: string, pattern: string): boolean {
  const normalized = normalizePath(filePath);
  const isNegated = pattern.startsWith("!");
  const rawPattern = isNegated ? pattern.slice(1) : pattern;

  let regexes = regexCache.get(rawPattern);
  if (!regexes) {
    regexes = expandBraces(rawPattern).map(singleGlobToRegex);
    regexCache.set(rawPattern, regexes);
  }

  const matched = regexes.some((re) => re.test(normalized));
  return isNegated ? !matched : matched;
}

export function matchAnyGlob(filePath: string, patterns: string[]): boolean {
  if (patterns.length === 0) return false;
  const normalized = normalizePath(filePath);
  let matched = false;
  for (const pattern of patterns) {
    if (pattern.startsWith("!")) {
      if (matched && !matchGlob(normalized, pattern)) {
        matched = false;
      }
    } else if (matchGlob(normalized, pattern)) {
      matched = true;
    }
  }
  return matched;
}
