import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative, extname } from "node:path";

const SOURCE_EXT = new Set([".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx", ".vue", ".svelte"]);
const SKIP_DIRS = new Set(["node_modules", ".git", "dist", "build", "coverage", ".next", "out", "cra-report"]);
const MAX_FILE_BYTES = 1_000_000;

export function listSourceFiles(dir) {
  const files = [];
  const walk = (d) => {
    for (const entry of readdirSync(d, { withFileTypes: true })) {
      const p = join(d, entry.name);
      if (entry.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name)) walk(p);
      } else if (SOURCE_EXT.has(extname(entry.name)) && statSync(p).size <= MAX_FILE_BYTES) {
        files.push(p);
      }
    }
  };
  walk(dir);
  return files.map((p) => ({ path: relative(dir, p).replaceAll("\\", "/"), text: readFileSync(p, "utf8") }));
}

const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

// Finds lines that import/require the package (or a subpath of it).
export function findUsages(files, pkg) {
  const spec = `["'\`]${escapeRe(pkg)}(?:/[^"'\`]*)?["'\`]`;
  const re = new RegExp(`(?:\\bfrom\\s*|\\brequire\\s*\\(\\s*|\\bimport\\s*\\(\\s*|^\\s*import\\s+)${spec}`);
  const usages = [];
  for (const f of files) {
    f.text.split(/\r?\n/).forEach((line, i) => {
      if (re.test(line)) usages.push({ file: f.path, line: i + 1, code: line.trim() });
    });
  }
  return usages;
}

// Usages of the exact version in the finding: each import resolves to the copy installed in the
// nearest folder. When the lockfile doesn't say which copy that is, the import counts.
export function findVersionUsages(files, finding, components) {
  const self = components.find((c) => c.name === finding.package && c.version === finding.version);
  const names = new Set([finding.package, ...(self?.installs ?? []).map((i) => i.as)]);
  return [...names].flatMap((name) => {
    const copies = components.flatMap((c) => (c.installs ?? []).filter((i) => i.as === name).map((i) => ({ c, root: i.root })));
    return findUsages(files, name).filter(({ file }) => {
      const visible = copies.filter(({ root }) => !root || file.startsWith(`${root}/`));
      if (!visible.length) return name === finding.package;
      const nearest = Math.max(...visible.map(({ root }) => root.length));
      return visible.some(({ c, root }) => c === self && root.length === nearest);
    });
  });
}

// Code excerpts around each usage, for the AI reviewer.
export function excerpts(files, usages, radius = 30) {
  const byFile = new Map();
  for (const u of usages) byFile.set(u.file, [...(byFile.get(u.file) ?? []), u]);
  return [...byFile].map(([path, us]) => {
    const lines = files.find((f) => f.path === path).text.split(/\r?\n/);
    const keep = new Set(us.flatMap((u) => range(Math.max(1, u.line - radius), Math.min(lines.length, u.line + radius))));
    let out = "";
    let prev = 0;
    for (const n of [...keep].sort((a, b) => a - b)) {
      if (n !== prev + 1) out += "...\n";
      out += `${n}: ${lines[n - 1]}\n`;
      prev = n;
    }
    return { path, text: out };
  });
}

const range = (a, b) => Array.from({ length: b - a + 1 }, (_, i) => a + i);

// Static first pass: is the vulnerable package even imported by first-party code?
export function staticVerdict(finding, usages) {
  if ((finding.ecosystem ?? "npm") !== "npm") return { verdict: "not_analyzed", reason: "Import analysis covers JavaScript only; check the code by hand." };
  if (usages.length) return { verdict: "imported", reason: `Imported in ${new Set(usages.map((u) => u.file)).size} file(s).` };
  if (finding.direct) return { verdict: "not_imported", reason: "Declared as a direct dependency but never imported in scanned source." };
  if (finding.direct === undefined) return { verdict: "transitive", reason: "Not imported in scanned source; another package may use it." };
  return { verdict: "transitive", reason: "Transitive dependency: only reachable through another package." };
}
