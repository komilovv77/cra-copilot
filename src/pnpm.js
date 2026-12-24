import { parse } from "yaml";
import { toPurl } from "./sbom.js";

const SEMVER = /^\d+\.\d+\.\d+([-+][0-9A-Za-z.+-]+)?$/;

// "/@scope/name@1.0.0(peer@2)" or "name@1.0.0" -> { name, version, key } without the peer suffix.
// Returns null for non-registry sources (git, tarball, file:), which OSV cannot look up by version.
function parseKey(raw) {
  const key = String(raw).replace(/^\//, "").replace(/\(.*$/, "");
  const at = key.lastIndexOf("@");
  if (at <= 0) return null;
  const name = key.slice(0, at);
  const version = key.slice(at + 1);
  return SEMVER.test(version) ? { name, version, key } : null;
}

// Resolve a dependency entry from a snapshot or importer to a package key.
// Values are a plain version ("4.17.21", maybe with a peer suffix) or an alias ("lodash@4.17.21").
const depKey = (name, value) => parseKey(/^\d/.test(String(value)) ? `${name}@${value}` : value)?.key;

// pnpm-lock.yaml (lockfile v6 or v9) -> the same shape parseLockfile returns for npm.
export function parsePnpmLock(text, pkgJson = {}) {
  const lock = parse(text, { maxAliasCount: 100 });
  const major = Number.parseInt(String(lock?.lockfileVersion ?? ""), 10);
  if (!lock || ![6, 9].includes(major)) {
    throw new Error(`Unsupported pnpm-lock.yaml (lockfileVersion ${lock?.lockfileVersion ?? "missing"}): only 6.x and 9.x are supported.`);
  }

  // v9 keeps the dependency graph in snapshots, v6 in packages.
  // Keys can carry peer suffixes ("react-dom@18.2.0(react@18.2.0)"), so index them by base key.
  const graph = new Map();
  for (const [raw, node] of Object.entries(lock.snapshots ?? lock.packages ?? {})) {
    const key = parseKey(raw)?.key;
    if (key) graph.set(key, [...(graph.get(key) ?? []), node ?? {}]);
  }
  const importers = lock.importers ?? { ".": lock };
  const direct = new Set();
  const prodRoots = [];
  for (const imp of Object.values(importers)) {
    for (const field of ["dependencies", "optionalDependencies", "devDependencies"]) {
      for (const [name, entry] of Object.entries(imp[field] ?? {})) {
        const key = depKey(name, typeof entry === "object" ? entry.version : entry);
        if (!key) continue;
        direct.add(key);
        if (field !== "devDependencies") prodRoots.push(key);
      }
    }
  }

  // Anything reachable from a production dependency is not dev-only.
  const prod = new Set();
  const stack = [...prodRoots];
  while (stack.length) {
    const key = stack.pop();
    if (prod.has(key)) continue;
    prod.add(key);
    for (const node of graph.get(key) ?? []) {
      for (const [name, value] of Object.entries({ ...node.dependencies, ...node.optionalDependencies })) {
        const next = depKey(name, value);
        if (next) stack.push(next);
      }
    }
  }

  const components = new Map();
  for (const [rawKey, meta] of Object.entries(lock.packages ?? {})) {
    const parsed = parseKey(rawKey);
    if (!parsed) continue;
    const purl = toPurl(parsed.name, parsed.version);
    if (components.has(purl)) continue;
    components.set(purl, {
      name: parsed.name,
      version: parsed.version,
      purl,
      direct: direct.has(parsed.key),
      dev: !prod.has(parsed.key),
      license: undefined,
      integrity: meta?.resolution?.integrity,
    });
  }

  return {
    project: { name: pkgJson.name ?? "unnamed", version: pkgJson.version ?? "0.0.0" },
    components: [...components.values()].sort((a, b) => a.purl.localeCompare(b.purl)),
  };
}
