import { parse } from "yaml";
import { mergeComponents, SEMVER, toPurl } from "./sbom.js";

// "/@scope/name@1.0.0(peer@2)" -> "@scope/name@1.0.0"
// Only balanced groups at the very end are peers; a "(" elsewhere is part of the key.
function baseKey(raw) {
  let key = String(raw).replace(/^\//, "");
  while (key.endsWith(")")) {
    let i = key.length;
    let depth = 0;
    do {
      i--;
      if (key[i] === ")") depth++;
      else if (key[i] === "(") depth--;
    } while (depth && i > 0);
    if (depth || i === 0) break;
    key = key.slice(0, i);
  }
  return key;
}

// Name and version of a packages entry. Git and tarball packages have a URL in the key and their
// version (and in v6 their name) in the entry itself. version is undefined when neither has one.
function identify(key, meta) {
  const at = key.indexOf("@", 1);
  const spec = at > 0 ? key.slice(at + 1) : "";
  // The key decides what pnpm installs, so a name or version in the entry must never override it.
  if (SEMVER.test(spec)) return { name: key.slice(0, at), version: spec };
  // "name@https://..." names the package; in "git@host+org/repo/sha" (v6 over SSH) the "@" does not.
  const keyName = /^(https?|git|git\+\w+|file):/.test(spec) ? key.slice(0, at) : undefined;
  const name = keyName ?? meta?.name;
  const version = String(meta?.version ?? "");
  const known = name && SEMVER.test(version) && (!keyName || !meta?.name || meta.name === keyName);
  return { name: String(name ?? key), version: known ? version : undefined };
}

// pnpm-lock.yaml (lockfile v6 or v9) -> the same shape parseLockfile returns for npm, plus
// unscanned: packages with no usable version, which OSV cannot check. They must never vanish silently.
export function parsePnpmLock(text, pkgJson = {}) {
  const lock = parse(text, { maxAliasCount: 100 });
  const major = Number.parseInt(String(lock?.lockfileVersion ?? ""), 10);
  if (!lock || ![6, 9].includes(major)) {
    throw new Error(`Unsupported pnpm-lock.yaml (lockfileVersion ${lock?.lockfileVersion ?? "missing"}): only 6.x and 9.x are supported.`);
  }

  // A list, not a Map: entries whose keys collide must all be checked.
  const packages = Object.entries(lock.packages ?? {}).map(([raw, meta]) => [baseKey(raw), meta]);
  const keys = new Set(packages.map(([key]) => key));
  // v9 keeps the dependency graph in snapshots, v6 in packages. One package can have several
  // entries there, one per set of peers.
  const graph = new Map();
  for (const [raw, node] of Object.entries(lock.snapshots ?? lock.packages ?? {})) {
    const key = baseKey(raw);
    graph.set(key, [...(graph.get(key) ?? []), node ?? {}]);
  }
  // A dependency value is a version, a URL, or a full key (aliases, v6 git). link: values match nothing.
  const resolveDep = (name, value) => [baseKey(`${name}@${value}`), baseKey(value)].find((k) => keys.has(k));

  const direct = new Map(); // key -> where the project's own code can import it, see parseLockfile
  const prod = new Set();
  const stack = [];
  for (const [folder, imp] of Object.entries(lock.importers ?? { ".": lock })) {
    for (const field of ["dependencies", "optionalDependencies", "devDependencies"]) {
      for (const [name, entry] of Object.entries(imp?.[field] ?? {})) {
        const key = resolveDep(name, entry?.version ?? entry);
        if (!key) continue;
        direct.set(key, [...(direct.get(key) ?? []), { as: name, root: folder === "." ? "" : folder }]);
        if (field !== "devDependencies") stack.push(key);
      }
    }
  }

  // Anything reachable from a production dependency is not dev-only.
  while (stack.length) {
    const key = stack.pop();
    if (prod.has(key)) continue;
    prod.add(key);
    for (const node of graph.get(key) ?? []) {
      for (const [name, value] of Object.entries({ ...node.dependencies, ...node.optionalDependencies })) {
        const next = resolveDep(name, value);
        if (next) stack.push(next);
      }
    }
  }

  const components = [];
  const unscanned = [];
  for (const [key, meta] of packages) {
    const { name, version } = identify(key, meta);
    if (!version) {
      // A file: directory is the project's own code; anything else is third-party code we could not check.
      unscanned.push({ name, key, local: meta?.resolution?.type === "directory" });
      continue;
    }
    components.push({
      name,
      version,
      purl: toPurl(name, version),
      direct: direct.has(key),
      dev: !prod.has(key),
      license: undefined,
      integrity: meta?.resolution?.integrity,
      installs: direct.get(key) ?? [],
    });
  }

  return {
    project: { name: String(pkgJson.name ?? "unnamed"), version: String(pkgJson.version ?? "0.0.0") },
    components: mergeComponents(components),
    unscanned,
  };
}
