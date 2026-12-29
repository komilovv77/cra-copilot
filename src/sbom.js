import { randomUUID } from "node:crypto";

export const SEMVER = /^\d+\.\d+\.\d+([-+][0-9A-Za-z.+-]+)?$/;

// Turns an npm lockfile (v2/v3) into a flat, de-duplicated component list.
export function parseLockfile(lock) {
  if (!lock.packages) {
    throw new Error(
      "Unsupported lockfile: only package-lock.json v2/v3 is supported (run `npm install` with npm >= 7 to upgrade it).",
    );
  }
  const root = lock.packages[""] ?? {};
  const directNames = new Set(
    ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"].flatMap((k) =>
      Object.keys(root[k] ?? {}),
    ),
  );

  const byPurl = new Map();
  const unscanned = [];
  for (const [path, pkg] of Object.entries(lock.packages)) {
    if (path === "" || pkg.link) continue;
    // Entries outside node_modules are the project's own workspace folders.
    const at = path.lastIndexOf("node_modules/");
    const name = pkg.name ?? (at < 0 ? path.split("/").pop() : path.slice(at + "node_modules/".length));
    if (!SEMVER.test(pkg.version ?? "")) {
      if (at >= 0) unscanned.push({ name, key: path, local: false });
      continue;
    }
    const purl = toPurl(name, pkg.version);
    const direct = path === `node_modules/${name}` && directNames.has(name);
    // Where the project's own code can import this copy, and under which name (an alias differs from
    // the package name). A copy nested in another package is out of reach.
    const root = path.slice(0, Math.max(at - 1, 0));
    const installs = at >= 0 && !root.includes("node_modules/") ? [{ as: path.slice(at + "node_modules/".length), root }] : [];
    const existing = byPurl.get(purl);
    if (existing) {
      existing.installs.push(...installs);
      existing.direct ||= direct;
      existing.dev &&= Boolean(pkg.dev);
      continue;
    }
    byPurl.set(purl, {
      name,
      version: pkg.version,
      purl,
      direct,
      dev: Boolean(pkg.dev),
      license: pkg.license,
      integrity: pkg.integrity,
      installs,
    });
  }
  return {
    project: { name: root.name ?? lock.name ?? "unnamed", version: root.version ?? lock.version ?? "0.0.0" },
    components: [...byPurl.values()].sort((a, b) => a.purl.localeCompare(b.purl)),
    unscanned,
  };
}

// De-duplicates by purl. Direct in any place is direct; dev only if dev everywhere.
export function mergeComponents(components) {
  const byPurl = new Map();
  for (const c of components) {
    const seen = byPurl.get(c.purl);
    if (!seen) {
      byPurl.set(c.purl, { ...c });
      continue;
    }
    seen.direct ||= c.direct;
    seen.dev &&= c.dev;
    seen.license ??= c.license;
    seen.integrity ??= c.integrity;
    seen.installs = [...(seen.installs ?? []), ...(c.installs ?? [])];
  }
  return [...byPurl.values()].sort((a, b) => a.purl.localeCompare(b.purl));
}

export function toPurl(name, version) {
  return `pkg:npm/${name.replace(/^@/, "%40")}@${version}`;
}

// npm integrity is "<alg>-<base64>"; CycloneDX wants hex.
function toHash(integrity) {
  const m = /^(sha512|sha384|sha256|sha1)-(.+)$/.exec(integrity ?? "");
  if (!m) return undefined;
  const alg = { sha512: "SHA-512", sha384: "SHA-384", sha256: "SHA-256", sha1: "SHA-1" }[m[1]];
  return { alg, content: Buffer.from(m[2], "base64").toString("hex") };
}

export function toCycloneDX({ project, components, unscanned = [], specVersion = "1.5" }, toolVersion, build = null) {
  return {
    bomFormat: "CycloneDX",
    specVersion,
    serialNumber: `urn:uuid:${randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      tools: { components: [{ type: "application", name: "cra-copilot", version: toolVersion }] },
      component: {
        type: "application",
        "bom-ref": toPurl(project.name, project.version),
        name: project.name,
        version: project.version,
        // Ties this SBOM to the exact build it was made from.
        ...(build && {
          properties: [
            ...(build.commit ? [{ name: "git:commit", value: build.commit }] : []),
            ...(build.tag ? [{ name: "git:tag", value: build.tag }] : []),
          ],
        }),
      },
    },
    components: [...components.map((c) => {
      if (c.raw) return c.raw; // came from another tool's SBOM
      const hash = toHash(c.integrity);
      return {
        type: "library",
        "bom-ref": c.purl,
        name: c.name,
        version: c.version,
        purl: c.purl,
        scope: c.dev ? "optional" : "required",
        ...(c.license && { licenses: [{ license: { name: String(c.license) } }] }),
        ...(hash && { hashes: [hash] }),
      };
    }), ...unscanned.map((u) => u.raw ?? ({ type: "library", "bom-ref": u.key, name: u.name }))],
  };
}
