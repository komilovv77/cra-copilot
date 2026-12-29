import { SEMVER, toPurl } from "./sbom.js";

// Package URL type -> OSV ecosystem, and how OSV spells a namespaced name there.
const ECOSYSTEMS = {
  npm: ["npm", "/"],
  pypi: ["PyPI", "/"],
  maven: ["Maven", ":"],
  composer: ["Packagist", "/"],
  golang: ["Go", "/"],
  cargo: ["crates.io", "/"],
  nuget: ["NuGet", "/"],
  gem: ["RubyGems", "/"],
};

// Branches ("7.x-dev", "2.x"), commit hashes and "(devel)" are not versions: OSV would guess.
const isVersion = (v) => /^v?\d[\w.+!~:-]*$/.test(v) && !/(^|\.)x\b|-dev$/i.test(v) && !/^(?=.*[a-f])[0-9a-f]{7,40}$/i.test(v);

// "pkg:maven/org.x/y@1.0?type=jar" -> { ecosystem, name, version, purl }, or null when OSV can't check it.
export function parsePurl(purl, names = []) {
  const m = /^pkg:\/*([^/]+)\/([^?#]+)/i.exec(purl ?? "");
  if (!m) return null;
  const type = m[1].toLowerCase();
  const at = m[2].lastIndexOf("@");
  if (!Object.hasOwn(ECOSYSTEMS, type) || at < 1) return null;
  const [ecosystem, separator] = ECOSYSTEMS[type];
  let parts, version;
  try {
    parts = m[2].slice(0, at).split("/").map(decodeURIComponent);
    version = decodeURIComponent(m[2].slice(at + 1));
  } catch {
    return null;
  }
  if (!(type === "npm" ? SEMVER.test(version) : isVersion(version))) return null;
  let name = parts.join(separator);
  // OSV matches these two case-sensitively. Packagist names are lowercase there; Go keeps the real
  // case, which some tools lowercase in the purl but keep in the component name.
  if (type === "composer") name = name.toLowerCase();
  if (type === "golang") name = names.find((n) => n.toLowerCase() === name.toLowerCase()) ?? name;
  return { ecosystem, name, version, purl: type === "npm" ? toPurl(name, version) : `pkg:${type}/${m[2]}` };
}

// CycloneDX JSON (from Syft, cdxgen, ...) -> the same shape parseLockfile returns. direct and dev are
// undefined: SBOM tools rarely record them. raw goes into our own SBOM unchanged.
export function parseSbom(text) {
  let bom;
  try {
    bom = JSON.parse(text.replace(/^\uFEFF/, ""));
  } catch {
    throw new Error("the --sbom file is not JSON: export CycloneDX JSON (syft: -o cyclonedx-json)");
  }
  if (bom?.bomFormat !== "CycloneDX") throw new Error("the --sbom file is not a CycloneDX SBOM (syft: -o cyclonedx-json)");

  const components = [];
  const unscanned = [];
  const queue = [...(bom.components ?? [])];
  for (const entry of queue) {
    const { components: nested = [], ...raw } = entry;
    queue.push(...nested);
    if (raw.type === "file" && !raw.purl) continue; // a file on disk, not a package
    const id = parsePurl(raw.purl, [String(raw.name), `${raw.group}/${raw.name}`]);
    if (id) components.push({ ...id, installs: [], raw });
    else unscanned.push({ name: String(raw.name ?? "unnamed"), key: String(raw.purl ?? raw.name ?? "unnamed"), local: false, raw });
  }
  // An empty or wrong file must not turn into a clean report.
  if (!components.length) throw new Error("the --sbom file lists no package this tool can check");

  const app = bom.metadata?.component;
  return {
    project: { name: String(app?.name ?? "unnamed"), version: String(app?.version ?? "0.0.0") },
    specVersion: /^1\.\d$/.test(bom.specVersion) ? bom.specVersion : "1.5", // printed in the report, so never free text
    components,
    unscanned,
  };
}
