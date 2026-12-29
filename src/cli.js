#!/usr/bin/env node
import { readFileSync, writeFileSync, mkdirSync, existsSync, appendFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { parseArgs } from "node:util";
import { mergeComponents, parseLockfile, toCycloneDX } from "./sbom.js";
import { parsePnpmLock } from "./pnpm.js";
import { parseSbom } from "./sbom-input.js";
import { scanComponents, loadKev, markKev, shouldFail, SEVERITY_RANK } from "./osv.js";
import { listSourceFiles, findVersionUsages, excerpts, staticVerdict } from "./reach.js";
import { aiTriage, DEFAULT_MODEL } from "./triage.js";
import { renderReport } from "./report.js";
import { getBuildInfo } from "./build.js";

const VERSION = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")).version;

const HELP = `cra-copilot ${VERSION}: EU Cyber Resilience Act readiness for npm projects, and others through an SBOM

Usage: cra-copilot [dir] [options]

Options:
  --sbom <file>      Also scan a CycloneDX JSON SBOM (from Syft, cdxgen, ...): Python, Java,
                     PHP, Go, Rust, .NET, Ruby and npm. Needs no lockfile.
  --out <dir>        Output directory (default: cra-report)
  --fail-on <level>  Exit 1 if any finding is at this severity or above, or is
                     actively exploited (KEV):
                     none | low | moderate | high | critical (default: none)
  --ai / --no-ai     Force Claude reachability triage on or off. Default: on when
                     ANTHROPIC_API_KEY or ANTHROPIC_AUTH_TOKEN is set.
  --ai-max <n>       Max findings sent to Claude (default: 25)
  --model <id>       Claude model (default: ${DEFAULT_MODEL})
  -h, --help         Show this help

Writes sbom.cdx.json, findings.json and cra-report.md to the output directory.`;

function readPackageJson(dir) {
  const p = join(dir, "package.json");
  return existsSync(p) ? JSON.parse(readFileSync(p, "utf8")) : {};
}

async function main() {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      sbom: { type: "string" },
      out: { type: "string", default: "cra-report" },
      "fail-on": { type: "string", default: "none" },
      ai: { type: "boolean" },
      "no-ai": { type: "boolean" },
      "ai-max": { type: "string", default: "25" },
      model: { type: "string", default: DEFAULT_MODEL },
      help: { type: "boolean", short: "h" },
    },
  });
  if (values.help) return console.log(HELP), 0;

  const failOn = values["fail-on"].toLowerCase();
  if (failOn !== "none" && !(failOn.toUpperCase() in SEVERITY_RANK)) throw new Error(`invalid --fail-on: ${failOn}`);
  const aiMax = Number.parseInt(values["ai-max"], 10);
  if (!Number.isInteger(aiMax) || aiMax < 0) throw new Error(`invalid --ai-max: ${values["ai-max"]}`);

  // An empty env var (e.g. an unset secret in CI) would shadow other credentials.
  for (const k of ["ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN"]) if (process.env[k] === "") delete process.env[k];
  const useAi = values["no-ai"] ? false : (values.ai ?? Boolean(process.env.ANTHROPIC_API_KEY || process.env.ANTHROPIC_AUTH_TOKEN));

  const dir = resolve(positionals[0] ?? ".");
  const npmLock = join(dir, "package-lock.json");
  const pnpmLock = join(dir, "pnpm-lock.yaml");
  if (!existsSync(dir)) throw new Error(`no such folder: ${dir}`);
  if (!values.sbom && !existsSync(npmLock) && !existsSync(pnpmLock)) {
    throw new Error(`no package-lock.json or pnpm-lock.yaml in ${dir}. For other languages, make an SBOM first and pass --sbom <file>`);
  }

  console.log(`cra-copilot ${VERSION}: scanning ${dir}`);
  // With both lockfiles we can't tell which one gets installed, so scan the union: a clean but
  // unused lockfile must not hide the real one.
  const parsed = [
    ...(existsSync(npmLock) ? [parseLockfile(JSON.parse(readFileSync(npmLock, "utf8")))] : []),
    ...(existsSync(pnpmLock) ? [parsePnpmLock(readFileSync(pnpmLock, "utf8"), readPackageJson(dir))] : []),
  ];
  if (parsed.length > 1) console.warn("  warning: both package-lock.json and pnpm-lock.yaml found; scanning both");
  const lockfiles = parsed.length;
  const sbom = values.sbom && parseSbom(readFileSync(resolve(values.sbom), "utf8"));
  if (sbom) {
    // The lockfile knows more about a package (direct, dev, where it is installed), so its entry wins.
    const known = new Set(parsed.flatMap((p) => p.components.map((c) => c.purl)));
    parsed.push({ ...sbom, components: sbom.components.filter((c) => !known.has(c.purl)) });
  }
  const inventory = {
    project: parsed[0].project,
    components: mergeComponents(parsed.flatMap((p) => p.components)),
    unscanned: parsed.flatMap((p) => p.unscanned),
    specVersion: sbom?.specVersion > "1.5" ? sbom.specVersion : "1.5",
  };
  // Nor can we tell which lockfile's version an import gets, so then every version counts as imported.
  if (lockfiles > 1) for (const c of inventory.components) c.installs = [];
  for (const u of inventory.unscanned) console.warn(`  warning: not scanned, no usable version or unsupported type: ${JSON.stringify(u.key)}${u.local ? " (local folder)" : ""}`);
  const build = getBuildInfo(dir);
  console.log(`  SBOM: ${inventory.components.length} components`);
  if (build) console.log(`  Build: ${[build.tag && `tag ${build.tag}`, build.commit && `commit ${build.commit.slice(0, 12)}`].filter(Boolean).join(", ")}`);

  const [findings, kev] = await Promise.all([scanComponents(inventory.components), loadKev()]);
  markKev(findings, kev);
  console.log(`  OSV: ${findings.length} known vulnerabilities${kev ? `, ${findings.filter((f) => f.kev).length} actively exploited` : ""}`);

  const files = listSourceFiles(dir);
  let aiCalls = 0;
  for (const f of findings) {
    f.usages = f.ecosystem === "npm" ? findVersionUsages(files, f, inventory.components.filter((c) => (c.ecosystem ?? "npm") === "npm")) : [];
    Object.assign(f, staticVerdict(f, f.usages));
    if (useAi && f.verdict === "imported" && aiCalls < aiMax) {
      aiCalls++;
      process.stdout.write(`  AI triage ${aiCalls}: ${f.id} in ${f.package}... `);
      Object.assign(f, await aiTriage(f, excerpts(files, f.usages), { model: values.model }));
      console.log(f.verdict);
    }
  }

  const out = resolve(values.out);
  mkdirSync(out, { recursive: true });
  writeFileSync(join(out, "sbom.cdx.json"), JSON.stringify(toCycloneDX(inventory, VERSION, build), null, 2));
  writeFileSync(join(out, "findings.json"), JSON.stringify(findings.map(({ details, ...f }) => f), null, 2));
  const report = renderReport({
    ...inventory,
    findings,
    kevChecked: Boolean(kev),
    hasSecurityPolicy: ["SECURITY.md", ".github/SECURITY.md", "docs/SECURITY.md"].some((p) => existsSync(join(dir, p))),
    aiUsed: aiCalls > 0,
    toolVersion: VERSION,
    build,
  });
  writeFileSync(join(out, "cra-report.md"), report);
  if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, report);
  console.log(`  Wrote ${join(out, "cra-report.md")}`);

  if (failOn !== "none" && inventory.unscanned.some((u) => !u.local)) {
    console.error("cra-copilot: failing because some third-party packages could not be scanned");
    return 1;
  }
  if (shouldFail(findings, failOn)) {
    console.error(`cra-copilot: failing because findings meet --fail-on ${failOn}`);
    return 1;
  }
  return 0;
}

main().then(
  (code) => (process.exitCode = code),
  (err) => {
    console.error(`cra-copilot: ${err.message}`);
    process.exitCode = 2;
  },
);
