import { test } from "node:test";
import assert from "node:assert/strict";
import { parseLockfile, toCycloneDX } from "../src/sbom.js";
import { scanComponents, markKev, shouldFail } from "../src/osv.js";
import { findUsages, findVersionUsages, excerpts, staticVerdict } from "../src/reach.js";
import { aiTriage } from "../src/triage.js";
import { renderReport } from "../src/report.js";

const lock = {
  name: "demo",
  version: "1.0.0",
  lockfileVersion: 3,
  packages: {
    "": { name: "demo", version: "1.0.0", dependencies: { lodash: "^4.17.0", "@scope/pkg": "1.0.0" } },
    "node_modules/lodash": { version: "4.17.20", integrity: "sha512-AAAA", license: "MIT" },
    "node_modules/@scope/pkg": { version: "1.0.0" },
    "node_modules/@scope/pkg/node_modules/lodash": { version: "4.17.20" },
    "node_modules/minimist": { version: "1.2.0", dev: true },
    "node_modules/linked": { link: true, resolved: "../linked" },
  },
};

test("parseLockfile dedupes, encodes scoped purls, and flags direct deps", () => {
  const { project, components } = parseLockfile(lock);
  assert.deepEqual(project, { name: "demo", version: "1.0.0" });
  assert.equal(components.length, 3);
  const byName = Object.fromEntries(components.map((c) => [c.name, c]));
  assert.equal(byName["@scope/pkg"].purl, "pkg:npm/%40scope/pkg@1.0.0");
  assert.equal(byName.lodash.direct, true);
  assert.equal(byName.minimist.direct, false);
  assert.equal(byName.minimist.dev, true);
});

test("parseLockfile rejects lockfile v1", () => {
  assert.throws(() => parseLockfile({ lockfileVersion: 1, dependencies: {} }), /v2\/v3/);
});

test("toCycloneDX emits a valid-looking 1.5 BOM with hex hashes", () => {
  const bom = toCycloneDX(parseLockfile(lock), "0.0.0");
  assert.equal(bom.bomFormat, "CycloneDX");
  assert.equal(bom.specVersion, "1.5");
  const lodash = bom.components.find((c) => c.name === "lodash");
  assert.deepEqual(lodash.hashes, [{ alg: "SHA-512", content: "000000" }]);
  assert.equal(bom.components.find((c) => c.name === "minimist").scope, "optional");
});

const fakeFetch = async (url, init) => {
  const json = (body) => ({ ok: true, json: async () => body });
  if (url.endsWith("/querybatch")) {
    const { queries } = JSON.parse(init.body);
    return json({ results: queries.map((q) => (q.package.name === "lodash" ? { vulns: [{ id: "GHSA-test" }] } : {})) });
  }
  if (url.endsWith("/vulns/GHSA-test")) {
    return json({
      id: "GHSA-test",
      aliases: ["CVE-2021-23337"],
      summary: "Command injection in template",
      database_specific: { severity: "HIGH" },
      affected: [{ package: { ecosystem: "npm", name: "lodash" }, ranges: [{ events: [{ introduced: "0" }, { fixed: "4.17.21" }] }] }],
    });
  }
  return { ok: false, status: 404 };
};

test("scanComponents maps OSV advisories to findings", async () => {
  const { components } = parseLockfile(lock);
  const findings = await scanComponents(components, fakeFetch);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].severity, "HIGH");
  assert.deepEqual(findings[0].fixed, ["4.17.21"]);
  markKev(findings, new Set(["CVE-2021-23337"]));
  assert.equal(findings[0].kev, true);
});

const files = [
  { path: "src/a.js", text: 'import _ from "lodash";\nconst x = _.template(input);\n' },
  { path: "src/b.ts", text: "const m = require('lodash/merge');\nimport other from 'lodash.debounce';\n" },
  { path: "src/c.js", text: "// mentions lodash in a comment only\n" },
];

test("findUsages matches imports, requires, and subpaths but not look-alike packages", () => {
  const usages = findUsages(files, "lodash");
  assert.deepEqual(
    usages.map((u) => `${u.file}:${u.line}`),
    ["src/a.js:1", "src/b.ts:1"],
  );
  assert.match(excerpts(files, usages)[0].text, /_.template/);
});

test("findVersionUsages counts an import only for the version it resolves to", () => {
  const { components } = parseLockfile({
    packages: {
      "": {},
      "node_modules/lodash": { version: "4.18.1" },
      "node_modules/x/node_modules/lodash": { version: "4.17.4" },
      "packages/a/node_modules/lodash": { version: "3.0.0" },
      "node_modules/old": { name: "lodash", version: "2.0.0" },
      "node_modules/y/node_modules/deep": { version: "1.0.0" },
    },
  });
  const src = [
    { path: "src/a.js", text: 'import "lodash";' },
    { path: "packages/a/b.js", text: 'import "lodash";' },
    { path: "packages/ab/c.js", text: 'import "lodash";' },
    { path: "src/d.js", text: 'import "old";\nimport "deep";' },
  ];
  const at = (name, version) => findVersionUsages(src, { package: name, version }, components).map((u) => u.file);
  assert.deepEqual(at("lodash", "4.18.1"), ["src/a.js", "packages/ab/c.js"]);
  assert.deepEqual(at("lodash", "4.17.4"), []); // only another package can load it
  assert.deepEqual(at("lodash", "3.0.0"), ["packages/a/b.js"]); // the workspace's own copy
  assert.deepEqual(at("lodash", "2.0.0"), ["src/d.js"]); // through its alias
  assert.deepEqual(at("deep", "1.0.0"), ["src/d.js"]); // unknown copy: stay on the safe side
});

test("staticVerdict separates imported, unused direct, and transitive", () => {
  assert.equal(staticVerdict({ direct: true }, [{ file: "a" }]).verdict, "imported");
  assert.equal(staticVerdict({ direct: true }, []).verdict, "not_imported");
  assert.equal(staticVerdict({ direct: false }, []).verdict, "transitive");
});

const finding = { id: "GHSA-test", aliases: [], package: "lodash", version: "4.17.20", severity: "HIGH", fixed: [], summary: "", details: "" };
const fakeClient = (response) => ({ beta: { messages: { create: async () => response } } });

test("aiTriage parses a structured verdict", async () => {
  const client = fakeClient({
    stop_reason: "end_turn",
    content: [{ type: "text", text: '{"verdict":"reachable","confidence":"high","reason":"Calls _.template with user input."}' }],
  });
  const r = await aiTriage(finding, [], { client });
  assert.equal(r.verdict, "reachable");
  assert.equal(r.ai, true);
});

test("aiTriage degrades to uncertain on refusal or errors", async () => {
  assert.equal((await aiTriage(finding, [], { client: fakeClient({ stop_reason: "refusal", content: [] }) })).verdict, "uncertain");
  const broken = { beta: { messages: { create: async () => Promise.reject(new Error("boom")) } } };
  assert.match((await aiTriage(finding, [], { client: broken })).reason, /boom/);
});

test("shouldFail respects threshold, reachability, and KEV", () => {
  const f = (o) => ({ severity: "HIGH", verdict: "imported", kev: false, ...o });
  assert.equal(shouldFail([f()], "none"), false);
  assert.equal(shouldFail([f()], "high"), true);
  assert.equal(shouldFail([f()], "critical"), false);
  // AI verdicts never loosen the gate (prompt-injection guard).
  assert.equal(shouldFail([f({ verdict: "not_reachable" })], "high"), true);
  assert.equal(shouldFail([f({ severity: "LOW", kev: true })], "critical"), true);
});

test("renderReport includes Article 14 section for KEV findings", () => {
  const md = renderReport({
    project: { name: "demo", version: "1.0.0" },
    components: [{ direct: true }],
    findings: [{ ...finding, kev: true, url: "u", direct: true, verdict: "reachable", reason: "r", usages: [{ file: "a.js", line: 1, code: "x | y" }] }],
    kevChecked: true,
    hasSecurityPolicy: false,
    aiUsed: true,
    toolVersion: "0.0.0",
  });
  assert.match(md, /Article 14/);
  assert.match(md, /24 hours/);
  assert.match(md, /x \\\| y/);
});

test("renderReport keeps untrusted code and AI text from escaping markdown", () => {
  const md = renderReport({
    project: { name: "demo", version: "1.0.0" },
    components: [],
    findings: [{ ...finding, kev: false, url: "u", direct: true, verdict: "uncertain", reason: "<img src=x> [click](http://evil)\r| x |\u2028y", usages: [{ file: "a.js", line: 1, code: "x = `y` // ![p](http://evil)" }] }],
    kevChecked: true, hasSecurityPolicy: true, aiUsed: true, toolVersion: "0.0.0",
  });
  assert.doesNotMatch(md, /<img/);
  assert.doesNotMatch(md, /[\r\u2028\u2029]/);
  assert.doesNotMatch(md, /\[click\]\(/);
  assert.match(md, /`` x = `y` \/\/ !\[p\]\(http:\/\/evil\) ``/);
});
