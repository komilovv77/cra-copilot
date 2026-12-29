import { test } from "node:test";
import assert from "node:assert/strict";
import { parsePurl, parseSbom } from "../src/sbom-input.js";
import { scanComponents, shouldFail } from "../src/osv.js";
import { staticVerdict } from "../src/reach.js";
import { renderReport } from "../src/report.js";
import { toCycloneDX } from "../src/sbom.js";

const bom = (components, extra = {}) => JSON.stringify({ bomFormat: "CycloneDX", specVersion: "1.6", components, ...extra });
const osv = (vulns) => async (url) => ({
  ok: true,
  json: async () => (url.endsWith("querybatch") ? { results: [{ vulns: vulns.map(({ id }) => ({ id })) }] } : vulns.find((v) => url.endsWith(v.id))),
});

test("parsePurl maps every supported type to the OSV ecosystem and name", () => {
  const cases = {
    "pkg:pypi/django@3.2?package-id=1": ["PyPI", "django", "3.2"],
    "pkg:maven/org.x/y@1.0.RELEASE?type=jar": ["Maven", "org.x:y", "1.0.RELEASE"],
    "pkg:composer/a/b@v7.4.0": ["Packagist", "a/b", "v7.4.0"],
    "pkg:golang/golang.org/x/net@v0.1.0#html": ["Go", "golang.org/x/net", "v0.1.0"],
    "pkg:cargo/time@0.1.43": ["crates.io", "time", "0.1.43"],
    "pkg:nuget/A.B@12.0.1": ["NuGet", "A.B", "12.0.1"],
    "pkg:gem/rack@2.2.2": ["RubyGems", "rack", "2.2.2"],
    "pkg:npm/%40a/b@1.0.0": ["npm", "@a/b", "1.0.0"],
  };
  for (const [purl, want] of Object.entries(cases)) {
    const p = parsePurl(purl);
    assert.deepEqual([p?.ecosystem, p?.name, p?.version], want, purl);
  }
  assert.equal(parsePurl("pkg:npm/%40a/b@1.0.0").purl, "pkg:npm/%40a/b@1.0.0");
  for (const bad of ["pkg:deb/debian/curl@7.1", "pkg:constructor/x@1", "pkg:golang/x/y@(devel)", "pkg:composer/a/b@dev-main", "pkg:composer/a/b@7.x-dev", "pkg:composer/a/b@2.x", "pkg:composer/a/b@3abc123def", "pkg:pypi/a@3.2%20x", "pkg:pypi/x", "pkg:pypi/%zz@1", undefined])
    assert.equal(parsePurl(bad), null, String(bad));
});

test("names OSV matches case-sensitively get the case OSV uses", () => {
  assert.equal(parsePurl("pkg:composer/GuzzleHttp/Guzzle@7.4.0").name, "guzzlehttp/guzzle");
  const go = { type: "library", name: "github.com/Masterminds/goutils", purl: "pkg:golang/github.com/masterminds/goutils@v1.1.0" };
  assert.equal(parseSbom(bom([go])).components[0].name, go.name);
  assert.equal(parseSbom(bom([{ ...go, group: "github.com/Masterminds", name: "goutils" }])).components[0].name, go.name);
  assert.equal(parsePurl("pkg:golang/golang.org/x/net@v0.0.0-20210405180319-a5a99cb37ef4").version, "v0.0.0-20210405180319-a5a99cb37ef4");
});

test("parseSbom reads nested components, skips files, and never drops an unsupported package", () => {
  const s = parseSbom(bom([
    { type: "library", name: "django", version: "3.2", purl: "pkg:pypi/django@3.2", components: [{ type: "library", name: "rack", purl: "pkg:gem/rack@2.2.2" }] },
    { type: "file", name: "/app/setup.py" },
    { type: "library", name: "curl", purl: "pkg:deb/debian/curl@7.1" },
    { type: "library", name: "mystery" },
    { type: "file", name: "app.jar", purl: "pkg:maven/a/b@1.0" },
  ]));
  assert.deepEqual(s.components.map((c) => c.name), ["django", "a:b", "rack"]);
  assert.deepEqual(s.unscanned.map((u) => u.key), ["pkg:deb/debian/curl@7.1", "mystery"]);
  const out = toCycloneDX(s, "0");
  assert.equal(out.specVersion, "1.6");
  assert.deepEqual(out.components.map((c) => c.name), ["django", "app.jar", "rack", "curl", "mystery"]);
});

test("parseSbom refuses files that would give a false clean report", () => {
  assert.throws(() => parseSbom("<bom/>"), /not JSON/);
  assert.throws(() => parseSbom('{"spdxVersion":"SPDX-2.3"}'), /not a CycloneDX/);
  assert.throws(() => parseSbom(bom([])), /no package/);
  assert.equal(parseSbom(bom([{ purl: "pkg:gem/rack@1.0" }], { specVersion: "1.6](x)" })).specVersion, "1.5");
});

test("one vulnerability listed by two databases is one finding; two GHSAs stay two", async () => {
  const pkg = { ecosystem: "PyPI", name: "flask-cors" };
  const affected = [{ package: pkg, ranges: [{ events: [{ fixed: "4.0" }] }] }];
  const findings = await scanComponents([{ ecosystem: "PyPI", name: "Flask_Cors", version: "3.0" }], osv([
    { id: "PYSEC-1", aliases: ["CVE-1", "GHSA-a"], affected },
    { id: "GHSA-a", aliases: ["CVE-1"], database_specific: { severity: "HIGH" }, affected },
    { id: "GHSA-b", aliases: ["CVE-1"], database_specific: { severity: "LOW" }, affected },
    { id: "PYSEC-2", aliases: ["CVE-2"], affected },
  ]));
  assert.deepEqual(findings.map((f) => [f.id, f.severity, f.fixed]), [["GHSA-a", "HIGH", ["4.0"]], ["GHSA-b", "LOW", ["4.0"]], ["PYSEC-2", "UNKNOWN", ["4.0"]]]);
  assert.ok(findings[0].aliases.includes("PYSEC-1"));
});

test("malicious packages and findings without a severity never pass the gate", async () => {
  const [mal] = await scanComponents([{ name: "x", version: "1.0.0" }], osv([{ id: "MAL-2026-1" }]));
  assert.equal(mal.severity, "CRITICAL");
  assert.equal(shouldFail([{ severity: "UNKNOWN", kev: false }], "critical"), true);
  assert.equal(shouldFail([{ severity: "UNKNOWN", kev: false }], "none"), false);
});

test("other languages are reported as not analyzed, not as safe", () => {
  const f = { id: "GO-1", aliases: [], summary: "", package: "p", version: "1", ecosystem: "Go", severity: "UNKNOWN", fixed: [], usages: [] };
  Object.assign(f, staticVerdict(f, []));
  const report = renderReport({ project: { name: "a", version: "1" }, components: [{}], findings: [f], specVersion: "1.6" });
  assert.match(report, /\| unknown \| ⚪ not analyzed \|/);
  assert.match(report, /\[ \] \(2\)/);
  assert.match(report, /CycloneDX 1\.6/);
});
