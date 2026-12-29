import { test } from "node:test";
import assert from "node:assert/strict";
import { parsePnpmLock } from "../src/pnpm.js";
import { mergeComponents, parseLockfile, toCycloneDX } from "../src/sbom.js";
import { findVersionUsages } from "../src/reach.js";
import { renderReport } from "../src/report.js";

const V9 = `
lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      aliased:
        specifier: npm:lodash@4.17.21
        version: lodash@4.17.21
      react-dom:
        specifier: 18.2.0
        version: 18.2.0(react@18.2.0)
      local-thing:
        specifier: file:../x
        version: file:../x
    devDependencies:
      minimist:
        specifier: 1.2.5
        version: 1.2.5
packages:
  lodash@4.17.21:
    resolution: {integrity: sha512-AAAA}
  minimist@1.2.5:
    resolution: {integrity: sha512-BBBB}
  react@18.2.0:
    resolution: {integrity: sha512-CCCC}
  react-dom@18.2.0:
    resolution: {integrity: sha512-DDDD}
  '@scope/pkg@1.0.0':
    resolution: {integrity: sha512-EEEE}
  evil@https://codeload.github.com/x/y/tar.gz/abc:
    resolution: {tarball: https://codeload.github.com/x/y/tar.gz/abc}
  local-thing@file:../x:
    resolution: {directory: ../x, type: directory}
snapshots:
  lodash@4.17.21: {}
  minimist@1.2.5: {}
  react@18.2.0: {}
  react-dom@18.2.0(react@18.2.0):
    dependencies:
      react: 18.2.0
      '@scope/pkg': 1.0.0
  '@scope/pkg@1.0.0': {}
`;

test("parsePnpmLock v9: names, purls, direct and dev flags, peer suffixes, aliases", () => {
  const { project, components } = parsePnpmLock(V9, { name: "app", version: "2.0.0" });
  assert.deepEqual(project, { name: "app", version: "2.0.0" });
  const by = Object.fromEntries(components.map((c) => [c.name, c]));
  assert.deepEqual(Object.keys(by).sort(), ["@scope/pkg", "lodash", "minimist", "react", "react-dom"]);
  assert.equal(by["@scope/pkg"].purl, "pkg:npm/%40scope/pkg@1.0.0");
  assert.equal(by.lodash.direct, true); // through the alias
  assert.equal(by["react-dom"].direct, true);
  assert.equal(by.react.direct, false);
  assert.equal(by.react.dev, false); // reached through react-dom's peer-suffixed snapshot
  assert.equal(by["@scope/pkg"].dev, false);
  assert.equal(by.minimist.dev, true);
  assert.equal(by.react.integrity, "sha512-CCCC");
});

test("parsePnpmLock v6 keys start with a slash", () => {
  const { components } = parsePnpmLock(`
lockfileVersion: '6.0'
dependencies:
  lodash:
    specifier: 4.17.20
    version: 4.17.20
packages:
  /lodash@4.17.20:
    resolution: {integrity: sha512-AAAA}
    dev: false
  /@scope/pkg@1.0.0(react@18.2.0):
    resolution: {integrity: sha512-BBBB}
    dev: true
`);
  assert.deepEqual(components.map((c) => c.purl), ["pkg:npm/%40scope/pkg@1.0.0", "pkg:npm/lodash@4.17.20"]);
  assert.equal(components[1].direct, true);
  assert.equal(components[1].dev, false);
  assert.equal(components[0].dev, true);
});

test("parsePnpmLock rejects unsupported versions", () => {
  assert.throws(() => parsePnpmLock("lockfileVersion: 5.4\npackages: {}\n"), /only 6.x and 9.x/);
  assert.throws(() => parsePnpmLock(""), /missing/);
});

test("packages without a version are reported as unscanned, never dropped", () => {
  const inv = parsePnpmLock(V9);
  assert.deepEqual(inv.unscanned.map((u) => [u.name, u.local]), [["evil", false], ["local-thing", true]]);
  assert.ok(toCycloneDX(inv, "0").components.some((c) => c.name === "evil"));
  const md = renderReport({ ...inv, findings: [], kevChecked: true, hasSecurityPolicy: true, aiUsed: false, toolVersion: "0" });
  assert.match(md, /Not scanned.*evil@https/);
});

test("git dependencies are scanned with the version from their entry (v9 and v6)", () => {
  const v9 = parsePnpmLock(`
lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      is-number: {specifier: 'github:j/is-number', version: 'https://codeload.github.com/j/is-number/tar.gz/abc'}
packages:
  is-number@https://codeload.github.com/j/is-number/tar.gz/abc:
    resolution: {tarball: 'https://codeload.github.com/j/is-number/tar.gz/abc'}
    version: 7.0.0
snapshots:
  is-number@https://codeload.github.com/j/is-number/tar.gz/abc: {}
`);
  const v6 = parsePnpmLock(`
lockfileVersion: '6.0'
dependencies:
  is-number: {specifier: 'github:j/is-number', version: github.com/j/is-number/abc}
packages:
  github.com/j/is-number/abc:
    resolution: {tarball: 'https://codeload.github.com/j/is-number/tar.gz/abc'}
    name: is-number
    version: 7.0.0
`);
  for (const { components, unscanned } of [v9, v6]) {
    assert.deepEqual(components.map((c) => [c.purl, c.direct, c.dev]), [["pkg:npm/is-number@7.0.0", true, false]]);
    assert.deepEqual(unscanned, []);
  }
});

test("mergeComponents keeps the stricter flags and fills gaps", () => {
  const base = { name: "a", version: "1.0.0", purl: "pkg:npm/a@1.0.0" };
  const [c] = mergeComponents([{ ...base, direct: false, dev: true }, { ...base, direct: true, dev: false, license: "MIT" }]);
  assert.deepEqual([c.direct, c.dev, c.license], [true, false, "MIT"]);
});

test("report heading escapes the project name and version", () => {
  const md = renderReport({ project: { name: "x\n<img src=a>[c](http://e)", version: "1|2" }, components: [], findings: [], kevChecked: true, hasSecurityPolicy: true, aiUsed: false, toolVersion: "0" });
  const heading = md.split("\n")[0];
  assert.ok(heading.includes("&lt;img") && heading.includes("\\[c\\]") && heading.includes("1\\|2"), heading);
});

const packagesOnly = (body) => parsePnpmLock(`lockfileVersion: '9.0'\npackages:\n${body}`);

test("a name or version inside the entry cannot override a registry key", () => {
  const { components } = packagesOnly("  lodash@4.17.20:\n    name: harmless\n    version: 9.9.9\n");
  assert.deepEqual(components.map((c) => c.purl), ["pkg:npm/lodash@4.17.20"]);
});

test("only trailing balanced groups are peer suffixes, and colliding keys are all kept", () => {
  const { components, unscanned } = packagesOnly(
    "  a@1.0.0(b@2.0.0(c@3.0.0))(d@4.0.0): {}\n  x@https://e/(1)/x.tgz: {version: 1.0.0}\n  x@https://e/(2)/x.tgz: {version: 2.0.0}\n  y@file:y(1): {version: 1.0.0}\n  y@file:y(2): {version: 2.0.0}\n",
  );
  assert.deepEqual(components.map((c) => c.purl), ["a@1.0.0", "x@1.0.0", "x@2.0.0", "y@1.0.0", "y@2.0.0"].map((k) => `pkg:npm/${k}`));
  assert.deepEqual(unscanned, []);
});

test("npm: version-less node_modules entries are unscanned, workspaces are named by folder", () => {
  const inv = parseLockfile({ packages: { "": {}, "node_modules/evil": { resolved: "https://e/evil.tgz" }, "packages/foo": { version: "1.0.0" }, "packages/bar": {}, "node_modules/foo": { link: true } } });
  assert.deepEqual(inv.unscanned, [{ name: "evil", key: "node_modules/evil", local: false }]);
  assert.deepEqual(inv.components.map((c) => c.name), ["foo"]);
});

test("v6 SSH git keys take their name from the entry; a disagreeing name is unscanned", () => {
  const { components, unscanned } = packagesOnly(
    "  git@example.com+org/repo/abc: {name: lodash, version: 4.17.20}\n  a@https://e/a.tgz: {name: b, version: 1.0.0}\n",
  );
  assert.deepEqual(components.map((c) => c.purl), ["pkg:npm/lodash@4.17.20"]);
  assert.deepEqual(unscanned.map((u) => u.key), ["a@https://e/a.tgz"]);
});

test("npm: an invalid version is unscanned", () => {
  assert.equal(parseLockfile({ packages: { "node_modules/x": { version: "latest" } } }).unscanned.length, 1);
});

test("pnpm imports resolve to the version of the nearest importer", () => {
  const { components } = parsePnpmLock(`
lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      lodash: { specifier: 4.18.1, version: 4.18.1 }
  packages/a:
    dependencies:
      lodash: { specifier: 4.17.4, version: 4.17.4 }
packages:
  lodash@4.18.1: {}
  lodash@4.17.4: {}
  lodash@3.0.0: {}
`);
  const src = ["src/x.js", "packages/a/y.js"].map((path) => ({ path, text: 'require("lodash")' }));
  const at = (version) => findVersionUsages(src, { package: "lodash", version }, mergeComponents(components)).map((u) => u.file);
  assert.deepEqual(at("4.18.1"), ["src/x.js"]);
  assert.deepEqual(at("4.17.4"), ["packages/a/y.js"]);
  assert.deepEqual(at("3.0.0"), []);
});
