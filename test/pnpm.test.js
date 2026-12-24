import { test } from "node:test";
import assert from "node:assert/strict";
import { parsePnpmLock } from "../src/pnpm.js";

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
  assert.deepEqual(Object.keys(by).sort(), ["@scope/pkg", "lodash", "minimist", "react", "react-dom"]); // no git/file deps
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
