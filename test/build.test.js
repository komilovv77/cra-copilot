import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, writeFileSync, rmSync, mkdirSync, symlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, dirname, join } from "node:path";
import { getBuildInfo, findGit, trustedPath } from "../src/build.js";
import { toCycloneDX, parseLockfile } from "../src/sbom.js";
import { renderReport } from "../src/report.js";

const git = (cwd, ...args) => execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@t", ...args], { cwd, encoding: "utf8" }).trim();
const tmp = () => mkdtempSync(join(tmpdir(), "cra-build-"));
const SHA = "a".repeat(40);

test("getBuildInfo reads commit and exact tag from git", () => {
  const dir = tmp();
  try {
    git(dir, "init", "-q");
    writeFileSync(join(dir, "f"), "x");
    git(dir, "add", ".");
    git(dir, "commit", "-q", "-m", "init");
    assert.deepEqual(getBuildInfo(dir, {}), { commit: git(dir, "rev-parse", "HEAD"), tag: "" });
    git(dir, "tag", "v1.2.3");
    assert.equal(getBuildInfo(dir, {}).tag, "v1.2.3");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("getBuildInfo falls back to CI env vars outside a git checkout", () => {
  const dir = tmp();
  try {
    const env = { GITHUB_SHA: SHA.toUpperCase(), GITHUB_REF_TYPE: "tag", GITHUB_REF_NAME: "v9.9.9" };
    assert.deepEqual(getBuildInfo(dir, env), { commit: SHA, tag: "v9.9.9" });
    assert.equal(getBuildInfo(dir, { GITHUB_REF_TYPE: "branch", GITHUB_REF_NAME: "main" }), null);
    assert.equal(getBuildInfo(dir, { GITHUB_SHA: "not-a-sha" }), null);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

const inventory = parseLockfile({ packages: { "": { name: "demo", version: "1.0.0" } } });

test("SBOM records the build as properties, and omits them without build info", () => {
  const props = toCycloneDX(inventory, "0.0.0", { commit: SHA, tag: "v1.0.0" }).metadata.component.properties;
  assert.deepEqual(props, [{ name: "git:commit", value: SHA }, { name: "git:tag", value: "v1.0.0" }]);
  assert.equal(toCycloneDX(inventory, "0.0.0").metadata.component.properties, undefined);
});

test("report shows the build, escaped, or says it is unknown", () => {
  const base = { ...inventory, findings: [], kevChecked: true, hasSecurityPolicy: true, aiUsed: false, toolVersion: "0.0.0" };
  const md = renderReport({ ...base, build: { commit: SHA, tag: "v1`|<b>" } });
  assert.match(md, /commit ` aaaaaaaaaaaa `/);
  // Hostile tag stays inside a longer-fenced code span, with the table pipe escaped.
  assert.match(md, /tag `` v1`\\\|<b> ``/);
  assert.match(renderReport(base), /unknown \(not a git checkout\)/);
});

test("findGit never picks a git binary from the scanned folder or a relative PATH entry", () => {
  const dir = tmp();
  try {
    const exe = process.platform === "win32" ? "git.exe" : "git";
    writeFileSync(join(dir, exe), "planted");
    const real = findGit(dir);
    assert.ok(real, "git is installed");
    const hostilePath = [dir, ".", process.env.PATH].join(delimiter);
    const found = findGit(dir, hostilePath);
    assert.equal(found, real);
    assert.notEqual(dirname(found), dir);
    assert.equal(findGit(dir, [dir, "."].join(delimiter)), null);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("findGit ignores node_modules/.bin and the checkout root above the scanned subfolder", () => {
  const root = tmp();
  try {
    const exe = process.platform === "win32" ? "git.exe" : "git";
    mkdirSync(join(root, ".git"));
    mkdirSync(join(root, "sub"));
    const bin = join(root, "node_modules", ".bin");
    mkdirSync(bin, { recursive: true });
    writeFileSync(join(bin, exe), "planted");
    writeFileSync(join(root, exe), "planted");
    const real = findGit(join(root, "sub"));
    assert.ok(real);
    assert.equal(findGit(join(root, "sub"), [bin, root, process.env.PATH].join(delimiter)), real);
    assert.equal(findGit(join(root, "sub"), [bin, root].join(delimiter)), null);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("findGit rejects a PATH entry that is a symlink into the checkout, and trustedPath drops untrusted entries", () => {
  const root = tmp();
  const outside = tmp();
  try {
    const exe = process.platform === "win32" ? "git.exe" : "git";
    mkdirSync(join(root, ".git"));
    mkdirSync(join(root, "tools"));
    writeFileSync(join(root, "tools", exe), "planted");
    const link = join(outside, "looks-safe");
    let linked = true;
    try { symlinkSync(join(root, "tools"), link, "junction"); } catch { linked = false; } // symlinks may need privileges on Windows
    const p = [join(root, "tools"), linked ? link : "", process.env.PATH].join(delimiter);
    const found = findGit(root, p);
    assert.ok(found);
    assert.ok(!found.startsWith(root), "must not run anything from the checkout");
    const kept = trustedPath(root, p).split(delimiter);
    assert.ok(!kept.includes(join(root, "tools")));
    if (linked) assert.ok(!kept.includes(link));
  } finally {
    rmSync(root, { recursive: true, force: true });
    rmSync(outside, { recursive: true, force: true });
  }
});
