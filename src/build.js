import { execFileSync } from "node:child_process";
import { existsSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, dirname, isAbsolute, join, relative, resolve, sep } from "node:path";

// The whole checkout is untrusted (it may be a pull request), not just the scanned subfolder.
// npm and npx also put <project>/node_modules/.bin on PATH, so a planted git there would win.
const real = (p) => { try { return realpathSync(p); } catch { return resolve(p); } };
const inside = (child, parent) => { const rel = relative(parent, child); return rel === "" || (rel !== ".." && !rel.startsWith(".." + sep) && !isAbsolute(rel)); };

// Outermost ancestor holding a .git entry: the checkout root, or the folder itself.
function checkoutRoot(dir) {
  let top = dir;
  for (let d = dir, prev = ""; d !== prev; prev = d, d = dirname(d)) if (existsSync(join(d, ".git"))) top = d;
  return top;
}

// Roots we never trust, in lexical and resolved form (symlinks can point either way).
function untrustedRoots(scannedDir) {
  const scanned = resolve(scannedDir);
  const roots = [scanned, real(scanned), process.cwd(), real(process.cwd())];
  roots.push(checkoutRoot(scanned), checkoutRoot(real(scanned)));
  return [...new Set(roots)];
}

// A PATH entry is usable only if neither it, nor its resolved form, is under node_modules or an untrusted root.
function trustedEntry(entry, roots) {
  if (!entry || !isAbsolute(entry)) return false;
  return [resolve(entry), real(entry)].every((p) => !p.split(sep).includes("node_modules") && !roots.some((r) => inside(p, r)));
}

export function trustedPath(scannedDir, pathEnv = process.env.PATH ?? "") {
  const roots = untrustedRoots(scannedDir);
  return pathEnv.split(delimiter).filter((e) => trustedEntry(e, roots)).join(delimiter);
}

// Returns the resolved path of a git binary that is not inside the checkout, or null.
export function findGit(scannedDir, pathEnv = process.env.PATH ?? "") {
  const roots = untrustedRoots(scannedDir);
  const name = process.platform === "win32" ? "git.exe" : "git";
  for (const entry of pathEnv.split(delimiter)) {
    if (!trustedEntry(entry, roots)) continue;
    const candidate = join(entry, name);
    if (!existsSync(candidate)) continue;
    const exe = real(candidate); // run the resolved target, never a path an attacker could re-point
    if (!roots.some((r) => inside(exe, r)) && !exe.split(sep).includes("node_modules")) return exe;
  }
  return null;
}

// Only what git needs to run. No API keys or tokens reach the child process.
const ENV_KEYS = ["PATH", "SystemRoot", "SYSTEMROOT", "TEMP", "TMP", "HOME", "USERPROFILE"];

const git = (dir, ...args) => {
  const exe = findGit(dir);
  if (!exe) return "";
  const env = { GIT_NO_LAZY_FETCH: "1", GIT_TERMINAL_PROMPT: "0", GIT_ALLOW_PROTOCOL: "" };
  for (const k of ENV_KEYS) if (process.env[k] !== undefined) env[k] = process.env[k];
  env.PATH = trustedPath(dir);
  try {
    // Run from a neutral cwd and point git at the folder with -C; harden against a hostile .git/config.
    return execFileSync(exe, ["-c", "safe.bareRepository=explicit", "-c", "core.fsmonitor=false", "-C", dir, ...args], {
      cwd: tmpdir(),
      env,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
    }).trim();
  } catch {
    return "";
  }
};

// Which exact build is being scanned? Reads git first, then CI env vars (shallow or detached checkouts).
// Returns { commit, tag } (either may be ""), or null when neither is known.
// shortcut: no "dirty working tree" flag, add one if reports are made from uncommitted code.
export function getBuildInfo(dir, env = process.env) {
  const commit = git(dir, "rev-parse", "HEAD") || env.GITHUB_SHA || "";
  const tag = git(dir, "describe", "--tags", "--exact-match") || (env.GITHUB_REF_TYPE === "tag" ? env.GITHUB_REF_NAME : "") || "";
  const validCommit = /^[0-9a-f]{40,64}$/i.test(commit) ? commit.toLowerCase() : "";
  return validCommit || tag ? { commit: validCommit, tag } : null;
}
