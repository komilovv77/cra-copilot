import { execFileSync } from "node:child_process";

const git = (dir, ...args) => {
  try {
    return execFileSync("git", args, { cwd: dir, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();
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
