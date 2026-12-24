import { test } from "node:test";
import assert from "node:assert/strict";
import { getJson } from "../src/osv.js";

// Plays back one step per call: an Error is thrown, a number is an HTTP status, 200 returns { ok: 1 }.
const script = (...steps) => {
  const f = async () => {
    const step = steps[f.calls++];
    if (step instanceof Error) throw step;
    return { ok: step === 200, status: step, json: async () => ({ ok: 1 }) };
  };
  f.calls = 0;
  return f;
};
const net = () => Object.assign(new TypeError("fetch failed"), { cause: { code: "ECONNRESET" } });
const noWait = [0, 0, 0];

test("getJson retries network errors, 429 and 5xx, then succeeds", async () => {
  const f = script(net(), 429, 503, 200);
  assert.deepEqual(await getJson(f, "https://x", undefined, noWait), { ok: 1 });
  assert.equal(f.calls, 4);
});

test("getJson gives up after the last retry and names the URL and cause", async () => {
  const f = script(net(), net(), net(), net(), 200);
  await assert.rejects(getJson(f, "https://x", undefined, noWait), /GET https:\/\/x failed: fetch failed \(ECONNRESET\) after 4 attempts/);
  assert.equal(f.calls, 4);
});

test("getJson does not retry a 404", async () => {
  const f = script(404, 200);
  await assert.rejects(getJson(f, "https://x", undefined, noWait), /HTTP 404$/);
  assert.equal(f.calls, 1);
});
