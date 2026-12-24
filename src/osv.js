const OSV = "https://api.osv.dev/v1";
const KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

export const SEVERITY_RANK = { UNKNOWN: 0, LOW: 1, MODERATE: 2, HIGH: 3, CRITICAL: 4 };

// Retries network errors, timeouts, HTTP 429 and 5xx. Other statuses (e.g. 404) fail at once.
// Safe for the querybatch POST too: it only reads.
export async function getJson(fetchImpl, url, init, delays = [500, 1500, 4000]) {
  for (let attempt = 0; ; attempt++) {
    let reason;
    let retry = true;
    try {
      const res = await fetchImpl(url, { ...init, signal: AbortSignal.timeout(30_000) });
      if (res.ok) return await res.json();
      reason = `HTTP ${res.status}`;
      retry = res.status === 429 || res.status >= 500;
    } catch (err) {
      reason = err.cause?.code ? `${err.message} (${err.cause.code})` : err.message;
    }
    if (!retry || attempt >= delays.length) {
      throw new Error(`${init?.method ?? "GET"} ${url} failed: ${reason}${attempt ? ` after ${attempt + 1} attempts` : ""}`);
    }
    await new Promise((done) => setTimeout(done, delays[attempt]));
  }
}

// Queries OSV.dev for every component, then fetches full advisory details.
export async function scanComponents(components, fetchImpl = fetch) {
  const hits = []; // [component, vulnId]
  for (let i = 0; i < components.length; i += 1000) {
    const chunk = components.slice(i, i + 1000);
    const body = { queries: chunk.map((c) => ({ package: { name: c.name, ecosystem: "npm" }, version: c.version })) };
    const data = await getJson(fetchImpl, `${OSV}/querybatch`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    });
    // shortcut: ignores OSV per-query next_page_token (only hit with >1000 vulns for one package version).
    data.results.forEach((r, j) => (r.vulns ?? []).forEach((v) => hits.push([chunk[j], v.id])));
  }

  const ids = [...new Set(hits.map(([, id]) => id))];
  const details = new Map();
  for (let i = 0; i < ids.length; i += 10) {
    await Promise.all(
      ids.slice(i, i + 10).map(async (id) => details.set(id, await getJson(fetchImpl, `${OSV}/vulns/${encodeURIComponent(id)}`))),
    );
  }

  return hits.map(([c, id]) => toFinding(c, details.get(id)));
}

function toFinding(component, vuln) {
  const raw = String(vuln.database_specific?.severity ?? "UNKNOWN").toUpperCase();
  const severity = raw === "MEDIUM" ? "MODERATE" : raw in SEVERITY_RANK ? raw : "UNKNOWN";
  const fixed = [
    ...new Set(
      (vuln.affected ?? [])
        .filter((a) => a.package?.ecosystem === "npm" && a.package?.name === component.name)
        .flatMap((a) => a.ranges ?? [])
        .flatMap((r) => r.events ?? [])
        .map((e) => e.fixed)
        .filter(Boolean),
    ),
  ];
  return {
    id: vuln.id,
    aliases: vuln.aliases ?? [],
    summary: vuln.summary ?? "",
    details: vuln.details ?? "",
    package: component.name,
    version: component.version,
    direct: component.direct,
    dev: component.dev,
    severity,
    fixed,
    url: `https://osv.dev/vulnerability/${encodeURIComponent(vuln.id)}`,
    kev: false,
  };
}

// Returns the set of CVE IDs CISA lists as known exploited, or null if the feed is unreachable.
export async function loadKev(fetchImpl = fetch) {
  try {
    const data = await getJson(fetchImpl, KEV_URL);
    return new Set(data.vulnerabilities.map((v) => v.cveID));
  } catch (err) {
    console.warn(`warning: CISA KEV feed unavailable (${err.message}); exploited-in-the-wild check skipped`);
    return null;
  }
}

// CI gate: fail on any KEV hit or any finding at/above the threshold.
// AI verdicts are advisory only: scanned code may come from an untrusted PR and could
// prompt-inject a "not_reachable" answer, so they must never loosen the gate.
export function shouldFail(findings, failOn) {
  if (failOn === "none") return false;
  const min = SEVERITY_RANK[failOn.toUpperCase()];
  return findings.some((f) => f.kev || SEVERITY_RANK[f.severity] >= min);
}

export function markKev(findings, kev) {
  if (kev) for (const f of findings) f.kev = [f.id, ...f.aliases].some((id) => kev.has(id));
  return findings;
}
