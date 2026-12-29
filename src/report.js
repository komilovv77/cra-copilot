import { SEVERITY_RANK } from "./osv.js";

// Advisory text, code and AI output are untrusted: neutralize HTML and table breaks.
const cell = (s) =>
  String(s ?? "")
    .replace(/[\\`*_[\]()!|]/g, "\\$&")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replace(/\r\n|[\r\n\u2028\u2029]/g, " ").replace(/[\u0000-\u001f\u007f]/g, "");
// Code span whose fence is longer than any backtick run inside, so content can't escape it.
const code = (s) => {
  const text = String(s ?? "").replace(/\r\n|[\r\n\u2028\u2029]/g, " ").replace(/[\u0000-\u001f\u007f]/g, "").replaceAll("|", "\\|");
  const fence = "`".repeat(Math.max(0, ...(text.match(/`+/g) ?? []).map((r) => r.length)) + 1);
  return `${fence} ${text} ${fence}`;
};
const buildLabel = (b) => (b ? [b.tag && `tag ${code(b.tag)}`, b.commit && `commit ${code(b.commit.slice(0, 12))}`].filter(Boolean).join(", ") : "unknown (not a git checkout)");
const VERDICT_LABEL = {
  reachable: "🔴 reachable",
  imported: "🟠 imported",
  uncertain: "🟡 uncertain",
  transitive: "⚪ transitive",
  not_imported: "🟢 not imported",
  not_reachable: "🟢 not reachable",
  not_analyzed: "⚪ not analyzed",
};

export function renderReport({ project, components, findings, kevChecked, hasSecurityPolicy, aiUsed, toolVersion, build = null, unscanned = [], specVersion = "1.5" }) {
  const sorted = [...findings].sort(
    (a, b) => Number(b.kev) - Number(a.kev) || SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] || a.package.localeCompare(b.package),
  );
  const count = (pred) => findings.filter(pred).length;
  const kev = sorted.filter((f) => f.kev);
  const direct = components.filter((c) => c.direct).length;
  const unknown = components.filter((c) => c.direct === undefined).length; // SBOM files don't say
  const notJs = count((f) => f.verdict === "not_analyzed");

  const lines = [
    `# CRA vulnerability report: ${cell(project.name)}@${cell(project.version)}`,
    "",
    `Generated ${new Date().toISOString().slice(0, 10)} by cra-copilot ${toolVersion}. Supports Annex I Part II and Article 14 of the EU Cyber Resilience Act (Regulation (EU) 2024/2847). This is engineering evidence, not legal advice.`,
    "",
    "## Summary",
    "",
    "| Metric | Value |",
    "|---|---|",
    `| Build scanned | ${buildLabel(build)} |`,
    `| Components in SBOM | ${components.length} (${direct} direct, ${components.length - direct - unknown} transitive${unknown ? `, ${unknown} from the SBOM file` : ""}) |`,
    ...(unscanned.length ? [`| Not scanned (no usable version, or unsupported type) | ${unscanned.map((u) => code(u.key) + (u.local ? " (local folder)" : "")).join(", ")} |`] : []),
    `| Known vulnerabilities | ${findings.length} |`,
    `| Critical / High / Moderate / Low / Not rated | ${["CRITICAL", "HIGH", "MODERATE", "LOW", "UNKNOWN"].map((s) => count((f) => f.severity === s)).join(" / ")} |`,
    `| Actively exploited (CISA KEV) | ${kevChecked ? kev.length : "not checked"} |`,
    `| Reachable or imported in your code | ${count((f) => ["reachable", "imported"].includes(f.verdict))}${notJs ? ` (${notJs} not analyzed: import analysis covers JavaScript only)` : ""} |`,
    `| AI reachability triage | ${aiUsed ? "on" : "off (static import analysis only)"} |`,
    "",
  ];

  if (kev.length) {
    lines.push(
      "## ⚠️ Actively exploited vulnerabilities (CRA Article 14)",
      "",
      "These are listed in the CISA Known Exploited Vulnerabilities catalogue. From 11 September 2026, manufacturers must notify actively exploited vulnerabilities in their products through the ENISA single reporting platform: an early warning within **24 hours** of becoming aware, a notification within **72 hours**, and a final report within **14 days** after a fix is available.",
      "",
      ...kev.map((f) => `- **${cell(f.id)}** (${cell(f.aliases.filter((a) => a.startsWith("CVE-")).join(", "))}) in ${code(`${f.package}@${f.version}`)}: ${cell(f.summary)}. Fixed in: ${cell(f.fixed.join(", ") || "no fix listed")}.`),
      "",
    );
  }

  lines.push("## Findings", "");
  if (!sorted.length) {
    lines.push("No known vulnerabilities found in OSV.dev for the components in the SBOM.", "");
  } else {
    lines.push(
      "| Severity | Package | Advisory | Fixed in | Dependency | Reachability | KEV |",
      "|---|---|---|---|---|---|---|",
      ...sorted.map(
        (f) =>
          `| ${f.severity} | ${code(`${f.package}@${f.version}`)} | [${cell(f.id)}](${f.url}) ${cell(f.summary)} | ${cell(f.fixed.join(", ") || "none")} | ${f.direct === undefined ? "unknown" : f.direct ? "direct" : "transitive"}${f.dev ? " (dev)" : ""} | ${VERDICT_LABEL[f.verdict]} | ${f.kev ? "**yes**" : ""} |`,
      ),
      "",
    );
  }

  const triaged = sorted.filter((f) => f.usages?.length);
  if (triaged.length) {
    lines.push("## Reachability notes", "");
    for (const f of triaged) {
      lines.push(
        `### ${cell(f.id)} in ${code(f.package)}`,
        "",
        `**${VERDICT_LABEL[f.verdict]}**${f.confidence ? ` (confidence: ${f.confidence})` : ""}: ${cell(f.reason)}`,
        "",
        ...f.usages.slice(0, 10).map((u) => `- ${code(`${u.file}:${u.line}`)} ${code(u.code)}`),
        ...(f.usages.length > 10 ? [`- ...and ${f.usages.length - 10} more`] : []),
        "",
      );
    }
  }

  const noOpenHighs = !findings.some((f) => (SEVERITY_RANK[f.severity] >= 3 || f.severity === "UNKNOWN") && f.verdict !== "not_reachable");
  const box = (ok) => (ok ? "[x]" : "[ ]");
  lines.push(
    "## CRA Annex I Part II checklist",
    "",
    `- ${box(true)} (1) Components identified and documented in a machine-readable SBOM (\`sbom.cdx.json\`, CycloneDX ${specVersion})`,
    `- ${box(noOpenHighs)} (2) No unresolved high or critical vulnerabilities that may be reachable`,
    `- ${box(true)} (3) Security testing performed (this automated scan; add your own tests and reviews)`,
    `- ${box(hasSecurityPolicy)} (5) Coordinated vulnerability disclosure policy published (\`SECURITY.md\`)`,
    `- ${box(hasSecurityPolicy)} (6) Contact address for reporting vulnerabilities`,
    "- [ ] (7) Mechanism to distribute security updates securely (check manually)",
    "- [ ] (8) Security updates provided free of charge, with advisory messages (check manually)",
    "",
    "Items (4) public disclosure of fixed vulnerabilities and the Article 13 support period are organizational duties this tool cannot verify.",
    "",
  );
  return lines.join("\n");
}
