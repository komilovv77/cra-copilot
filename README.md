# CRA Copilot

[![CI](https://github.com/komilovv77/cra-copilot/actions/workflows/ci.yml/badge.svg)](https://github.com/komilovv77/cra-copilot/actions/workflows/ci.yml) [![Release](https://img.shields.io/github/v/release/komilovv77/cra-copilot)](https://github.com/komilovv77/cra-copilot/releases) [![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**AI-assisted EU Cyber Resilience Act readiness for npm projects, and for Python, Java, PHP, Go, Rust, .NET and Ruby through an SBOM file.** One command (or one GitHub Action step) produces the vulnerability-handling evidence the CRA asks software manufacturers for:

- 📦 **SBOM**: a CycloneDX 1.5 software bill of materials from your `package-lock.json` or `pnpm-lock.yaml`, with hashes (and licenses for npm) (CRA Annex I, Part II (1)).
- 🔍 **Vulnerability scan**: every component checked against [OSV.dev](https://osv.dev) (GitHub advisories, npm, and more).
- 🚨 **Actively exploited check**: findings matched against the [CISA KEV catalogue](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), flagged with the CRA Article 14 reporting deadlines (24 h / 72 h / 14 days).
- 🧠 **AI reachability triage**: static import analysis finds where each vulnerable package is used, then Claude reads the advisory and the code around it and decides whether the vulnerable function is actually *reachable*. Fewer false alarms, and a written reason for each decision.
- 📝 **CRA report**: a Markdown report with findings, triage reasoning, and an Annex I Part II checklist. In GitHub Actions it is also posted to the job summary.

> Why now: the CRA (Regulation (EU) 2024/2847) requires manufacturers to report actively exploited vulnerabilities from **11 September 2026**, and applies in full from **11 December 2027**. Products with digital elements sold in the EU need an SBOM and a vulnerability-handling process.

## Quick start

```bash
npx github:komilovv77/cra-copilot ./my-project
```

Output goes to `cra-report/`:

| File | What it is |
|---|---|
| `sbom.cdx.json` | CycloneDX 1.5 SBOM |
| `findings.json` | Machine-readable findings with severity, fix versions, KEV status, and reachability verdict |
| `cra-report.md` | Human-readable CRA report ([example](examples/vulnerable-app/cra-report/cra-report.md)) |

Each report and SBOM is stamped with the **git commit and tag** it was made from (`Build scanned` in the report, `git:commit` and `git:tag` properties in the SBOM). Months later you can show what was known about that exact release. Run the scan on a tag checkout, and keep the files with the release: `actions/upload-artifact` keeps them for at most 90 days, so for the long term, attach `cra-report/` to the GitHub Release or archive it yourself.

### Python, Java, PHP, Go, Rust, .NET and Ruby

For these, first make a CycloneDX JSON SBOM with a free tool such as [Syft](https://github.com/anchore/syft), then pass it in. No lockfile is needed:

```bash
syft dir:./my-project --source-name my-project --source-version 1.0.0 \
  --select-catalogers "-github-actions" -o cyclonedx-json=sbom.json
npx github:komilovv77/cra-copilot ./my-project --sbom sbom.json
```

The name and version go into the report title. `--select-catalogers "-github-actions"` leaves out your CI actions, which this tool can't check.

> **Python: pin your versions first.** Syft silently skips packages without an exact version (`requests>=2.0`, `pyyaml`), so their vulnerabilities would be missing from the report. Inside the project's virtual environment, run `pip freeze > requirements-frozen.txt` in the project folder, then run Syft.

You get the vulnerability scan, the exploited check and the report. Import analysis and AI triage cover JavaScript only, so findings in other languages are marked `not analyzed` and need a check by hand. If the folder also has an npm or pnpm lockfile, both are scanned.

To turn on AI triage, set `ANTHROPIC_API_KEY` (or sign in with `ant auth login` and pass `--ai`).

### Options

```
--sbom <file>      Also scan a CycloneDX JSON SBOM (from Syft, cdxgen, ...): Python, Java,
                   PHP, Go, Rust, .NET, Ruby and npm. Needs no lockfile.
--out <dir>        Output directory (default: cra-report)
--fail-on <level>  Exit 1 if any finding is at this severity or above, or is
                   actively exploited (KEV):
                   none | low | moderate | high | critical (default: none)
--ai / --no-ai     Force Claude reachability triage on or off
--ai-max <n>       Max findings sent to Claude (default: 25)
--model <id>       Claude model (default: claude-opus-5-5)
```

## GitHub Action

```yaml
name: CRA
on: [push, pull_request]
permissions:
  contents: read
jobs:
  cra:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: komilovv77/cra-copilot@main
        with:
          fail-on: high
          anthropic-api-key: ${{ secrets.ANTHROPIC_API_KEY }} # optional
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: cra-report
          path: cra-report/
```

## How reachability triage works

1. **Static pass**: every first-party source file (`.js`, `.ts`, `.jsx`, `.tsx`, `.vue`, `.svelte`, ...) is searched for `import`/`require` of the vulnerable package. When several versions are installed, the lockfile decides which one an import gets. Each finding is labelled `imported`, `not imported` (declared but unused), or `transitive`.
2. **AI pass** (optional): for `imported` findings, Claude gets the full advisory plus ±30 lines around each import. It returns a strict JSON verdict (`reachable` / `not_reachable` / `uncertain`), a confidence level, and a short reason that names the lines involved. The prompt tells it to answer `uncertain` when in doubt, and to treat the advisory and the code as untrusted data (a prompt-injection guard).
3. **Gate**: `--fail-on` counts every finding at or above the threshold, plus any actively exploited (KEV) finding and any finding without a severity rating (it may be critical). AI verdicts are advisory only and never loosen the gate: the scanned code may come from an untrusted pull request, and a planted comment could try to talk the model into "not reachable". Untrusted text (advisories, code, AI output) is escaped before it goes into the prompt or the Markdown report.

AI failures never break the scan: they turn into `uncertain` with a note to review manually.

## Limitations

- npm (lockfile v2/v3) and pnpm (lockfile v6/v9). If both lockfiles exist, both are scanned and merged. Yarn lockfiles are not read. Other languages need an SBOM file (`--sbom`), and the scan is only as complete as that file. Go module names are case-sensitive: if the tool lowercased one everywhere in the file, its vulnerabilities are missed.
- From an SBOM file, OS packages (deb, rpm, apk), GitHub Actions, C/C++ and other types are listed as not scanned, and `--fail-on` then fails. Leave them out when you create the SBOM if they are not part of your product.
- pnpm lockfiles don't record licenses, so the SBOM has none for pnpm projects. Packages with no version in the lockfile (such as `file:` folders) are listed as not scanned; if one is third-party, `--fail-on` fails.
- The scan trusts what the lockfile says. It does not download packages to check that a git or tarball dependency really is the version it claims, so review lockfile changes in pull requests.
- Reachability is a triage aid, not proof. Dynamic imports with computed names, and use through a transitive parent, are not traced.
- The report is engineering evidence for CRA conformity work, not legal advice.

## Development

```bash
npm install
npm test
node src/cli.js examples/vulnerable-app --no-ai
```

## License

MIT
