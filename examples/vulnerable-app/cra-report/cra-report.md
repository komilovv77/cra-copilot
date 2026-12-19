# CRA vulnerability report: vulnerable-app@1.0.0

Generated 2026-12-19 by cra-copilot 0.1.0. Supports Annex I Part II and Article 14 of the EU Cyber Resilience Act (Regulation (EU) 2024/2847). This is engineering evidence, not legal advice.

## Summary

| Metric | Value |
|---|---|
| Components in SBOM | 4 (3 direct, 1 transitive) |
| Known vulnerabilities | 30 |
| Critical / High / Moderate / Low | 1 / 13 / 15 / 1 |
| Actively exploited (CISA KEV) | 0 |
| Reachable or imported in your code | 29 |
| AI reachability triage | off (static import analysis only) |

## Findings

| Severity | Package | Advisory | Fixed in | Dependency | Reachability | KEV |
|---|---|---|---|---|---|---|
| CRITICAL | ` minimist@1.2.5 ` | [GHSA-xvch-5gv4-984h](https://osv.dev/vulnerability/GHSA-xvch-5gv4-984h) Prototype Pollution in minimist | 1.2.6, 0.2.4 | direct | 🟢 not imported |  |
| HIGH | ` axios@0.21.0 ` | [GHSA-3g43-6gmg-66jw](https://osv.dev/vulnerability/GHSA-3g43-6gmg-66jw) axios Vulnerable to Credential Theft and Response Hijacking via Prototype Pollution Gadget in Config Merge | 1.15.2, 0.31.1 | direct | 🟠 imported |  |
| HIGH | ` axios@0.21.0 ` | [GHSA-43fc-jf86-j433](https://osv.dev/vulnerability/GHSA-43fc-jf86-j433) Axios is Vulnerable to Denial of Service via \_\_proto\_\_ Key in mergeConfig | 1.13.5, 0.30.3 | direct | 🟠 imported |  |
| HIGH | ` axios@0.21.0 ` | [GHSA-6chq-wfr3-2hj9](https://osv.dev/vulnerability/GHSA-6chq-wfr3-2hj9) Axios: Header Injection via Prototype Pollution | 1.15.1, 0.31.1 | direct | 🟠 imported |  |
| HIGH | ` axios@0.21.0 ` | [GHSA-cph5-m8f7-6c5x](https://osv.dev/vulnerability/GHSA-cph5-m8f7-6c5x) axios Inefficient Regular Expression Complexity vulnerability | 0.21.2 | direct | 🟠 imported |  |
| HIGH | ` axios@0.21.0 ` | [GHSA-hfxv-24rg-xrqf](https://osv.dev/vulnerability/GHSA-hfxv-24rg-xrqf) Axios: Regular Expression Denial of Service \(ReDoS\) via Cookie Name Injection | 1.16.0, 0.32.0 | direct | 🟠 imported |  |
| HIGH | ` axios@0.21.0 ` | [GHSA-j5f8-grm9-p9fc](https://osv.dev/vulnerability/GHSA-j5f8-grm9-p9fc) Axios: Proxy-Authorization header leaks to redirect target when proxy is re-evaluated to direct connection | 1.16.0, 0.32.0 | direct | 🟠 imported |  |
| HIGH | ` axios@0.21.0 ` | [GHSA-jr5f-v2jv-69x6](https://osv.dev/vulnerability/GHSA-jr5f-v2jv-69x6) axios Requests Vulnerable To Possible SSRF and Credential Leakage via Absolute URL | 1.8.2, 0.30.0 | direct | 🟠 imported |  |
| HIGH | ` axios@0.21.0 ` | [GHSA-p92q-9vqr-4j8v](https://osv.dev/vulnerability/GHSA-p92q-9vqr-4j8v) Axios: Proxy-Authorization Credential Leak to Origin Server Across HTTP-to-HTTPS Redirect in Axios Node.js HTTP Adapter | 1.16.0, 0.32.0 | direct | 🟠 imported |  |
| HIGH | ` axios@0.21.0 ` | [GHSA-pf86-5x62-jrwf](https://osv.dev/vulnerability/GHSA-pf86-5x62-jrwf) Axios: Prototype Pollution Gadgets - Response Tampering, Data Exfiltration, and Request Hijacking | 1.15.1, 0.31.1 | direct | 🟠 imported |  |
| HIGH | ` axios@0.21.0 ` | [GHSA-pjwm-pj3p-43mv](https://osv.dev/vulnerability/GHSA-pjwm-pj3p-43mv) axios's shouldBypassProxy does not recognize IPv4-mapped IPv6 addresses, allowing NO\_PROXY bypass \(incomplete fix for CVE-2025-62718\) | 1.16.0, 0.32.0 | direct | 🟠 imported |  |
| HIGH | ` axios@0.21.0 ` | [GHSA-pmwg-cvhr-8vh7](https://osv.dev/vulnerability/GHSA-pmwg-cvhr-8vh7) Axios: Incomplete Fix for CVE-2025-62718 — NO\_PROXY Protection Bypassed via RFC 1122 Loopback Subnet \(127.0.0.0/8\) in Axios 1.15.0 | 1.15.1, 0.31.1 | direct | 🟠 imported |  |
| HIGH | ` lodash@4.17.20 ` | [GHSA-35jh-r3h4-6jhm](https://osv.dev/vulnerability/GHSA-35jh-r3h4-6jhm) Command Injection in lodash | 4.17.21 | direct | 🟠 imported |  |
| HIGH | ` lodash@4.17.20 ` | [GHSA-r5fr-rjxr-66jc](https://osv.dev/vulnerability/GHSA-r5fr-rjxr-66jc) lodash vulnerable to Code Injection via \`\_.template\` imports key names | 4.18.0 | direct | 🟠 imported |  |
| MODERATE | ` axios@0.21.0 ` | [GHSA-3p68-rc4w-qgx5](https://osv.dev/vulnerability/GHSA-3p68-rc4w-qgx5) Axios has a NO\_PROXY Hostname Normalization Bypass that Leads to SSRF | 1.15.0, 0.31.0 | direct | 🟠 imported |  |
| MODERATE | ` axios@0.21.0 ` | [GHSA-4w2v-q235-vp99](https://osv.dev/vulnerability/GHSA-4w2v-q235-vp99) Axios vulnerable to Server-Side Request Forgery | 0.21.1 | direct | 🟠 imported |  |
| MODERATE | ` axios@0.21.0 ` | [GHSA-5c9x-8gcm-mpgx](https://osv.dev/vulnerability/GHSA-5c9x-8gcm-mpgx) Axios' HTTP adapter-streamed uploads bypass maxBodyLength when maxRedirects: 0 | 1.15.1, 0.31.1 | direct | 🟠 imported |  |
| MODERATE | ` axios@0.21.0 ` | [GHSA-62hf-57xw-28j9](https://osv.dev/vulnerability/GHSA-62hf-57xw-28j9) Axios: unbounded recursion in toFormData causes DoS via deeply nested request data | 1.15.1, 0.31.1 | direct | 🟠 imported |  |
| MODERATE | ` axios@0.21.0 ` | [GHSA-7q8q-rj6j-mhjq](https://osv.dev/vulnerability/GHSA-7q8q-rj6j-mhjq) Axios: Nested axios option objects can consume polluted prototype values | 0.33.0, 1.18.0 | direct | 🟠 imported |  |
| MODERATE | ` axios@0.21.0 ` | [GHSA-898c-q2cr-xwhg](https://osv.dev/vulnerability/GHSA-898c-q2cr-xwhg) axios has DoS & Header Injection via Prototype Pollution Read-Side Gadgets in axios merge functions | 1.16.0, 0.32.0 | direct | 🟠 imported |  |
| MODERATE | ` axios@0.21.0 ` | [GHSA-fvcv-3m26-pcqx](https://osv.dev/vulnerability/GHSA-fvcv-3m26-pcqx) Axios has Unrestricted Cloud Metadata Exfiltration via Header Injection Chain | 1.15.0, 0.31.0 | direct | 🟠 imported |  |
| MODERATE | ` axios@0.21.0 ` | [GHSA-m7pr-hjqh-92cm](https://osv.dev/vulnerability/GHSA-m7pr-hjqh-92cm) Axios: no\_proxy bypass via IP alias allows SSRF | 1.15.1, 0.31.1 | direct | 🟠 imported |  |
| MODERATE | ` axios@0.21.0 ` | [GHSA-mmx7-hfxf-jppx](https://osv.dev/vulnerability/GHSA-mmx7-hfxf-jppx) Axios: Prototype pollution gadgets can alter axios request construction | 1.18.0, 0.33.0 | direct | 🟠 imported |  |
| MODERATE | ` axios@0.21.0 ` | [GHSA-vf2m-468p-8v99](https://osv.dev/vulnerability/GHSA-vf2m-468p-8v99) Axios: HTTP adapter streamed responses bypass maxContentLength | 1.15.1, 0.31.1 | direct | 🟠 imported |  |
| MODERATE | ` axios@0.21.0 ` | [GHSA-w9j2-pvgh-6h63](https://osv.dev/vulnerability/GHSA-w9j2-pvgh-6h63) Axios: Authentication Bypass via Prototype Pollution Gadget in \`validateStatus\` Merge Strategy | 1.15.1, 0.31.1 | direct | 🟠 imported |  |
| MODERATE | ` axios@0.21.0 ` | [GHSA-wf5p-g6vw-rhxx](https://osv.dev/vulnerability/GHSA-wf5p-g6vw-rhxx) Axios Cross-Site Request Forgery Vulnerability | 1.6.0, 0.28.0 | direct | 🟠 imported |  |
| MODERATE | ` axios@0.21.0 ` | [GHSA-xx6v-rp6x-q39c](https://osv.dev/vulnerability/GHSA-xx6v-rp6x-q39c) Axios: XSRF Token Cross-Origin Leakage via Prototype Pollution Gadget in \`withXSRFToken\` Boolean Coercion | 1.15.1, 0.31.1 | direct | 🟠 imported |  |
| MODERATE | ` lodash@4.17.20 ` | [GHSA-29mw-wpgm-hmr9](https://osv.dev/vulnerability/GHSA-29mw-wpgm-hmr9) Regular Expression Denial of Service \(ReDoS\) in lodash | 4.17.21 | direct | 🟠 imported |  |
| MODERATE | ` lodash@4.17.20 ` | [GHSA-xxjr-mmjv-4gpg](https://osv.dev/vulnerability/GHSA-xxjr-mmjv-4gpg) Lodash has Prototype Pollution Vulnerability in \`\_.unset\`, \`\_.omit\`, and \`\_.pullAt\` functions | 4.17.23 | direct | 🟠 imported |  |
| LOW | ` axios@0.21.0 ` | [GHSA-xhjh-pmcv-23jw](https://osv.dev/vulnerability/GHSA-xhjh-pmcv-23jw) Axios: Null Byte Injection via Reverse-Encoding in AxiosURLSearchParams | 1.15.1, 0.31.1 | direct | 🟠 imported |  |

## Reachability notes

### GHSA-3g43-6gmg-66jw in ` axios `

**🟠 imported**: Imported in 1 file\(s\).

- ` server.js:3 ` ` const axios = require("axios"); `

### GHSA-43fc-jf86-j433 in ` axios `

**🟠 imported**: Imported in 1 file\(s\).

- ` server.js:3 ` ` const axios = require("axios"); `

### GHSA-6chq-wfr3-2hj9 in ` axios `

**🟠 imported**: Imported in 1 file\(s\).

- ` server.js:3 ` ` const axios = require("axios"); `

### GHSA-cph5-m8f7-6c5x in ` axios `

**🟠 imported**: Imported in 1 file\(s\).

- ` server.js:3 ` ` const axios = require("axios"); `

### GHSA-hfxv-24rg-xrqf in ` axios `

**🟠 imported**: Imported in 1 file\(s\).

- ` server.js:3 ` ` const axios = require("axios"); `

### GHSA-j5f8-grm9-p9fc in ` axios `

**🟠 imported**: Imported in 1 file\(s\).

- ` server.js:3 ` ` const axios = require("axios"); `

### GHSA-jr5f-v2jv-69x6 in ` axios `

**🟠 imported**: Imported in 1 file\(s\).

- ` server.js:3 ` ` const axios = require("axios"); `

### GHSA-p92q-9vqr-4j8v in ` axios `

**🟠 imported**: Imported in 1 file\(s\).

- ` server.js:3 ` ` const axios = require("axios"); `

### GHSA-pf86-5x62-jrwf in ` axios `

**🟠 imported**: Imported in 1 file\(s\).

- ` server.js:3 ` ` const axios = require("axios"); `

### GHSA-pjwm-pj3p-43mv in ` axios `

**🟠 imported**: Imported in 1 file\(s\).

- ` server.js:3 ` ` const axios = require("axios"); `

### GHSA-pmwg-cvhr-8vh7 in ` axios `

**🟠 imported**: Imported in 1 file\(s\).

- ` server.js:3 ` ` const axios = require("axios"); `

### GHSA-35jh-r3h4-6jhm in ` lodash `

**🟠 imported**: Imported in 1 file\(s\).

- ` server.js:2 ` ` const _ = require("lodash"); `

### GHSA-r5fr-rjxr-66jc in ` lodash `

**🟠 imported**: Imported in 1 file\(s\).

- ` server.js:2 ` ` const _ = require("lodash"); `

### GHSA-3p68-rc4w-qgx5 in ` axios `

**🟠 imported**: Imported in 1 file\(s\).

- ` server.js:3 ` ` const axios = require("axios"); `

### GHSA-4w2v-q235-vp99 in ` axios `

**🟠 imported**: Imported in 1 file\(s\).

- ` server.js:3 ` ` const axios = require("axios"); `

### GHSA-5c9x-8gcm-mpgx in ` axios `

**🟠 imported**: Imported in 1 file\(s\).

- ` server.js:3 ` ` const axios = require("axios"); `

### GHSA-62hf-57xw-28j9 in ` axios `

**🟠 imported**: Imported in 1 file\(s\).

- ` server.js:3 ` ` const axios = require("axios"); `

### GHSA-7q8q-rj6j-mhjq in ` axios `

**🟠 imported**: Imported in 1 file\(s\).

- ` server.js:3 ` ` const axios = require("axios"); `

### GHSA-898c-q2cr-xwhg in ` axios `

**🟠 imported**: Imported in 1 file\(s\).

- ` server.js:3 ` ` const axios = require("axios"); `

### GHSA-fvcv-3m26-pcqx in ` axios `

**🟠 imported**: Imported in 1 file\(s\).

- ` server.js:3 ` ` const axios = require("axios"); `

### GHSA-m7pr-hjqh-92cm in ` axios `

**🟠 imported**: Imported in 1 file\(s\).

- ` server.js:3 ` ` const axios = require("axios"); `

### GHSA-mmx7-hfxf-jppx in ` axios `

**🟠 imported**: Imported in 1 file\(s\).

- ` server.js:3 ` ` const axios = require("axios"); `

### GHSA-vf2m-468p-8v99 in ` axios `

**🟠 imported**: Imported in 1 file\(s\).

- ` server.js:3 ` ` const axios = require("axios"); `

### GHSA-w9j2-pvgh-6h63 in ` axios `

**🟠 imported**: Imported in 1 file\(s\).

- ` server.js:3 ` ` const axios = require("axios"); `

### GHSA-wf5p-g6vw-rhxx in ` axios `

**🟠 imported**: Imported in 1 file\(s\).

- ` server.js:3 ` ` const axios = require("axios"); `

### GHSA-xx6v-rp6x-q39c in ` axios `

**🟠 imported**: Imported in 1 file\(s\).

- ` server.js:3 ` ` const axios = require("axios"); `

### GHSA-29mw-wpgm-hmr9 in ` lodash `

**🟠 imported**: Imported in 1 file\(s\).

- ` server.js:2 ` ` const _ = require("lodash"); `

### GHSA-xxjr-mmjv-4gpg in ` lodash `

**🟠 imported**: Imported in 1 file\(s\).

- ` server.js:2 ` ` const _ = require("lodash"); `

### GHSA-xhjh-pmcv-23jw in ` axios `

**🟠 imported**: Imported in 1 file\(s\).

- ` server.js:3 ` ` const axios = require("axios"); `

## CRA Annex I Part II checklist

- [x] (1) Components identified and documented in a machine-readable SBOM (`sbom.cdx.json`, CycloneDX 1.5)
- [ ] (2) No unresolved high or critical vulnerabilities that may be reachable
- [x] (3) Security testing performed (this automated scan; add your own tests and reviews)
- [ ] (5) Coordinated vulnerability disclosure policy published (`SECURITY.md`)
- [ ] (6) Contact address for reporting vulnerabilities
- [ ] (7) Mechanism to distribute security updates securely (check manually)
- [ ] (8) Security updates provided free of charge, with advisory messages (check manually)

Items (4) public disclosure of fixed vulnerabilities and the Article 13 support period are organizational duties this tool cannot verify.
