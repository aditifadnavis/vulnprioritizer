# Vulnerability Management Report (2026-11-28)

**Scope:** 40 assets, 174 findings (116 open).

## Key takeaways
- 52 open findings are "Critical" by CVSS alone; after adding exploitation and asset context, **45** need action within 7 days (P1).
- **77** open findings (66.4%) have breached their remediation SLA.
- 57 open findings are on CISA's Known Exploited Vulnerabilities list.
- Asset scan coverage: 82.5%.

## Open findings by priority
| priority    |   Open |
|:------------|-------:|
| P1 Critical |     45 |
| P2 High     |     21 |
| P3 Medium   |     31 |
| P4 Low      |     19 |

## Top 10 risks
| hostname    | cve_id         |   cvss_v3 |   risk_score | priority    |   age_days |
|:------------|:---------------|----------:|-------------:|:------------|-----------:|
| database-03 | CVE-2022-22965 |       9.8 |         99.2 | P1 Critical |        122 |
| network-06  | CVE-2021-44228 |      10   |         96.2 | P1 Critical |        145 |
| network-23  | CVE-2021-44228 |      10   |         96.2 | P1 Critical |        135 |
| network-30  | CVE-2021-26855 |       9.8 |         95.5 | P1 Critical |         44 |
| network-29  | CVE-2021-26855 |       9.8 |         95.5 | P1 Critical |          7 |
| network-20  | CVE-2022-22965 |       9.8 |         95.5 | P1 Critical |         80 |
| web-34      | CVE-2022-22965 |       9.8 |         95.5 | P1 Critical |        135 |
| app-08      | CVE-2020-1472  |      10   |         92.5 | P1 Critical |        147 |
| database-03 | CVE-2017-0144  |       8.1 |         92.4 | P1 Critical |         16 |
| app-08      | CVE-2014-6271  |       9.8 |         91.7 | P1 Critical |        110 |

## Recommended actions
1. Patch or mitigate all P1 items on internet-facing and high-criticality assets first.
2. Clear SLA breaches in P1/P2 before lower bands.
3. Scan assets not seen in 30+ days to close coverage gaps.
