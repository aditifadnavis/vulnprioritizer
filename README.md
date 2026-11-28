# VulnPrioritizer

Risk-based vulnerability prioritization and reporting tool, built as a product + security analysis project.
It turns raw scan findings and an asset inventory into a prioritized remediation list, SLA/aging metrics
and a customer-ready Excel + Markdown report.

> **Data disclaimer:** the bundled data in `data/` is **simulated** (40 assets, 174 findings, fixed random seed).
> The 10 named CVEs (e.g. CVE-2021-44228) are real, well-known vulnerabilities; `SIM-` entries are placeholders.
> Asset details, dates and finding-to-asset mapping are randomly generated and do not represent a real environment.

## Why this exists
CVSS alone over-prioritizes: it ignores whether a flaw is actually exploited and how important the affected
asset is. VulnPrioritizer combines CVSS with known-exploitation (CISA KEV), public exploit availability,
asset criticality and internet exposure to rank what to fix first, then tracks SLA compliance.

## Features
- Data validation (orphan findings, invalid CVSS, duplicates) with a data-quality note in the report
- Transparent 0-100 risk score and P1-P4 priority bands (formula below)
- SLA tracking by priority (P1 7d, P2 30d, P3 60d, P4 90d), patch aging, mean time to remediate
- Asset scan coverage metric and per-asset patch status (open/P1 findings, oldest unpatched age, patch rate by owner team)
- Output: `vulnerability_report.xlsx` (Executive Summary with charts, Top 25 Risks, SLA Breaches, Asset Patch Status, All Findings, Assets)
  and `executive_summary.md`

## Risk score (0-100)
| Factor | Points |
|---|---|
| CVSS v3 base score | up to 40 |
| Listed in CISA KEV (known exploited) | 25 |
| Public exploit available | 10 |
| Asset criticality (1-5) | up to 15 |
| Internet-facing | 10 |

Bands: P1 >= 75, P2 >= 55, P3 >= 35, otherwise P4. Weights are my own design choices, intended as a
starting point to tune, not an industry standard.

## Usage
```bash
pip install -r requirements.txt
python scripts/generate_sample_data.py          # optional: regenerate simulated data
python vulnprioritizer.py --assets data/assets.csv --findings data/findings.csv --out output --as-of 2026-11-28
```
Use your own scanner export by mapping it to the columns in `data/assets.csv` and `data/findings.csv`.

## Sample run results (simulated data)
- 40 assets, 174 findings, 116 open
- 52 open findings are Critical by CVSS alone; 45 are P1 after risk-based scoring
- 77 open findings (66%) breach their SLA; overall mean time to remediate 31.7 days
- Asset scan coverage 82.5%

## Product documentation
- [PRD](docs/PRD.md) - problem, users, requirements, metrics, roadmap
- [User guide and FAQ](docs/USER_GUIDE_FAQ.md)
- [Datasheet](docs/DATASHEET.md)

## Limitations / next steps
Live NVD/EPSS/KEV feed integration, patch-availability data, deduplication across scanners, and a dashboard UI.
