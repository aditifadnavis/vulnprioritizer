# VulnPrioritizer: Datasheet

**What it is:** a risk-based vulnerability prioritization and reporting tool.

**Key benefits**
- Fix what matters first: ranks findings by exploitation, asset criticality and exposure, not CVSS alone
- Stay on track: SLA breach, aging and time-to-remediate metrics
- Report in minutes: Excel report with charts and a Markdown executive summary

**Inputs:** asset inventory CSV, scanner findings CSV
**Outputs:** vulnerability_report.xlsx, executive_summary.md
**Scoring:** transparent 0-100 score, P1-P4 bands, configurable SLAs
**Data checks:** orphan findings, invalid CVSS, duplicates
**Requirements:** Python 3.9+, pandas, openpyxl
**Status:** MVP v0.1; demo data is simulated
