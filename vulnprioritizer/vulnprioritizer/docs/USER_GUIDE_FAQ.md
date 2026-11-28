# VulnPrioritizer: User Guide and FAQ

## Quick start
1. Install Python 3.9+ and run `pip install -r requirements.txt`.
2. Prepare two CSV files (see `data/` for examples):
   - **assets.csv:** asset_id, hostname, asset_type, criticality_1_5, internet_facing (0/1), owner_team, last_scanned
   - **findings.csv:** finding_id, asset_id, cve_id, title, cvss_v3, in_cisa_kev (0/1), public_exploit (0/1), first_detected, patched_date (blank if open)
3. Run: `python vulnprioritizer.py --assets assets.csv --findings findings.csv --out output`
4. Open `output/vulnerability_report.xlsx` and `output/executive_summary.md`.

## Reading the report
- **Executive Summary:** headline metrics, open findings by priority and by age.
- **Top 25 Risks:** highest-scoring open findings; start here.
- **SLA Breaches:** open findings past their deadline.
- **All Findings / Assets:** full data for filtering.

## FAQ
**How is priority decided?** A transparent 0-100 score combining CVSS, known exploitation, exploit availability, asset criticality and internet exposure. See README.
**Why is a CVSS 9.0 finding not P1?** If it is not known to be exploited and sits on a low-criticality, internal asset, its real risk is lower than a lower-CVSS finding that is actively exploited on a critical, exposed asset.
**What are the SLA windows?** P1 7 days, P2 30, P3 60, P4 90. Edit `SLA_DAYS` in the script to change them.
**Does it scan my network?** No. It analyses exports from your scanner.
**Where do KEV and exploit flags come from?** You supply them in findings.csv (for example from the CISA KEV catalog). Automatic feeds are on the roadmap.
**Is the sample data real?** No. It is simulated for demonstration.
