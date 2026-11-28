# PRD: VulnPrioritizer (Vulnerability Management Prioritization & Reporting)

**Author:** Aditi Fadnavis | **Status:** MVP built (v0.1) | **Data:** simulated

## 1. Problem
Security teams receive long scanner lists sorted by CVSS. CVSS ignores real-world exploitation and asset
context, so teams patch in the wrong order, miss SLAs and struggle to explain risk to non-technical stakeholders.

## 2. Users
| User | Need |
|---|---|
| Security analyst | Know what to fix first and why |
| IT / asset owner | Clear, scoped task list with deadlines |
| Security manager / customer | Concise report with risk and compliance metrics |

## 3. Goals and non-goals
**Goals:** risk-based ranking; SLA and aging tracking; customer-ready report; transparent scoring.
**Non-goals (v0.1):** running scans, auto-patching, live threat-feed integration, UI dashboard.

## 4. Requirements
| ID | Requirement | Priority | Status |
|---|---|---|---|
| R1 | Ingest asset inventory and findings CSVs, validate data quality | Must | Done |
| R2 | Compute explainable risk score and P1-P4 priority | Must | Done |
| R3 | Track SLA breaches, patch aging, mean time to remediate | Must | Done |
| R4 | Generate Excel report with charts and Markdown executive summary | Must | Done |
| R5 | Asset scan coverage metric and per-asset patch status | Should | Done |
| R6 | Live CISA KEV / NVD / EPSS feed integration | Should | Roadmap |
| R7 | Configurable score weights and SLAs | Should | Roadmap |
| R8 | Web dashboard, ticketing integration (Jira) | Could | Roadmap |

## 5. Prioritization rationale
R1-R4 deliver the core value (ranked list + report) with minimal dependencies. R6-R7 raise accuracy and
fit for different customers but need external data and config design, so they follow the MVP.

## 6. Success metrics
- % of open findings breaching SLA (target < 10%)
- Mean time to remediate by priority (target: within SLA)
- Open P1 count and open KEV-listed findings (target: 0 past SLA)
- Asset scan coverage in last 30 days (target >= 95%)
- Analyst time to produce a customer report (target: minutes, not hours)

## 7. Edge cases handled / to handle
Handled: unknown assets, invalid CVSS, duplicate asset/CVE rows. To handle: findings with no CVE, assets
scanned by multiple tools, accepted-risk exceptions, end-of-life software.

## 8. Roadmap
v0.1 CSV in, report out (done) -> v0.2 live feeds + configurable weights -> v0.3 dashboard and ticketing.
