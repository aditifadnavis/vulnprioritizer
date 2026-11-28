"""VulnPrioritizer: risk-based vulnerability prioritization and reporting.
Usage: python vulnprioritizer.py --assets data/assets.csv --findings data/findings.csv --out output --as-of 2026-11-28
"""
import argparse, os
import pandas as pd
from openpyxl import load_workbook
from openpyxl.chart import BarChart, Reference
from openpyxl.styles import Font, PatternFill

SLA_DAYS = {"P1 Critical": 7, "P2 High": 30, "P3 Medium": 60, "P4 Low": 90}

def risk_score(r):
    """Transparent additive score, 0-100:
    CVSS base 40 pts | known exploitation (CISA KEV) 25 | public exploit available 10 |
    asset criticality 15 (scaled from 1-5) | internet-facing 10."""
    s = (40*(r.cvss_v3/10) + 25*r.in_cisa_kev + 10*r.public_exploit
         + 15*(r.criticality_1_5-1)/4 + 10*r.internet_facing)
    return round(min(100, s), 1)

def band(s):
    return "P1 Critical" if s>=75 else "P2 High" if s>=55 else "P3 Medium" if s>=35 else "P4 Low"

def cvss_band(c):
    return "Critical" if c>=9 else "High" if c>=7 else "Medium" if c>=4 else "Low"

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--assets", required=True); ap.add_argument("--findings", required=True)
    ap.add_argument("--out", default="output"); ap.add_argument("--as-of", default=None)
    a = ap.parse_args()
    as_of = pd.Timestamp(a.as_of) if a.as_of else pd.Timestamp.today().normalize()
    os.makedirs(a.out, exist_ok=True)

    assets = pd.read_csv(a.assets, parse_dates=["last_scanned"])
    f = pd.read_csv(a.findings, parse_dates=["first_detected","patched_date"])
    # --- data validation ---
    issues = []
    orphan = ~f.asset_id.isin(assets.asset_id)
    if orphan.any(): issues.append(f"{orphan.sum()} findings reference unknown assets (dropped)")
    f = f[~orphan]
    bad = f.cvss_v3.isna() | (f.cvss_v3<0) | (f.cvss_v3>10)
    if bad.any(): issues.append(f"{bad.sum()} findings with invalid CVSS (dropped)")
    f = f[~bad]
    dup = f.duplicated(["asset_id","cve_id"])
    if dup.any(): issues.append(f"{dup.sum()} duplicate asset/CVE rows (dropped)")
    f = f[~dup]

    d = f.merge(assets, on="asset_id")
    d["risk_score"] = d.apply(risk_score, axis=1)
    d["priority"] = d.risk_score.map(band)
    d["cvss_severity"] = d.cvss_v3.map(cvss_band)
    d["status"] = d.patched_date.isna().map({True:"Open", False:"Patched"})
    d["sla_days"] = d.priority.map(SLA_DAYS)
    end = d.patched_date.fillna(as_of)
    d["age_days"] = (end - d.first_detected).dt.days
    d["sla_breached"] = d.age_days > d.sla_days
    d = d.sort_values("risk_score", ascending=False)

    op = d[d.status=="Open"]; cl = d[d.status=="Patched"]
    order = list(SLA_DAYS)
    by_pri = op.priority.value_counts().reindex(order, fill_value=0)
    breach = op[op.sla_breached]
    mttr = cl.groupby("priority").age_days.mean().reindex(order).round(1)
    cvss_crit_open = int((op.cvss_v3>=9).sum())
    p1_open = int(by_pri["P1 Critical"])
    bins = pd.cut(op.age_days, [-1,30,60,90,10_000], labels=["0-30 d","31-60 d","61-90 d","90+ d"])
    aging = bins.value_counts().reindex(["0-30 d","31-60 d","61-90 d","90+ d"], fill_value=0)
    coverage = round((assets.last_scanned >= as_of - pd.Timedelta(days=30)).mean()*100, 1)

    metrics = pd.DataFrame([
        ["Report date", as_of.date().isoformat()],
        ["Assets in inventory", len(assets)],
        ["Asset scan coverage (scanned in last 30 days, %)", coverage],
        ["Total findings analysed", len(d)],
        ["Open findings", len(op)],
        ["Open findings rated Critical by CVSS alone (>=9.0)", cvss_crit_open],
        ["Open findings rated P1 after risk-based scoring", p1_open],
        ["Open findings breaching SLA", len(breach)],
        ["SLA breach rate of open findings (%)", round(100*len(breach)/max(len(op),1),1)],
        ["Overall mean time to remediate, days", round(cl.age_days.mean(),1) if len(cl) else "n/a"],
        ["Open findings on KEV-listed (known exploited) CVEs", int(op.in_cisa_kev.sum())],
        ["Data quality notes", "; ".join(issues) if issues else "None"],
    ], columns=["Metric","Value"])

    cols = ["finding_id","hostname","asset_type","criticality_1_5","internet_facing","owner_team","cve_id","title",
            "cvss_v3","cvss_severity","in_cisa_kev","public_exploit","risk_score","priority","first_detected",
            "age_days","sla_days","sla_breached","status"]
    ast = (d.groupby(["asset_id","hostname","asset_type","owner_team","criticality_1_5","internet_facing"])
             .agg(total_findings=("finding_id","count"),
                  open_findings=("status", lambda x: int((x=="Open").sum())),
                  open_p1=("priority", lambda x: 0))
             .reset_index())
    ast["open_p1"] = ast.asset_id.map(op[op.priority=="P1 Critical"].groupby("asset_id").size()).fillna(0).astype(int)
    ast["oldest_open_days"] = ast.asset_id.map(op.groupby("asset_id").age_days.max()).fillna(0).astype(int)
    ast["patch_rate_pct"] = (100*(ast.total_findings-ast.open_findings)/ast.total_findings).round(1)
    ast = ast.sort_values(["open_p1","open_findings"], ascending=False)
    xl = os.path.join(a.out, "vulnerability_report.xlsx")
    with pd.ExcelWriter(xl, engine="openpyxl") as w:
        metrics.to_excel(w, sheet_name="Executive Summary", index=False)
        by_pri.rename("Open findings").to_frame().to_excel(w, sheet_name="Executive Summary", startrow=15)
        aging.rename("Open findings").to_frame().to_excel(w, sheet_name="Executive Summary", startrow=15, startcol=4)
        mttr.rename("Mean days to patch").to_frame().to_excel(w, sheet_name="Executive Summary", startrow=24)
        op[cols].head(25).to_excel(w, sheet_name="Top 25 Risks", index=False)
        breach[cols].to_excel(w, sheet_name="SLA Breaches", index=False)
        d[cols].to_excel(w, sheet_name="All Findings", index=False)
        ast.to_excel(w, sheet_name="Asset Patch Status", index=False)
        assets.to_excel(w, sheet_name="Assets", index=False)
    wb = load_workbook(xl); ws = wb["Executive Summary"]
    for s in wb: 
        for c in s[1]: c.font = Font(bold=True, color="FFFFFF"); c.fill = PatternFill("solid", fgColor="1F3864")
        for col in s.columns: s.column_dimensions[col[0].column_letter].width = min(60, max(12, max(len(str(c.value or "")) for c in col)+2))
    ws.column_dimensions["A"].width = 52; ws.column_dimensions["B"].width = 28
    ws["A15"].value = "Open findings by priority"; ws["E15"].value = "Open findings by age"
    ch = BarChart(); ch.title = "Open findings by risk priority"; ch.height=7; ch.width=12
    ch.add_data(Reference(ws,min_col=2,min_row=15,max_row=19), titles_from_data=True)
    ch.set_categories(Reference(ws,min_col=1,min_row=16,max_row=19)); ws.add_chart(ch,"H2")
    ch2 = BarChart(); ch2.title = "Patch aging of open findings"; ch2.height=7; ch2.width=12
    ch2.add_data(Reference(ws,min_col=6,min_row=15,max_row=19), titles_from_data=True)
    ch2.set_categories(Reference(ws,min_col=5,min_row=16,max_row=19)); ws.add_chart(ch2,"H18")
    wb.save(xl)

    md = f"""# Vulnerability Management Report ({as_of.date()})

**Scope:** {len(assets)} assets, {len(d)} findings ({len(op)} open).

## Key takeaways
- {cvss_crit_open} open findings are "Critical" by CVSS alone; after adding exploitation and asset context, **{p1_open}** need action within 7 days (P1).
- **{len(breach)}** open findings ({round(100*len(breach)/max(len(op),1),1)}%) have breached their remediation SLA.
- {int(op.in_cisa_kev.sum())} open findings are on CISA's Known Exploited Vulnerabilities list.
- Asset scan coverage: {coverage}%.

## Open findings by priority
{by_pri.to_frame('Open').to_markdown()}

## Top 10 risks
{op[['hostname','cve_id','cvss_v3','risk_score','priority','age_days']].head(10).to_markdown(index=False)}

## Recommended actions
1. Patch or mitigate all P1 items on internet-facing and high-criticality assets first.
2. Clear SLA breaches in P1/P2 before lower bands.
3. Scan assets not seen in 30+ days to close coverage gaps.
"""
    open(os.path.join(a.out,"executive_summary.md"),"w").write(md)
    print(metrics.to_string(index=False)); print("\nOpen by priority:\n", by_pri.to_string())
    print("\nWrote", xl)

if __name__ == "__main__": main()
