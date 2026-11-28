"""Generate a SIMULATED asset inventory and scan-findings file for demo purposes.
The CVE entries marked real are well-known CVEs (CVSS v3 base scores, CISA KEV listed);
asset data, dates and finding-to-asset mapping are randomly generated (seed fixed)."""
import csv, random
from datetime import date, timedelta
random.seed(42)
AS_OF = date(2026, 11, 28)

CATALOG = [  # id, title, cvss, in_kev, public_exploit
 ("CVE-2021-44228","Apache Log4j2 remote code execution (Log4Shell)",10.0,1,1),
 ("CVE-2017-0144","Microsoft SMBv1 remote code execution (EternalBlue)",8.1,1,1),
 ("CVE-2014-0160","OpenSSL Heartbleed information disclosure",7.5,1,1),
 ("CVE-2014-6271","GNU Bash remote code execution (Shellshock)",9.8,1,1),
 ("CVE-2021-34527","Windows Print Spooler RCE (PrintNightmare)",8.8,1,1),
 ("CVE-2019-0708","Remote Desktop Services RCE (BlueKeep)",9.8,1,1),
 ("CVE-2022-22965","Spring Framework RCE (Spring4Shell)",9.8,1,1),
 ("CVE-2020-1472","Netlogon privilege escalation (Zerologon)",10.0,1,1),
 ("CVE-2021-26855","Microsoft Exchange SSRF (ProxyLogon)",9.8,1,1),
 ("CVE-2017-5638","Apache Struts 2 RCE",10.0,1,1),
 ("SIM-1001","Simulated critical-score finding, no known exploitation",9.1,0,0),
 ("SIM-1002","Simulated critical-score finding, no known exploitation",9.0,0,0),
 ("SIM-1003","Simulated high-severity finding, PoC available",8.8,0,1),
 ("SIM-1004","Simulated high-severity finding",7.5,0,0),
 ("SIM-1005","Simulated medium-severity finding",6.5,0,0),
 ("SIM-1006","Simulated medium-severity finding",5.3,0,0),
 ("SIM-1007","Simulated low-severity finding",4.3,0,0),
 ("SIM-1008","Simulated low-severity finding",3.7,0,0),
]
TYPES = [("Web Server",4),("Database Server",5),("Domain Controller",5),("Workstation",2),
         ("Network Device",4),("App Server",3),("File Server",3),("Dev/Test Server",1)]
TEAMS = ["Infra","AppDev","Finance IT","HR IT","Security Ops"]
assets=[]
for i in range(1,41):
    t,c = random.choice(TYPES)
    scanned = AS_OF - timedelta(days=random.choice([1,2,3,5,7,14,35,60]))
    assets.append([f"A{i:03d}", f"{t.split()[0].lower()}-{i:02d}", t, c,
                   int(t in ("Web Server","Network Device") or random.random()<0.1),
                   random.choice(TEAMS), scanned.isoformat()])
with open("data/assets.csv","w",newline="") as f:
    w=csv.writer(f); w.writerow(["asset_id","hostname","asset_type","criticality_1_5","internet_facing","owner_team","last_scanned"]); w.writerows(assets)
rows=[]; n=1
for a in assets:
    for cv in random.sample(CATALOG, random.randint(3,6)):
        det = AS_OF - timedelta(days=random.randint(3,150))
        patched=""
        if random.random()<0.35:
            p = det + timedelta(days=random.randint(1,60))
            if p<=AS_OF: patched=p.isoformat()
        rows.append([f"F{n:04d}",a[0],cv[0],cv[1],cv[2],cv[3],cv[4],det.isoformat(),patched]); n+=1
with open("data/findings.csv","w",newline="") as f:
    w=csv.writer(f); w.writerow(["finding_id","asset_id","cve_id","title","cvss_v3","in_cisa_kev","public_exploit","first_detected","patched_date"]); w.writerows(rows)
print(len(assets),"assets,",len(rows),"findings")
