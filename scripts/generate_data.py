"""Generate deterministic, fictional Windows-style authentication events. No network access."""
import csv
from datetime import datetime, timedelta, timezone
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
BASE = datetime(2026, 12, 24, 10, 0, tzinfo=timezone.utc)
rows = []
def add(seconds, code, user, ip, host, logon_type=3):
    t = BASE + timedelta(seconds=seconds)
    rows.append(dict(timestamp=t.strftime('%Y-%m-%dT%H:%M:%SZ'), event_epoch=int(t.timestamp()),
        EventCode=code, Account_Name=user, Source_Network_Address=ip, Computer=host,
        LogonType=logon_type, Status='0xC000006D' if code==4625 else '0x0',
        SubStatus='0xC000006A' if code==4625 else '0x0', dataset='synthetic'))
# 4 ordinary sources, each 15 successes and 5 failures spread across 30 minutes.
for j, (user, ip) in enumerate([('alice','192.168.56.10'),('ben','192.168.56.20'),('chloe','192.168.56.30'),('dan','192.168.56.40')]):
    for i in range(15): add(i*120 + 12+j*5,4624,user,ip,'FILE-LAB-01')
    for i in range(5): add(i*360 + 45+j*6,4625,user,ip,'FILE-LAB-01')
# Case A: concentrated failures for one test account; success follows.
for m in [11,12,13]:
    for i in range(8): add(m*60+i*6,4625,'lab_admin','192.168.56.50','FILE-LAB-01')
add(14*60+10,4624,'lab_admin','192.168.56.50','FILE-LAB-01')
# Case B: repeated failures, no matching success in the supplied dataset.
for m in [20,21,22]:
    for i in range(4): add(m*60+i*12,4625,'svc_backup','192.168.56.60','FILE-LAB-01')
# Boundary control: 9 failures, below the example threshold of 10.
for i in range(9): add(15*60+i*25,4625,'test_user','192.168.56.70','FILE-LAB-01')
rows.sort(key=lambda r:(r['event_epoch'],r['Source_Network_Address']))
for i,r in enumerate(rows,1): r['RecordID']=i
p=ROOT/'data'/'windows_auth_synthetic.csv'
with p.open('w',newline='') as f:
    w=csv.DictWriter(f,fieldnames=['RecordID',*list(rows[0])[:-1]]); w.writeheader(); w.writerows(rows)
print(f'Generated {len(rows)} fictional events in {p.name}')
