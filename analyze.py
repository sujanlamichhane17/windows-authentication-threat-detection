"""Local reference implementation of the sample fixed-window detection; not Splunk."""
import csv, json
from collections import Counter, defaultdict
from pathlib import Path
from datetime import datetime, timezone
import hashlib
ROOT=Path(__file__).resolve().parents[1]
P=ROOT/'data'/'windows_auth_synthetic.csv'
E=ROOT/'evidence'
with P.open(newline='') as f: rows=list(csv.DictReader(f))
def iso(t): return datetime.fromtimestamp(t,timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
groups=defaultdict(list)
for r in rows:
    if r['LogonType']!='3' or r['EventCode'] not in ('4624','4625'): continue
    t=int(r['event_epoch'])
    groups[(t//300*300,r['Source_Network_Address'],r['Account_Name'],r['Computer'])].append(r)
alerts=[]
for (bucket,ip,user,host),events in sorted(groups.items()):
    fail=[int(r['event_epoch']) for r in events if r['EventCode']=='4625']
    succ=[int(r['event_epoch']) for r in events if r['EventCode']=='4624']
    if len(fail)>=10:
        after=[t for t in succ if t>max(fail)]
        alerts.append(dict(window_utc=iso(bucket),source_ip=ip,account=user,computer=host,failed_attempts=len(fail),successes_in_window=len(succ),first_failure_utc=iso(min(fail)),last_failure_utc=iso(max(fail)),success_after_last_failure='yes' if after else 'no',last_later_success_utc=iso(max(after)) if after else ''))
summary=dict(dataset='synthetic',total_events=len(rows),successful_logons=sum(r['EventCode']=='4624' for r in rows),failed_logons=sum(r['EventCode']=='4625' for r in rows),threshold=10,window_seconds=300,alert_count=len(alerts),alerts=alerts,sha256=hashlib.sha256(P.read_bytes()).hexdigest())
assert summary['total_events']==126
assert summary['successful_logons']==61 and summary['failed_logons']==65
assert [(a['account'],a['failed_attempts'],a['success_after_last_failure']) for a in alerts]==[('lab_admin',24,'yes'),('svc_backup',12,'no')]
assert not any(a['account']=='test_user' for a in alerts)
assert sum(r['EventCode']=='4625' and r['Account_Name']=='test_user' for r in rows)==9
assert alerts[0]['last_later_success_utc']=='2026-12-24T10:14:10Z'
with (E/'analysis_summary.json').open('w') as f: json.dump(summary,f,indent=2); f.write('\n')
with (E/'alert_results.csv').open('w',newline='') as f:
    w=csv.DictWriter(f,fieldnames=alerts[0]); w.writeheader(); w.writerows(alerts)
counts=Counter(r['Source_Network_Address'] for r in rows if r['EventCode']=='4625')
with (E/'failures_by_source.csv').open('w',newline='') as f:
    w=csv.writer(f); w.writerow(['Source_Network_Address','failures']); w.writerows(sorted(counts.items(),key=lambda x:(-x[1],x[0])))
print(json.dumps(summary,indent=2))
print('PASS: totals, alert cases, correlation and below-threshold control.')
