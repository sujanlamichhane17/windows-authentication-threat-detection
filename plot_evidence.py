"""Optional chart regeneration (requires matplotlib)."""
import csv
from collections import Counter
from pathlib import Path
import matplotlib.pyplot as plt
root=Path(__file__).resolve().parents[1]
with (root/'data/windows_auth_synthetic.csv').open() as f: rows=list(csv.DictReader(f))
base=min(int(r['event_epoch']) for r in rows)//60*60
groups={ip:Counter((int(r['event_epoch'])-base)//60 for r in rows if r['EventCode']=='4625' and r['Source_Network_Address']==ip) for ip in ['192.168.56.50','192.168.56.60']}
other=Counter((int(r['event_epoch'])-base)//60 for r in rows if r['EventCode']=='4625' and r['Source_Network_Address'] not in groups)
plt.rcParams.update({'font.family':'DejaVu Sans','font.size':10,'axes.spines.top':False,'axes.spines.right':False,'axes.labelcolor':'#334155','text.color':'#0f2436','xtick.color':'#475569','ytick.color':'#475569'})
fig,ax=plt.subplots(figsize=(9.3,3.7),dpi=210)
x=range(30)
ax.bar(x,[other[i] for i in x],color='#A9BBC8',width=.8,label='Other sources')
ax.bar(x,[groups['192.168.56.50'][i] for i in x],bottom=[other[i] for i in x],color='#B7424A',width=.8,label='Case A: lab_admin')
ax.bar(x,[groups['192.168.56.60'][i] for i in x],bottom=[other[i]+groups['192.168.56.50'][i] for i in x],color='#E7A73B',width=.8,label='Case B: svc_backup')
ax.axvspan(9.5,14.5,color='#B7424A',alpha=.07); ax.axvspan(19.5,24.5,color='#E7A73B',alpha=.08)
ax.axvline(14+10/60,ymax=.77,color='#087E83',linestyle='--',linewidth=1.5)
ax.annotate('4624 success\n10:14:10 UTC',xy=(14+10/60,9.5),xytext=(17,10.8),ha='left',va='center',color='#087E83',fontsize=9,arrowprops={'arrowstyle':'-','color':'#087E83'})
ax.set_ylim(0,12.8);ax.set_xlim(-.6,29.6);ax.set_xticks(range(0,30,5),[f'10:{i:02d}' for i in range(0,30,5)])
ax.set_ylabel('Failed logons per minute');ax.set_xlabel('24 Dec 2026 (UTC)')
ax.grid(axis='y',alpha=.18);ax.set_axisbelow(True)
ax.legend(loc='upper left',frameon=False,ncol=3,fontsize=8)
fig.suptitle('Authentication failures concentrate in two windows',x=.11,y=.99,ha='left',fontweight='bold',fontsize=14)
fig.tight_layout(pad=1.1,rect=(0,0,1,.95));fig.savefig(root/'evidence/authentication_timeline.png',bbox_inches='tight',facecolor='white')
