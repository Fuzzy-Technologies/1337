"""Cross-check the settled authorization observations against API-server audit events."""
from pathlib import Path
import collections
import hashlib
import json
import sys
raw=Path(sys.argv[1]).read_bytes()
rows=[json.loads(i) for i in raw.splitlines()]
def keyed(record):
    values=[json.loads(r['value']) for r in rows if r['record']==record]
    kept=[v for v in values if v['id'].endswith('-check')]
    result={v['id']:v for v in kept}
    assert len(result)==len(kept)==12
    return result
clients,events=keyed('M4READ'),keyed('M4AUDIT')
assert clients.keys()==events.keys()
assert len({r['audit_id'] for r in events.values()})==12
by_status=collections.Counter()
for key,c in clients.items():
    event=events[key]
    role='pod' if '-pod-reader-' in key else 'config'
    bound=key.startswith('bound-')
    op=c['operation']
    allowed=role=='config' and 'config' in op or (role=='pod' and bound and op=='named-pod')
    assert c['status']==event['status']==(200 if allowed else 403)
    assert event['username']=='system:serviceaccount:m4-reader:named-'+role+'-reader'
    assert event['verb']==('list' if op.endswith('-list') else 'get')
    assert event['resource']==('pods' if op=='named-pod' else 'configmaps')
    by_status[c['status']]+=1
assert by_status=={200:5,403:7}
assert rows[-1]=={'record':'M4EXIT','value':'0'} and any(r['record']=='M4CLEAN' for r in rows)
print(json.dumps({'observations_sha256':hashlib.sha256(raw).hexdigest(),'audited_cases':len(clients),'status_counts':by_status,'service_accounts':2,'namespace_removed':True},indent=2))
