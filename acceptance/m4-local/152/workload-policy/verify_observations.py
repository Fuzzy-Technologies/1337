"""Cross-check client outcomes and receiver records from the isolated network-policy exercise."""
from pathlib import Path
from collections import Counter
from datetime import datetime
import hashlib
import json
import sys
import ipaddress

src=Path(sys.argv[1])
raw=src.read_bytes()
rows=[json.loads(line) for line in raw.splitlines()]
times=[datetime.fromisoformat(r['observed_utc']) for r in rows]
assert times==sorted(times)
lines=[r['line'] for r in rows]
pods=[json.loads(l.removeprefix('M4PODS ')) for l in lines if l.startswith('M4PODS ')]
assert len(pods)>=2 and pods[0]==pods[-1]
clients={p['role']:ipaddress.ip_address(p['ip']) for p in pods[0]}
assert len(set(clients.values()))==3 and all(p['ready'] and not p['restarts'] for p in pods[0])
assert len({p['uid'] for p in pods[0]})==3
observations=[json.loads(l.removeprefix('M4OBS ')) for l in lines if l.startswith('M4OBS ')]
server=[json.loads(l) for l in lines[lines.index('M4SERVER-BEGIN')+1:lines.index('M4SERVER-END')] if l.startswith('{')]
peers={r['received']:r['peer'].rsplit(':',1)[0].strip('[]') for r in server}
assert len(peers)==len(server)
phases=Counter()
for o in observations:
    token=o['id']; phase,client,_=token.split('-')
    should_allow=phase in ('baseline','restored') or phase=='selective' and client=='selected'
    assert phase in ('baseline','isolated','selective','restored') and client in ('selected','control')
    if should_allow:
        assert o['outcome']=='http-200' and o['body']=='ok:'+token
        assert ipaddress.ip_address(peers.pop(token))==clients[client]
    else:
        assert o['outcome'] in ('refused','timeout') and token not in peers
    phases[phase,client]+=1
assert not peers and len(observations)==16 and len(phases)==8 and set(phases.values())=={2}
assert lines.index('M4CLEAN') < lines.index('M4EXIT 0')
print(json.dumps({'sha256_of_observations':hashlib.sha256(raw).hexdigest(),'phases':4,'client_observations':16,'receiver_acknowledgements':len(server),'expected_denials':16-len(server),'stable_workload_identities':True,'teardown_verified':True},indent=2))
