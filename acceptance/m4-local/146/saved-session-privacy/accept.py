"""Verify retained session diagnostics through the isolated installed wheel."""
import hashlib
import json
import pathlib
import subprocess
import sys
import tempfile
import traceback
from fuzzy1337.model import LocalModelStore, ModelProvenance
from fuzzy1337.requests import Endpoint, ProjectRequests, RequestTemplate, SessionReference
from fuzzy1337.response_commands import ReviewSuppliedResponse, ReviewResponseObservationBytes
from fuzzy1337.workspace import LocalWorkspaceStore, WorkspaceConfiguration

marker='dec07-private-fixture'
fixed='response posture requires a bounded UTF-8 JSON object'
counts={}
def check(label, predicate):
    if not predicate:
        raise AssertionError(label)
    counts[label]=True
def run(*args):
    return subprocess.run([sys.executable,'-m','fuzzy1337',*map(str,args)],capture_output=True,check=False)
def fingerprint(root):
    return {str(p.relative_to(root)):hashlib.sha256(p.read_bytes()).hexdigest() for p in root.rglob('*') if p.is_file()}
def clean_error(error):
    return type(error) is ValueError and error.args==(fixed,) and error.__cause__ is None and error.__context__ is None and marker not in ''.join(traceback.format_exception(error)) and not hasattr(error,'doc') and not hasattr(error,'object')
with tempfile.TemporaryDirectory() as t:
    h=pathlib.Path(t)
    w=h/'workspace'
    LocalWorkspaceStore(w).Create(WorkspaceConfiguration("Sample"),"session-ws")
    db=LocalModelStore(w);state=db.Create()
    endpoint=Endpoint(state.workspace_id,'https://account.example.test','/profile')
    ref=SessionReference(state.workspace_id,'declared-session')
    templ=RequestTemplate(endpoint,session_reference=ref)
    provenance=(ModelProvenance('import','run','2026-01-01T10:00:00Z','scope:source','target:owned','1'),)
    state,_=state.Apply(objects=(ProjectRequests((templ,),provenance=provenance),))
    db.Save(state,expected_revision=0)
    before=fingerprint(w)
    valid=h/'valid.json'
    body={'schema_version':1,'profile':'session-form','document_url':endpoint.origin+'/profile','html':'<form method="post"><input type="hidden" name="csrf_token" value="'+marker+'"></form>','form_contexts':['expired']}
    valid.write_text(json.dumps(body))
    options=['--session-workspace',w,'--request-template',templ.Reference()]
    rv=run('response','review-posture',valid,*options)
    valid_result=json.loads(rv.stdout)
    check('retained declaration remains unverified',rv.returncode==0 and valid_result['session_declaration']['authentication']=='unverified' and valid_result['session_declaration']['session_reference']==ref.Reference())
    check('expired input remains expired',valid_result['result']['forms']==[{'position':1,'status':'expired','observations':[]}])
    check('successful CLI output is redacted',marker.encode() not in rv.stdout+rv.stderr and b'declared-session' not in rv.stdout)
    out=h/'portable'
    v=run('response','scan-saved',out,valid)
    check('successful portable export is redacted', v.returncode==0 and (out/'workspace').exists() and all(marker.encode() not in path.read_bytes() for path in out.rglob('*') if path.is_file()))
    for name,raw in [('duplicate',('{"profile":"session","'+marker+'":1,"'+marker+'":2}').encode()),('malformed_json',('{"profile":"session-form","html":"'+marker+'"').encode()),('invalid_utf8',json.dumps(body).encode()+b'\xff')]:
        p=h/(name+'.json');p.write_bytes(raw)
        for label, fn in [('bytes', lambda:ReviewResponseObservationBytes(raw)),('selected file',lambda:ReviewSuppliedResponse(p)),('selected declaration',lambda:ReviewSuppliedResponse(p,sessionWorkspace=w,requestTemplate=templ.Reference()))]:
            try:
                fn()
            except ValueError as e:
                check(name+' '+label+' refusal', clean_error(e))
            else:
                raise AssertionError(name+' '+label+' accepted')
        for label,args,dest in [('review',['review-posture',p],None),('declaration',['review-posture',p,*options],None),('comparison',['compare-posture',valid,p,'--output-html',h/(name+'.html')],h/(name+'.html')),('export',['scan-saved',h/(name+'-out'),valid,p],h/(name+'-out'))]:
            v=run('response',*args)
            chk=json.loads(v.stdout)
            check(name+' '+label+' CLI refusal',v.returncode==2 and (chk['state']=='failed' if label=='export' else chk['failure']['code']=='invalid_configuration') and marker.encode() not in v.stdout+v.stderr and (dest is None or not dest.exists()))
        check(name+' unchanged original',p.read_bytes()==raw)
    check('retained workspace unchanged',fingerprint(w)==before)
print(json.dumps({'checks_passed':len(counts),'cases':counts},sort_keys=True,indent=2))
