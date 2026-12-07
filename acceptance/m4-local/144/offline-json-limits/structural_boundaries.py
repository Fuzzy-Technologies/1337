"""Compare the lexical budget with independently counted valid JSON trees."""
from pathlib import Path
import json
from itertools import product
from time import perf_counter
from unittest.mock import patch
from fuzzy1337 import openapi

def Count(value, level=0):
    if isinstance(value, dict):
        children = (*value.keys(), *value.values())
    elif isinstance(value,list):
        children=value
    else:
        children=()
    counts=[Count(child,level+1) for child in children]
    return (1+sum(c for c,d in counts),max([level]+[d for c,d in counts]))

values = [None,True,False,0,-12.5,{},[]]+[
    a+b for a,b in product(["","[","}","\\",'"',",","\t","😀","  ","\u00a0","\n",":"],repeat=2)]
start=perf_counter();checked=0
for v in values:
    for ensure_ascii in (True,False):
        fixture={'openapi':'3.1.0','paths':{}, 'x-extra':['nested',{str(v):v}]}
        n,d=Count(fixture)
        text=json.dumps(fixture,ensure_ascii=ensure_ascii,separators=(',',':'))
        with patch.object(openapi,'MAX_OPENAPI_NODES',n),patch.object(openapi,'MAX_OPENAPI_DEPTH',d):
            assert openapi.DecodeApiDocument(text)[0]==fixture
        for threshold,dim in ((n,'MAX_OPENAPI_NODES'),(d,'MAX_OPENAPI_DEPTH')):
            with patch.object(openapi,dim,threshold-1):
                try:
                    openapi.DecodeApiDocument(text)
                except ValueError as exc:
                    assert str(exc)=="API JSON nodes/nesting exceeds its bound"
                else:
                    raise AssertionError('Limit bypassed')
        checked+=3
report={'valid_shapes':len(values)*2,'matched_expectations':checked,'elapsed_seconds':round(perf_counter()-start,3)}
Path('_build/acceptance/structure-parity.json').write_text(json.dumps(report,indent=2)+'\n')
print(report)
