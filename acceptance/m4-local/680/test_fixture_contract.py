"""Exercise the namespace and CSR UID cleanup contract against a synthetic command transport."""
import ast
import json
import subprocess
from collections import Counter
from pathlib import Path
from uuid import UUID

import pytest
from tests.functional import owned_relationship_fixture as fixture


def test_only_the_two_local_names_changed():
    relative = 'tests/functional/owned_relationship_fixture.py'
    before = subprocess.check_output(['git', 'show', '485f4784:' + relative])
    previous = ast.parse(before)
    current = ast.parse(Path(relative).read_bytes())
    aliases = {'currentUid': 'current_uid', 'csrUid': 'csr_uid'}
    touched = Counter()
    for node in ast.walk(current):
        if isinstance(node, ast.Name) and node.id in aliases:
            touched[node.id] += 1
            node.id = aliases[node.id]
    assert touched == {'currentUid': 4, 'csrUid': 2}
    assert ast.dump(current, include_attributes=False) == ast.dump(previous, include_attributes=False)
    assert Path(relative).read_bytes() == before.replace(b'current_uid', b'currentUid').replace(b'csr_uid', b'csrUid')


def test_failed_approval_cleans_only_current_namespace_and_csr(monkeypatch, tmp_path):
    made, live, deleted = [], {}, []
    class ApprovalInterrupted(Exception):
        pass
    def transport(argv, *, payload=None, directory=None):
        if argv[0] == 'openssl':
            (directory / 'reader.csr').write_bytes(b'synthetic request')
            return b''
        verb, *args = argv[4:]
        if verb == 'config':
            return b'https://127.0.0.1:6443'
        if verb == 'create':
            kind = payload['kind']
            uid = str(UUID(int=len(made) + 1))
            made.append((kind, uid))
            live[kind] = uid
            return uid.encode()
        if verb == 'get' and args[0] == '--raw':
            return b'{"gitVersion":"v1.32.13+k3s1"}'
        if verb == 'get' and args[0] == 'node':
            return b'{"metadata":{"name":"owned-node"}}'
        if verb == 'get':
            kind = {'namespace': 'Namespace', 'csr': 'CertificateSigningRequest'}[args[0]]
            if '--ignore-not-found' in args:
                return live.get(kind, '').encode()
            return json.dumps({'metadata': {'uid': live[kind]}}).encode()
        if verb == 'delete':
            routes = {'/api/v1/namespaces/owned-relationships': 'Namespace',
                      '/apis/certificates.k8s.io/v1/certificatesigningrequests/owned-relationship-reader': 'CertificateSigningRequest'}
            assert args == ['--raw', args[1], '-f', '-']
            kind = routes[args[1]]
            uid = payload['preconditions']['uid']
            assert payload == {'apiVersion':'v1', 'kind':'DeleteOptions', 'preconditions':{'uid':uid}}
            if live[kind] != uid:
                deleted.append(('conflict', kind, uid))
                raise subprocess.CalledProcessError(1, argv, stderr=b'(Conflict)')
            deleted.append(('removed', kind, uid))
            del live[kind]
            return b''
        assert verb == 'certificate' and args == ['approve', 'owned-relationship-reader']
        raise ApprovalInterrupted

    monkeypatch.setattr(fixture, 'Command', transport)
    with pytest.raises(ApprovalInterrupted), fixture.Prepare(tmp_path, tmp_path/'synthetic.json'):
        pytest.fail('A failed approval must close the ExitStack before yielding')
    first, replacement = [uid for kind, uid in made if kind == 'Namespace']
    csr, = [uid for kind, uid in made if kind == 'CertificateSigningRequest']
    assert deleted == [('removed','Namespace',first), ('conflict','Namespace',first),
                       ('removed','CertificateSigningRequest',csr), ('removed','Namespace',replacement)]
    assert 'Namespace' not in live and 'CertificateSigningRequest' not in live
