# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Labelled executor doubles verify content custody and shared owners without acquisition."""

from __future__ import annotations

import hashlib
import json
import shutil
import socket
from dataclasses import replace
from types import SimpleNamespace

import pytest

from fuzzy1337 import owned_response_capture as parent
from fuzzy1337 import owned_response_custody as custody
from fuzzy1337 import owned_response_workflow as product
from fuzzy1337 import web_response_calibration as calibration
from fuzzy1337.adapters import ImpactLevel
from fuzzy1337.adapters.owned_content_response import BytePart, RequestBytes
from fuzzy1337.cli import Main
from fuzzy1337.evidence import (
    EvidenceIntegrityError,
    EvidenceRecord,
    EvidenceReference,
    LocalEvidenceStore,
)
from fuzzy1337.model import LocalModelStore
from fuzzy1337.policy import CapabilityPermission, GovernedLocalExecutor, ImpactPolicy
from fuzzy1337.scope import LocalScopeStore, Target, TargetKind
from fuzzy1337.workspace import LocalWorkspaceStore, WorkspaceConfiguration
from tests.unit.test_owned_response_parent import AT, URL, Authority, Record, Result
from tests.unit.test_owned_response_parent import private_system as private_system
from tests.unit.test_owned_response_parent import runner as runner

CONTENT_URL = 'http://127.0.0.1:32123/content/original'
MISSING_CONTENT_URLS = ('http://127.0.0.1:32123/content/absent-one',
                        'http://127.0.0.1:32123/content/absent-two')
OTHER_PORT_CONTENT_URL = 'http://127.0.0.1:32124/content/original'
PORTAL_DESCRIPTOR_URL = 'http://127.0.0.1:32123/.well-known/attack-path-mini'
PORTAL_DESCRIPTOR_BODY = b'service_id=service.portal\nroute=POST /session\n'


def OriginalRecord(url=CONTENT_URL, *, error=None, body=b'original arbitrary text',
                   mediaType=b'text/plain', extraHeaders=b'', port=32123):
    """Encode hand-selected response bytes, not a producer fixture or expected detector result."""

    if error is not None:
        return custody.Canonical({'schema_version': 1,
            'profile': 'owned-content-response-capture.v1', 'outcome': 'refused', 'error': error})

    headers = (b'HTTP/1.1 200 OK\r\nContent-Type: ' + mediaType + b'; charset=utf-8\r\n'
        b'Connection: close\r\nContent-Length: ' + str(len(body)).encode() + b'\r\n'
        + extraHeaders + b'\r\n')

    return custody.Canonical({'schema_version': 1, 'profile': 'owned-content-response-capture.v1',
        'outcome': 'captured', 'url': url, 'address': '127.0.0.1', 'port': port,
        'media_type': mediaType.decode(), 'request': BytePart(RequestBytes(url)),
        'response_headers': BytePart(headers), 'response_body': BytePart(body),
        'response': {'size_bytes': len(headers + body),
            'sha256': hashlib.sha256(headers + body).hexdigest()}})


@pytest.fixture
def content(tmp_path, monkeypatch, private_system):
    """Keep canonical owners real and substitute only the governed process result boundary."""

    root = tmp_path / 'workspace'
    LocalWorkspaceStore(root).Create(WorkspaceConfiguration('Content unit'), 'workspace')
    LocalModelStore(root).Create()
    authority = Authority(URL)
    target = Target(TargetKind.URL, CONTENT_URL)
    ip = Target(TargetKind.IP, '127.0.0.1')
    scope = replace(authority.context.scope, targets=(target, ip), allow=(target, ip))
    LocalScopeStore(root).Create(scope)
    policy = ImpactPolicy('content', permissions=(CapabilityPermission(
        'http.owned-content-response-capture', 'native.loopback-content-response',
        ImpactLevel.SAFE),))
    state = SimpleNamespace(root=root, policy=policy, raw=OriginalRecord(), error=None, calls=[])

    async def Execute(self, request, *, context_provider, on_event, **kwargs):
        """Return explicit original fragments only after the original fresh authority guard."""

        context_provider()
        state.calls.append(request)
        result = Result(state.raw, error=state.error)

        for event in result.events:
            on_event(event)

        return result

    monkeypatch.setattr(GovernedLocalExecutor, 'Execute', Execute)

    return state


def Capture(content, runner, *, selectedUrl=CONTENT_URL, scopeId='lab', **kwargs):
    """Compose the actual owner with a deterministic executor double and explicit two opt-ins."""

    options = {'approve_safe_content_response_capture': True, 'retain_response': True,
               'clock': lambda: AT}
    options.update(kwargs)

    return runner.run(product.RunOwnedContentResponseCapture(content.root, scopeId, selectedUrl,
        'operator:execution', lambda: content.policy, **options))


def SavePortalDescriptor(content, runner, *, url=PORTAL_DESCRIPTOR_URL, **options):
    """Create real saved custody from an inert response supplied by the executor double."""

    scopeStore = LocalScopeStore(content.root)
    targets = (Target(TargetKind.URL, url), Target(TargetKind.IP, '127.0.0.1'))
    scopeStore.Save(replace(scopeStore.Open('lab'), targets=targets, allow=targets))
    content.raw = OriginalRecord(url, **options)
    result = Capture(content, runner, selectedUrl=url)
    assert result.ExitCode() == 0 and result.original_receipt_id, (
        'The offline fixture must produce acknowledged content custody'
    )

    return result


def test_RetainedPortalDescriptorReportsExactOriginalIds(content, runner, monkeypatch, tmp_path):
    """Review a relocated descriptor with reads only and preserve all three original IDs."""

    captured = SavePortalDescriptor(content, runner, body=PORTAL_DESCRIPTOR_BODY)
    root = content.root.rename(tmp_path / 'relocated')
    locality = LocalWorkspaceStore(root).Open()
    model = LocalModelStore(root).Open()
    body = next(item for item in captured.records if item.reference.role == 'owned-response-body')

    def Refuse(*args, **kwargs):
        """Trip a historical reader that attempts contact, current authority or a stored write."""

        pytest.fail('A retained descriptor review must read original custody only')

    monkeypatch.setattr(socket, 'socket', Refuse)
    monkeypatch.setattr(GovernedLocalExecutor, 'Execute', Refuse)
    monkeypatch.setattr(LocalScopeStore, 'Open', Refuse)
    monkeypatch.setattr(LocalEvidenceStore, 'Put', Refuse)
    monkeypatch.setattr(LocalWorkspaceStore, 'Save', Refuse)
    monkeypatch.setattr(LocalModelStore, 'Save', Refuse)
    fact = product.ReadRetainedPortalDescriptor(root, captured.original_receipt_id,
        expectedUrl=PORTAL_DESCRIPTOR_URL, expectedScopeId='lab')
    assert fact == product.RetainedPortalDescriptor(
        PORTAL_DESCRIPTOR_URL, 'scope:lab', 'service.portal', 'POST /session',
        captured.original_receipt_id, captured.snapshot.spec.job_id, body.evidence_id,
    ), 'The advertised fact must retain attribution to the exact original GET and body'
    assert (LocalWorkspaceStore(root).Open(), LocalModelStore(root).Open()) == (locality, model), (
        'A retained descriptor review must preserve the workspace and model'
    )


@pytest.mark.parametrize('case', (
    'other path', 'other port', 'other scope', 'absent role', 'altered body', 'html',
    'foreign receipt', 'tampered original', 'changed workspace',
))
def test_RetainedPortalDescriptorRejectsMismatchedOriginals(content, runner, monkeypatch, case):
    """Require the selected source, scope, complete custody, exact media and body."""

    bodyBytes = PORTAL_DESCRIPTOR_BODY if case != 'altered body' else b'service_id=other\n'
    mediaType = b'text/html' if case == 'html' else b'text/plain'
    capture = SavePortalDescriptor(content, runner, body=bodyBytes, mediaType=mediaType)
    receiptId = capture.original_receipt_id
    expectedUrl = PORTAL_DESCRIPTOR_URL
    expectedScopeId = 'lab'
    error: type[Exception] = ValueError
    message = 'differs from the selected saved source'

    if case == 'other path':
        expectedUrl = CONTENT_URL
        message = 'requires the exact descriptor path'

    elif case == 'other port':
        expectedUrl = PORTAL_DESCRIPTOR_URL.replace(':32123', ':32124')
        SavePortalDescriptor(content, runner, url=expectedUrl, body=bodyBytes, port=32124)

    elif case == 'other scope':
        expectedScopeId = 'other'

    elif case == 'absent role':
        store = LocalWorkspaceStore(content.root)
        store.Save(replace(store.Open(), evidence_references=()))

    elif case == 'altered body':
        message = 'descriptor bytes differ'

    elif case == 'foreign receipt':
        receiptId = 'sha256:' + '0' * 64
        message = 'receipt association is unknown'

    elif case == 'tampered original':
        body = next(item for item in capture.records
                    if item.reference.role == 'owned-response-body')
        (content.root / 'evidence' / body.reference.locator).write_bytes(b'!' + bodyBytes[1:])
        error = EvidenceIntegrityError
        message = 'digest'

    elif case == 'changed workspace':
        Replay = product.ReplayOwnedContentResponse

        def ReplayThenChange(root, receiptId):
            """Change the saved scope association immediately after genuine replay."""

            replay = Replay(root, receiptId)
            store = LocalWorkspaceStore(root)
            store.Save(replace(store.Open(), scope_references=()))

            return replay

        monkeypatch.setattr(product, 'ReplayOwnedContentResponse', ReplayThenChange)
        message = 'saved source changed during review'

    with pytest.raises(error, match=message):
        product.ReadRetainedPortalDescriptor(content.root, receiptId,
            expectedUrl=expectedUrl, expectedScopeId=expectedScopeId)


@pytest.fixture(name='fallback')
def Fallback(content, runner):
    """Produce genuine saved owner facts with a deterministic executor double."""

    scopeStore = LocalScopeStore(content.root)
    targets = tuple(Target(TargetKind.URL, url) for url in
        (*MISSING_CONTENT_URLS, CONTENT_URL, OTHER_PORT_CONTENT_URL, URL))
    targets += (Target(TargetKind.IP, '127.0.0.1'),)
    scope = scopeStore.Save(replace(scopeStore.Open('lab'), targets=targets, allow=targets))

    def SaveCapture(selectedUrl, *, scopeId='lab', **options):
        """Send finite original fixture output through the existing acknowledgment owners."""

        content.raw = OriginalRecord(selectedUrl, **options)
        summary = Capture(content, runner, selectedUrl=selectedUrl, scopeId=scopeId)
        assert summary.ExitCode() == 0, summary.ToDict()

        return summary.original_receipt_id

    return scope, SaveCapture


def test_RetainedFallbackComparesOriginalBodyAndMediaOffline(
    content, fallback, monkeypatch, capsys,
):
    """Exact body identity survives wire changes and relocation, with no output beyond pins."""

    _, saveCapture = fallback
    firstPath, secondPath = MISSING_CONTENT_URLS
    missing = b'<!doctype html><title>Page unavailable</title><p>Request A4</p>'
    variant = b'<!doctype html><title>Page unavailable</title><p>Request B9</p>'
    login = b'<!doctype html><title>Sign in</title><p>Please sign in to continue.</p>'
    ordinary = b'<!doctype html><title>Information</title><p>Office hours</p>'
    media = b'text/html'
    first = saveCapture(firstPath, body=missing, mediaType=media,
                        extraHeaders=b'Date: Sat, 24 Oct 2026 00:00:00 GMT\r\n')
    second = saveCapture(secondPath, body=missing, mediaType=media)
    candidate = saveCapture(CONTENT_URL, body=missing, mediaType=media,
                            extraHeaders=b'Date: Sat, 24 Oct 2026 00:00:01 GMT\r\n')
    signin = tuple(saveCapture(path, body=login, mediaType=media)
                   for path in (firstPath, secondPath, CONTENT_URL))
    selections = [
        (first, second, candidate, 'matches-fallback', None),
        (*signin, 'matches-fallback', None),
        (first, second, signin[2], 'differs-from-fallback', None),
        (first, second, saveCapture(CONTENT_URL, body=ordinary, mediaType=media),
         'differs-from-fallback', None),
        (first, second, saveCapture(CONTENT_URL, body=b'', mediaType=media),
         'differs-from-fallback', None),
        (first, second, saveCapture(CONTENT_URL, body=missing), 'differs-from-fallback', None),
        (first, saveCapture(secondPath, body=variant, mediaType=media), candidate,
         'unassessed', 'unstable-baseline'),
        (first, saveCapture(secondPath, body=missing), candidate,
         'unassessed', 'unstable-baseline'),
        (saveCapture(firstPath, body=b'', mediaType=media), second, candidate,
         'unassessed', 'empty-body'),
    ]
    moved = content.root.parent / 'saved-workspace'
    shutil.move(content.root, moved)
    workspace = LocalWorkspaceStore(moved).Open()
    model = LocalModelStore(moved).Open()

    def Refuse(*args, **kwargs):
        """Fail if offline comparison attempts current authority, execution, or persistence."""

        pytest.fail('Retained comparison may only read acknowledged saved facts')

    monkeypatch.setattr(GovernedLocalExecutor, 'Execute', Refuse)
    monkeypatch.setattr(socket.socket, '__init__', Refuse)
    monkeypatch.setattr(socket, 'getaddrinfo', Refuse)
    monkeypatch.setattr(LocalScopeStore, 'Open', Refuse)
    monkeypatch.setattr(LocalEvidenceStore, 'Put', Refuse)
    monkeypatch.setattr(LocalWorkspaceStore, 'Save', Refuse)
    monkeypatch.setattr(LocalModelStore, 'Save', Refuse)
    prefix = ['response', 'review-fallback', str(moved)]

    for left, right, selected, outcome, reason in selections:
        arguments = [*prefix, '--missing-receipt', left, '--missing-receipt', right,
                     '--candidate-receipt', selected]
        assert Main(arguments) == 0, 'Verified retained responses must reach the offline review'
        document = json.loads(capsys.readouterr().out)
        assert document == {
            'schema_version': 1, 'state': 'completed', 'review': 'retained-fallback',
            'source_kind': 'verified-originals', 'result': {
                'schema_version': 1, 'outcome': outcome, 'reason': reason,
                'missing_receipt_ids': [left, right], 'candidate_receipt_id': selected,
                'workspace_revision': workspace.revision, 'model_revision': model.revision,
            },
        }, 'Only fixed comparison facts and original receipt pins may be projected'

    controls = [*prefix, '--missing-receipt', first, '--missing-receipt', second]
    with pytest.raises(SystemExit) as caught:
        Main([*controls, '--candidate-receipt', candidate, '--candidate-receipt', second])

    assert caught.value.code == 2, 'Multiple candidate flags must not substitute an original'
    assert Main([*controls, '--candidate-receipt', 'unbound-selection']) == 2, (
        'Malformed receipt selectors must fail as invalid configuration'
    )
    assert Main([*controls, '--candidate-receipt', 'sha256:' + '0' * 64]) == 4, (
        'A well-formed unknown receipt must fail original verification'
    )
    assert 'unbound-selection' not in repr(capsys.readouterr()), (
        'Rejected selectors must be excluded from CLI diagnostics'
    )
    assert LocalWorkspaceStore(moved).Open() == workspace and (
        LocalModelStore(moved).Open() == model
    ), 'An offline comparison may not alter saved workspace or model state'


@pytest.mark.parametrize('change,message', [
    ('invalid-receipt', 'distinct original receipt'),
    ('duplicate-receipt', 'distinct original receipt'),
    ('duplicate-path', 'distinct original paths and jobs'),
    ('mixed-origin', 'one original origin and scope'),
    ('mixed-scope', 'one original origin and scope'),
    ('catalog-profile', 'could not be verified'),
    ('unknown-receipt', 'could not be verified'),
    ('missing-body', 'could not be verified'),
    ('missing-scope', 'lacks a saved source association'),
    ('missing-raw-reference', 'differs from the saved basis'),
])
def test_RetainedFallbackRejectsUnrelatedOrIncompleteSavedOriginals(
    content, runner, fallback, change, message,
):
    """Selection requires three content originals with coherent saved attribution."""

    scope, saveCapture = fallback
    first = saveCapture(MISSING_CONTENT_URLS[0])
    second = saveCapture(MISSING_CONTENT_URLS[1])
    candidate = saveCapture(CONTENT_URL, body=b'original different text')
    workspaceStore = LocalWorkspaceStore(content.root)

    if change == 'invalid-receipt':
        candidate = 'not-an-original-receipt'

    elif change == 'duplicate-receipt':
        candidate = first

    elif change == 'duplicate-path':
        candidate = saveCapture(MISSING_CONTENT_URLS[0])

    elif change == 'mixed-origin':
        candidate = saveCapture(OTHER_PORT_CONTENT_URL, port=32124)

    elif change == 'mixed-scope':
        LocalScopeStore(content.root).Create(replace(scope, scope_id='other', revision=0))
        candidate = saveCapture(CONTENT_URL, scopeId='other')

    elif change == 'catalog-profile':
        authority = Authority(URL)
        content.raw = Record()
        catalog = runner.run(product.RunOwnedResponseCapture(content.root, 'lab', URL,
            'operator:execution', lambda: authority.context.policy,
            approve_safe_response_capture=True, clock=lambda: AT))
        assert catalog.ExitCode() == 0, catalog.ToDict()
        candidate = catalog.original_receipt_id

    elif change == 'unknown-receipt':
        candidate = 'sha256:' + '0' * 64

    elif change == 'missing-body':
        replay = product.ReplayOwnedContentResponse(content.root, candidate)
        body = next(item for item in replay.records if item.reference.role == 'owned-response-body')
        (content.root / 'evidence' / body.reference.locator).unlink()

    elif change == 'missing-scope':
        workspaceStore.Save(replace(workspaceStore.Open(), scope_references=()))

    else:
        workspaceStore.Save(replace(workspaceStore.Open(), evidence_references=()))

    with pytest.raises(ValueError, match=message):
        calibration.ViewRetainedResponseFallback(content.root, first, second, candidate)


def test_RetainedFallbackRejectsBasisChangeAfterVerifiedReads(
    content, fallback, monkeypatch,
):
    """A writer changing saved attribution during replay prevents publishing the view."""

    _, saveCapture = fallback
    first, second = (saveCapture(url) for url in MISSING_CONTENT_URLS)
    candidate = saveCapture(CONTENT_URL)

    def ReplayThenChange(root, receiptId):
        """Change workspace state immediately after actual original verification."""

        replay = product.ReplayOwnedContentResponse(root, receiptId)

        if receiptId == candidate:
            store = LocalWorkspaceStore(root)
            store.Save(replace(store.Open(), scope_references=()))

        return replay

    monkeypatch.setattr(calibration, 'ReplayOwnedContentResponse', ReplayThenChange)

    with pytest.raises(ValueError, match='saved basis changed'):
        calibration.ViewRetainedResponseFallback(content.root, first, second, candidate)


def test_ContentPlanDescribesRetentionWithoutGrantOrWork(content):
    """New capability and retention intent cannot silently invoke the catalog family."""

    plan = product.PlanOwnedContentResponseCapture(content.root, 'lab', CONTENT_URL,
        'operator:execution', lambda: content.policy, clock=lambda: AT).ToDict()
    assert (
        plan['retention_required'] is True and plan['execution_authorized'] is False
    ), (
        'Planning describes retention without authorizing execution'
    )
    assert (
        plan['source_id'] == 'native.loopback-content-response'
    ), (
        'Planning must select the distinct content provider'
    )
    assert (
        plan['invocation']['request']['parameters'] == {
        'url': CONTENT_URL, 'retain_response': True}
    ), (
        'The fixed recipe must bind the explicit retention selection'
    )
    assert (
        not content.calls and not tuple(content.root.glob('owned-response-*'))
    ), (
        'Refusal and planning must precede execution and private work'
    )


@pytest.mark.parametrize('option,value,exception', [
    ('approve_safe_content_response_capture', False, PermissionError),
    ('retain_response', False, PermissionError), ('retain_response', 1, ValueError),
    ('approve_safe_content_response_capture', 1, ValueError),
])
def test_ContentSeparateExactOptInsPrecedeGrantOrWork(content, runner, option, value, exception):
    """An existing SAFE permission cannot substitute for either independent exact consent."""

    with pytest.raises(exception):
        Capture(content, runner, **{option: value})

    assert (
        not content.calls and not tuple(content.root.glob('owned-response-*'))
    ), (
        'Refusal and planning must precede execution and private work'
    )


def test_ContentOriginalWireAndSevenIdsSurviveOfflineReplay(content, runner, monkeypatch):
    """Uncatalogued bytes and normalized media remain source facts under their actual IDs."""

    outcome = Capture(content, runner)
    assert outcome.ExitCode() == 0, outcome.ToDict()
    assert (
        len(outcome.records) == 7 and outcome.custody_status == 'complete'
    ), (
        'Successful custody requires exactly seven original acknowledged roles'
    )
    assert (
        outcome.model_persistence_status == outcome.workspace_persistence_status == (
        'acknowledged')
    ), (
        'Whole success requires both original durable acknowledgements'
    )
    assert (
        outcome.ToDict()['workflow'] == 'owned-content-response-capture'
    ), (
        'The content workflow must keep its distinct identity'
    )
    facts = outcome.source_facts
    assert (
        set(facts) == {'schema_version', 'profile', 'original_job_id', 'original_receipt_id',
        'original_role_ids', 'request_sha256', 'response_sha256', 'header_size_bytes',
        'body_size_bytes', 'media_type'}
    ), (
        'Content source facts must not invent catalog or case metadata'
    )
    assert (
        facts['media_type'] == 'text/plain'
    ), (
        'Retain the admitted normalized response media'
    )
    request = content.calls[0]
    assert (
        request.resources.max_stdout_bytes == 131072
    ), (
        'Apply the new fixed stdout cap without narrowing accepted originals'
    )
    assert (
        request.invocation.argv[-2:] == ('fuzzy1337.owned_content_response_worker', CONTENT_URL)
    ), (
        'Only the selected fixed installed content worker may execute'
    )
    assert (
        request.invocation.request.parameters == {'url': CONTENT_URL, 'retain_response': True}
    ), (
        'The original invocation must bind URL and explicit retention'
    )
    store = custody.OwnedResponseEvidenceStore(content.root / 'evidence',
                                              _family=custody._CONTENT_FAMILY)
    body = next(item for item in outcome.records if item.reference.role == 'owned-response-body')
    assert (
        body.reference.media_type == 'application/octet-stream'
    ), (
        'Original content body bytes use the fixed octet-stream evidence media'
    )
    assert (
        store.Read(body.reference) == b'original arbitrary text'
    ), (
        'Store the selected original response bytes without catalog substitution'
    )

    def Refuse(*args, **kwargs):
        """Trip all acquisition, authority and write paths during historical verification."""

        pytest.fail('Historical replay may only read retained original owners')

    monkeypatch.setattr(GovernedLocalExecutor, 'Execute', Refuse)
    monkeypatch.setattr(LocalScopeStore, 'Open', Refuse)
    monkeypatch.setattr(LocalModelStore, 'Save', Refuse)
    monkeypatch.setattr(LocalWorkspaceStore, 'Save', Refuse)
    replay = product.ReplayOwnedContentResponse(content.root, outcome.original_receipt_id)
    assert (
        replay.source_facts == facts
    ), (
        'Replay must preserve the original immutable source fact'
    )
    assert (
        replay.ToDict()['original_role_ids'] == outcome.ToDict()['original_role_ids']
    ), (
        'Offline replay must preserve all seven original manifest IDs'
    )
    assert (
        replay.ToDict()['workflow'] == 'owned-content-response-replay'
    ), (
        'Historical content replay must retain its distinct workflow identity'
    )

    with pytest.raises(ValueError):
        product.ReplayOwnedResponse(content.root, outcome.original_receipt_id)


@pytest.mark.parametrize('error', ['input', 'connection', 'timeout', 'protocol',
                                 'response-policy', 'body-policy'])
def test_ContentRoutineRefusalRetainsOnlyThreeOriginalControlRoles(content, runner, error):
    """Admitted worker refusal is neither captured source nor seven-part successful custody."""

    content.raw = OriginalRecord(error=error)
    content.error = error
    outcome = Capture(content, runner)
    assert (
        outcome.acquisition_outcome == 'refused' and outcome.custody_status == 'complete'
    ), (
        'Routine refusal may have complete control custody without a captured source'
    )
    assert (
        {item.reference.role for item in outcome.records} == {
        'stdout', 'stderr', 'owned-response-receipt'}
    ), (
        'Admitted refusal has exactly three original control roles'
    )
    assert (
        outcome.source_facts is None and not LocalModelStore(content.root).Open().observations
    ), (
        'A refused response cannot create a captured source observation'
    )


@pytest.mark.parametrize('change', ['family', 'retention', 'worker', 'stdout'])
def test_ContentFixedFullRequestRejectsCrossFamilyOrChangedRetention(content, change):
    """New full-request grammar cannot accept a legacy recipe or dropped retention parameter."""

    invocation = parent.PrepareResponseInvocation(CONTENT_URL,
                                                        _family=custody._CONTENT_FAMILY)
    from fuzzy1337.executors import CapabilityDescriptor, ExecutionResources, LocalExecutionRequest
    from fuzzy1337.owned_response_workflow import CurrentAuthority
    from fuzzy1337.policy import PolicyEngine

    authority = CurrentAuthority(content.root, 'lab', CONTENT_URL, 'operator:execution',
        lambda: content.policy, True, _family=custody._CONTENT_FAMILY, retain_response=True)
    capability = CapabilityDescriptor('http.owned-content-response-capture',
        'native.loopback-content-response', ImpactLevel.SAFE)
    grant = PolicyEngine().Authorize(invocation, capability, authority.context, at=AT)
    work = 'owned-response-' + 'a' * 32 + '/work'
    env = {key: '' for key in ('PATH', 'COMSPEC', 'PATHEXT', 'SYSTEMROOT', 'WINDIR')}
    env.update(LANG='C', LC_ALL='C', TEMP='/unit/' + work, TMP='/unit/' + work)
    value = json.loads(custody.Canonical(LocalExecutionRequest(invocation, capability,
        grant.authorization, work, env, ExecutionResources(131072, 1, 0.5))))
    custody.ValidateRequest(value, CONTENT_URL, _family=custody._CONTENT_FAMILY)

    if change == 'family':
        value['invocation']['adapter_id'] = 'native.loopback-response'

    elif change == 'retention':
        del value['invocation']['request']['parameters']['retain_response']

    elif change == 'worker':
        value['invocation']['argv'][-2] = 'fuzzy1337.owned_response_capture_worker'

    else:
        value['resources']['max_stdout_bytes'] = 8192

    with pytest.raises(ValueError):
        custody.ValidateRequest(value, CONTENT_URL, _family=custody._CONTENT_FAMILY)


def test_ContentReceiptRolePreflightRefusesForeignHugeBlobBeforeRead(content, monkeypatch):
    """A malicious receipt ID cannot turn inherited eager Get into a foreign-role blob read."""

    from fuzzy1337.evidence import EvidenceProvenance

    store = custody.OwnedResponseEvidenceStore(content.root / 'evidence',
                                              _family=custody._CONTENT_FAMILY)
    reference = EvidenceReference('foreign', 'blobs/sha256/' + '0' * 64, '0' * 64,
                                   'application/octet-stream', 10**12)
    record = EvidenceRecord(reference, EvidenceProvenance('workspace', 'scope:lab',
        'native.loopback-content-response', '1', '1', AT.isoformat(), AT.isoformat()))
    monkeypatch.setattr(store, 'ReadStoredBytes', lambda parts, maximum: custody.Canonical(
        record.ToDict()))
    monkeypatch.setattr(store, 'Read', lambda reference: pytest.fail('Foreign blob read'))

    with pytest.raises(ValueError, match='receipt family'):
        custody.ReplayOwnedResponseCapture(store, record.evidence_id)


def test_ContentClosedBindingCannotBeForgedByEqualDataclass():
    """Internal family data is not a caller-injected adapter or process recipe."""

    with pytest.raises(ValueError, match='family'):
        custody.ResponseDestination(CONTENT_URL, replace(custody._CONTENT_FAMILY))
