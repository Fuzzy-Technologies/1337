# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Pure report projections, strict display references, and hostile serialization boundaries."""

import json
from dataclasses import FrozenInstanceError, replace
from xml.etree import ElementTree

import pytest

from fuzzy1337 import report_formats, reporting
from fuzzy1337.adapters.contracts import AdapterExecution, ExecutionState
from fuzzy1337.findings import (
    ApplyFindings,
    Finding,
    FindingSeverity,
    FindingStatus,
    TransitionFinding,
)
from fuzzy1337.intelligence import IntelligenceFeed
from fuzzy1337.model import (
    CanonicalModelJson,
    LocalModelStore,
    ModelState,
    ObjectIdentity,
    ObjectKind,
    Observation,
    Relation,
    RelationKind,
    SecurityObject,
)
from fuzzy1337.report_formats import RenderHtml, SerializeJson, SerializeJunit, SerializeSarif
from fuzzy1337.reporting import ReportReference, ReportSnapshot
from tests.contract.report_export_fixture import Context as ReportExportContext
from tests.contract.reporting_fixture import Dom, Fixture

EXPORTERS = (RenderHtml, SerializeJson, SerializeSarif, SerializeJunit)


def test_ProjectionRetainsExactCanonicalStateAndHonestInterpretations():
    """Export never invents observed edges, successful execution, verified bytes, or compliance."""

    report = Fixture()
    original = CanonicalModelJson(report.state.ToDict())
    document = json.loads(SerializeJson(report))

    assert document["model"] == report.state.ToDict(), "Report replaced canonical model content"
    assert document["scan_completeness"] == "not-assessed", "Snapshot claimed scan completeness"
    assert document["summary"]["finding_statuses"] == {
        "open": 1, "confirmed": 1, "dismissed": 1, "resolved": 1,
    }, "Finding dispositions were lost during projection"
    assert document["summary"]["active_findings"] == 2, "Closed dispositions counted as active"
    assert document["summary"]["failed_execution_records"] == 1, "Failure records were lost"
    assert document["evidence_integrity"]["checked_references"] == [], (
        "Pure report invented raw artifact integrity verification"
    )
    assert document["evidence_integrity"]["unverified_count"] == 1, "Integrity references changed"
    assert {item["reference"] for item in document["model"]["relations"]} == {
        report.state.relations[0].Reference(),
    }, (
        "Report added attack/reachability relations absent from the canonical model"
    )
    assert CanonicalModelJson(report.state.ToDict()) == original, "Export mutated source state"


def test_FailedExecutionCountRetainsDistinctTargetAttributionWithoutInferringJobs():
    """The summary counts exact outcome provenance, not guessed acquisition or run identities."""

    provenance = Fixture().state.Objects(ObjectKind.HOST)[0].provenance[0]
    succeeded = replace(
        provenance,
        execution=replace(provenance.execution, state=ExecutionState.SUCCEEDED, exit_code=0),
    )
    first = SecurityObject(
        ObjectIdentity("synthetic", ObjectKind.ASSET, "first"), {}, (provenance,),
    )
    second = SecurityObject(
        ObjectIdentity("synthetic", ObjectKind.ASSET, "second"), {},
        (provenance, replace(provenance, target_reference="target:other"), succeeded),
    )
    state, _ = ModelState("synthetic").Apply(objects=(first, second))
    document = ReportSnapshot(state).ToDict()

    assert document["summary"]["failed_execution_records"] == 2, (
        "Distinct target attribution was merged or shared exact provenance counted twice"
    )
    assert len(document["execution_outcomes"]) == 3, "Projection lost conflicting source outcomes"
    assert "failed_acquisitions" not in document["summary"], "Count claimed inferred acquisitions"


@pytest.mark.parametrize("exporter", EXPORTERS, ids=lambda function: function.__name__)
def test_ExportsAreDeterministicAndRejectUntypedState(exporter):
    """The same snapshot yields identical artifacts; dictionaries cannot pretend to be reports."""

    report = Fixture()

    assert exporter(report) == exporter(Fixture()), "Identical snapshots exported differently"

    with pytest.raises(ValueError, match="ReportSnapshot"):
        exporter({})


def test_SarifRetainsActiveResultsAndClosedDispositionMetadataWithoutPassedChecks():
    """SARIF retains canonical findings without guessed source coordinates or invocation success."""

    report = Fixture()
    document = json.loads(SerializeSarif(report))
    run = document["runs"][0]

    assert document["version"] == "2.1.0", "SARIF version changed"
    assert len(run["results"]) == 2 and len(run["properties"]["closedFindings"]) == 2, (
        "SARIF changed the retained active/closed disposition boundary"
    )
    assert {item["level"] for item in run["results"]} == {"error", "warning"}, (
        "SARIF severity adapter lost unknown/high normalized severity"
    )
    assert all(item["kind"] == "fail" for item in run["results"]), "SARIF invented passed checks"
    assert "invocations" not in run, "Report claimed an overall scanner execution outcome"
    assert all("physicalLocation" not in location for item in run["results"]
               for location in item["locations"]), "Report invented source-code coordinates"
    assert run["properties"]["canonicalSnapshotSha256"] == report.SnapshotDigest(), (
        "SARIF detached results from the exact canonical snapshot"
    )


def test_JunitAdaptersUseFailuresAndSkipsWithoutInventingSecurityPasses():
    """JUnit findings retain terminal dispositions and execution provenance in valid XML."""

    root = ElementTree.fromstring(SerializeJunit(Fixture()))

    assert root.attrib == {
        "name": "1337 retained findings", "tests": "4", "failures": "2",
        "errors": "0", "skipped": "2",
    }, "JUnit counts did not match canonical disposition semantics"
    assert len(root.findall("testcase/failure")) == len(root.findall("testcase/skipped")) == 2, (
        "A retained finding was silently converted into a passed check"
    )
    assert all(case.find("failure") is not None or case.find("skipped") is not None
               for case in root.findall("testcase")), "JUnit invented a security pass"
    assert '"state":"failed"' in root.find("testcase/failure").text, (
        "JUnit discarded failed acquisition provenance"
    )


def test_JunitProjectsReportMetadataOnce(monkeypatch):
    """Reuse one canonical report projection for all three JUnit metadata properties."""

    report = Fixture()
    toDict = ReportSnapshot.ToDict
    expected = toDict(report)
    calls = 0

    def CountProjection(snapshot):
        """Count complete report projections while preserving their canonical fields."""

        nonlocal calls
        calls += 1

        return toDict(snapshot)

    monkeypatch.setattr(ReportSnapshot, "ToDict", CountProjection)
    root = ElementTree.fromstring(SerializeJunit(report))
    properties = {item.attrib["name"]: item.attrib["value"]
                  for item in root.findall("properties/property")}

    assert calls == 1, "JUnit repeated the complete report projection"
    assert properties["snapshot_sha256"] == report.SnapshotDigest(), (
        'JUnit metadata must preserve the canonical digest, evidence, execution '
        'outcomes and reference context'
    )
    assert json.loads(properties["evidence_integrity"]) == expected["evidence_integrity"], (
        'JUnit metadata must preserve the canonical digest, evidence, execution '
        'outcomes and reference context'
    )
    assert json.loads(properties["execution_outcomes"]) == expected["execution_outcomes"], (
        'JUnit metadata must preserve the canonical digest, evidence, execution '
        'outcomes and reference context'
    )
    assert json.loads(properties["reference_context"]) == expected["reference_bindings"], (
        'JUnit metadata must preserve the canonical digest, evidence, execution '
        'outcomes and reference context'
    )


def test_EmptySnapshotDoesNotClaimACompletedCleanScan():
    """Zero retained findings are explicit empty projections with no successful scan inference."""

    report = ReportSnapshot(ModelState("synthetic"))
    sarif = json.loads(SerializeSarif(report))["runs"][0]
    junit = ElementTree.fromstring(SerializeJunit(report))

    assert sarif["results"] == [] and sarif["properties"]["scanCompleteness"] == "not-assessed", (
        "Empty report claimed successful scanner coverage"
    )
    assert junit.attrib["tests"] == "0" and junit.findall("testcase") == [], (
        "Empty report invented passed security checks"
    )


def test_HtmlIsDarkOfflineInertAndEveryCanonicalFragmentResolves():
    """Exact DOM/fragment assertions establish safe offline details without launching a browser."""

    report = Fixture()
    dom = Dom()
    rendered = RenderHtml(report).decode("utf-8")
    dom.feed(rendered)

    assert not {"script", "iframe", "img", "form", "object", "embed"} & set(dom.tags), (
        "Report introduced executable or externally acquired content"
    )
    assert not any(name.lower().startswith("on") for name, _ in dom.attributes), (
        "Report introduced executable event handlers"
    )
    assert ("content", "dark") in dom.attributes, "Report lost its explicit dark default"
    assert dom.tags.count("input") == 1 and ("aria-label", "Light theme") in dom.attributes, (
        "The report must expose a single labelled offline theme control."
    )
    assert len(dom.ids) == len(set(dom.ids)), "Canonical report fragments were duplicated"
    assert all(link[1:] in dom.ids for link in dom.links if link.startswith("#")), (
        "A canonical report reference points to a missing fragment"
    )
    links = {item.Url() for binding in report.reference_bindings for item in binding.references}
    companyUrl = "https://fuzzy-technologies.com/"
    companyLink = f'<a class="report-brand" href="{companyUrl}">Fuzzy Technologies</a>'
    assert rendered.count(companyLink) == 1, "Report lost its canonical company link"
    links.add(companyUrl)
    assert {link for link in dom.links if not link.startswith("#")} == links, (
        "External links must be the fixed company URL and canonical publisher locators"
    )
    assert dom.tags.count("details") >= len(report.state.objects) + 4, (
        "Report did not expose interactive canonical/finding detail layers"
    )


def test_HtmlTablesExposeNamedKeyboardScrollRegions():
    """Name each native table and its keyboard scroll region with the visible heading."""

    dom = Dom()
    dom.feed(RenderHtml(Fixture()).decode("utf-8"))
    labels = [region["aria-labelledby"] for region in dom.tableRegions]

    assert labels == [
        "operations-table-heading", "model-host-table-heading",
        "finding-matrix-heading", "findings-severity-table-heading", "evidence-table-heading",
        "relationships-table-heading",
    ], (
        'Each retained table must share a real visible heading with its '
        'keyboard-addressable scroll region'
    )
    assert dom.tableLabels == labels, (
        'Each retained table must share a real visible heading with its '
        'keyboard-addressable scroll region'
    )
    assert set(labels) <= dom.headingIds, (
        'Each retained table must share a real visible heading with its '
        'keyboard-addressable scroll region'
    )
    assert all(region.get("role") == "region" and region.get("tabindex") == "0"
               for region in dom.tableRegions), (
        'Each retained table must share a real visible heading with its '
        'keyboard-addressable scroll region'
    )


def test_HtmlFindingsJumpToSavedDispositionGroups():
    """Expose populated dispositions with direct links and visible canonical finding cards."""

    report = Fixture()
    host, = report.state.Objects(ObjectKind.HOST)
    extra = Finding(host.Reference(), "synthetic.second-open", "stored",
                    "Second open finding", host.provenance)
    state, _ = ApplyFindings(report.state, (extra,))
    report = replace(report, state=state)
    rendered = RenderHtml(report).decode("utf-8")
    findingsHtml = rendered.split('<section id="findings">', 1)[1].split("</section>", 1)[0]
    findings = ElementTree.fromstring(f"<section>{findingsHtml}</section>")
    statuses = (("open", "Open (2)"), ("confirmed", "Confirmed (1)"),
                ("dismissed", "Dismissed (1)"), ("resolved", "Resolved (1)"))
    navigation = findings.find('nav[@aria-label="Finding dispositions"]')
    assert navigation is not None, (
        'Saved disposition navigation must link to the exact populated groups and '
        'retained finding cards'
    )
    assert [(link.get("href"), link.text) for link in navigation.findall("a")] == [
        (f"#findings-{status}", label) for status, label in statuses
    ], (
        'Saved disposition navigation must link to the exact populated groups and '
        'retained finding cards'
    )
    assert [(heading.get("id"), heading.get("tabindex"), heading.text)
            for heading in findings.findall("h3")] == [
        (f"findings-{status}", "-1", label) for status, label in statuses
    ], (
        'Saved disposition navigation must link to the exact populated groups and '
        'retained finding cards'
    )

    expected = []
    entities = state.Objects(ObjectKind.FINDING)

    for status, _ in statuses:
        expected.append(("h3", f"findings-{status}"))
        expected.extend(("article", f"finding-{entity.Reference()[7:]}")
                        for entity in entities if entity.attributes["status"] == status)

    actual = [(element.tag, element.get("id")) for element in findings
              if element.tag in ("h3", "article")]
    assert actual == expected, (
        'Saved disposition navigation must link to the exact populated groups and '
        'retained finding cards'
    )


def test_HtmlFindingIndexOrdersSavedSeverityAndRetainsSubjects():
    """Compare saved severities across dispositions with canonical ties and exact record links."""

    report = Fixture(summary="Retained interpretation <marker>")
    host, = report.state.Objects(ObjectKind.HOST)
    asset, = report.state.Objects(ObjectKind.ASSET)
    sourceRows = (
        (asset, FindingSeverity.CRITICAL), (asset, FindingSeverity.HIGH),
        (host, FindingSeverity.MEDIUM),
    )
    extra = tuple(Finding(
        subject.Reference(), "synthetic.severity-index", severity.value,
        f"{severity.value.title()} entry", subject.provenance, severity=severity,
    ) for subject, severity in sourceRows)
    state, _ = ApplyFindings(report.state, extra)
    rendered = RenderHtml(replace(report, state=state)).decode("utf-8")
    findingsHtml = rendered.split('<section id="findings">', 1)[1].split("</section>", 1)[0]
    findings = ElementTree.fromstring(f"<section>{findingsHtml}</section>")
    index, = findings.findall('details[@class="findings-severity-index"]')
    assert index.get("open") is None, (
        'Severity index must retain saved ordering, accessible headers, canonical '
        'cards and subject links'
    )
    heading, = index.findall("summary/h3")
    assert heading.text == "Findings by saved severity", (
        'Severity index must retain saved ordering, accessible headers, canonical '
        'cards and subject links'
    )
    region, = index.findall('div[@role="region"]')
    assert (region.get("aria-labelledby"), region.get("tabindex")) == (heading.get("id"), "0"), (
        'Severity index must retain saved ordering, accessible headers, canonical '
        'cards and subject links'
    )
    table, = region.findall("table")
    assert table.get("aria-labelledby") == heading.get("id"), (
        'Severity index must retain saved ordering, accessible headers, canonical '
        'cards and subject links'
    )
    assert [(header.get("scope"), header.text) for header in table.findall("thead/tr/th")] == [
        ("col", "Finding"), ("col", "Saved severity"), ("col", "Disposition"), ("col", "Subject"),
    ], (
        'Severity index must retain saved ordering, accessible headers, canonical '
        'cards and subject links'
    )
    severityOrder = ("critical", "high", "medium", "low", "informational", "unknown")
    entities = state.Objects(ObjectKind.FINDING)
    ranked = [
        entity for severity in severityOrder for entity in entities
        if entity.attributes["severity"] == severity
    ]
    cardIds = {card.get("id") for card in findings.findall("article")}
    subjectLabels = {
        host.Reference(): "Host: 127.0.0.1", asset.Reference(): "Asset: build:synthetic",
    }

    for entry, entity in zip(table.findall("tbody/tr"), ranked, strict=True):
        title, severity, disposition, subject = entry
        assert (title.tag, title.get("scope")) == ("th", "row"), (
            'Severity index must retain saved ordering, accessible headers, canonical '
            'cards and subject links'
        )
        findingLink, = title.findall("a")
        fragment = f"finding-{entity.Reference()[7:]}"
        assert (findingLink.get("href"), findingLink.text) == (
            f"#{fragment}", entity.attributes["summary"],
        ), (
            'Severity index must retain saved ordering, accessible headers, canonical '
            'cards and subject links'
        )
        assert fragment in cardIds, (
            'Severity index must retain saved ordering, accessible headers, canonical '
            'cards and subject links'
        )
        assert [severity.text, disposition.text] == [
            str(entity.attributes[field]).title() for field in ("severity", "status")
        ], (
            'Severity index must retain saved ordering, accessible headers, canonical '
            'cards and subject links'
        )
        assert severity.get("data-report-severity") == entity.attributes["severity"], (
            "Presentation must use the saved severity's color without modifying its label."
        )
        reference = str(entity.attributes["subject_reference"])
        subjectLink, = subject.findall("a")
        assert (subjectLink.get("href"), subjectLink.text) == (
            f"#object-{reference[7:]}", subjectLabels[reference],
        ), (
            'Severity index must retain saved ordering, accessible headers, canonical '
            'cards and subject links'
        )


def test_HtmlFindingIndexPaginatesAboveFiftyWithNativeDisclosures():
    """Link directly to a focusable table region inside each bounded page disclosure."""

    report = Fixture()
    host, = report.state.Objects(ObjectKind.HOST)
    detections = tuple(Finding(
        host.Reference(), "synthetic.index-boundary", f"stored-{ordinal}",
        "Retained finding", host.provenance, severity=FindingSeverity.HIGH,
    ) for ordinal in range(47))
    state, _ = ApplyFindings(report.state, detections[:-1])
    atLimit = RenderHtml(replace(report, state=state))
    assert b'name="findings-severity-pages"' not in atLimit, (
        'Finding pages must preserve bounded row counts, canonical links and '
        'accessible native disclosures'
    )
    assert b"data-paginated" not in atLimit, (
        'Finding pages must preserve bounded row counts, canonical links and '
        'accessible native disclosures'
    )

    state, _ = ApplyFindings(state, detections[-1:])
    rendered = RenderHtml(replace(report, state=state)).decode("utf-8")
    findingsHtml = rendered.split('<section id="findings">', 1)[1].split("</section>", 1)[0]
    findings = ElementTree.fromstring(f"<section>{findingsHtml}</section>")
    index, = findings.findall('details[@class="findings-severity-index"]')
    assert index.get("data-paginated") == "true", (
        'Finding pages must preserve bounded row counts, canonical links and '
        'accessible native disclosures'
    )
    assert index.get("open") is None, (
        'Finding pages must preserve bounded row counts, canonical links and '
        'accessible native disclosures'
    )
    navigation, = index.findall('nav[@aria-label="Finding index row ranges"]')
    links = navigation.findall("a")
    assert [(link.get("href"), link.text) for link in links] == [
        ("#findings-severity-rows-1", "Rows 1–50"), ("#findings-severity-rows-51", "Row 51"),
    ], (
        'Finding pages must preserve bounded row counts, canonical links and '
        'accessible native disclosures'
    )
    pages = index.findall('details[@name="findings-severity-pages"]')
    assert [page.get("open") for page in pages] == ["open", None], (
        'Finding pages must preserve bounded row counts, canonical links and '
        'accessible native disclosures'
    )
    tables = []

    for link, page in zip(links, pages, strict=True):
        fragment = link.attrib["href"][1:]
        summary, = page.findall("summary")
        assert (summary.get("id"), summary.text) == (f"{fragment}-heading", link.text), (
            'Finding pages must preserve bounded row counts, canonical links and '
            'accessible native disclosures'
        )
        region, = page.findall(f'div[@role="region"][@id="{fragment}"]')
        table, = region.findall("table")
        assert region.get("tabindex") == "0", (
            'Finding pages must preserve bounded row counts, canonical links and '
            'accessible native disclosures'
        )
        assert region.get("aria-labelledby") == table.get("aria-labelledby") == summary.get("id"), (
            'Finding pages must preserve bounded row counts, canonical links and '
            'accessible native disclosures'
        )
        tables.append(table)

    assert [len(table.findall("tbody/tr")) for table in tables] == [50, 1], (
        'Finding pages must preserve bounded row counts, canonical links and '
        'accessible native disclosures'
    )
    entities = state.Objects(ObjectKind.FINDING)
    severities = ("high", "low", "informational", "unknown")
    expected = [
        f"#finding-{entity.Reference()[7:]}"
        for severity in severities for entity in entities
        if entity.attributes["severity"] == severity
    ]
    assert [link.get("href") for table in tables for link in table.findall("tbody/tr/th/a")] == (
        expected
    ), (
        'Finding pages must preserve bounded row counts, canonical links and '
        'accessible native disclosures'
    )
    assert tables[-1].findtext("tbody/tr/td") == "Unknown", (
        'Finding pages must preserve bounded row counts, canonical links and '
        'accessible native disclosures'
    )
    assert {card.get("id") for card in findings.findall("article")} == {
        link[1:] for link in expected
    }, (
        'Finding pages must preserve bounded row counts, canonical links and '
        'accessible native disclosures'
    )
    stylesheet = rendered.split("<style>", 1)[1].split("</style>", 1)[0]
    assert "@media print {.findings-severity-index[data-paginated] {display:none}}" in stylesheet, (
        'Finding pages must preserve bounded row counts, canonical links and '
        'accessible native disclosures'
    )


def test_HtmlFindingMatrixLinksNonemptyIntersectionsToTheirExactCards():
    """Compare each count and filter target with saved findings across both axes."""

    report = Fixture()
    host, = report.state.Objects(ObjectKind.HOST)
    extra = tuple(
        Finding(host.Reference(), "synthetic.matrix", severity.value, "Retained <label>",
                host.provenance, severity=severity)
        for severity in (FindingSeverity.HIGH, FindingSeverity.CRITICAL, FindingSeverity.MEDIUM)
    )
    state, _ = ApplyFindings(report.state, extra)
    rendered = RenderHtml(replace(report, state=state)).decode("utf-8")
    section = rendered.split('<section id="findings">', 1)[1].split("</section>", 1)[0]
    findings = ElementTree.fromstring(f"<section>{section}</section>")
    matrix, = findings.findall('div[@class="finding-matrix"]')
    table, = matrix.findall("div/table")
    columns = [header.text for header in table.findall('thead/tr/th[@scope="col"]')]

    assert columns == ["Disposition", "Critical", "High", "Medium", "Low",
                       "Informational", "Unknown"], "The matrix must order saved severity"
    rows = table.findall("tbody/tr")
    assert [row.findtext('th[@scope="row"]') for row in rows] == [
        "Open", "Confirmed", "Dismissed", "Resolved",
    ], "Closed operator dispositions must remain distinct in the summary"
    original = state.Objects(ObjectKind.FINDING)
    cards = findings.findall("article")
    selected = findings.findall('p[@class="finding-matrix-selection"]')
    linked = set()

    for row in rows:
        status = row.findtext("th").lower()

        for severity, cell in zip(columns[1:], row.findall("td"), strict=True):
            rank = severity.lower()
            expected = {f"finding-{record.Reference()[7:]}" for record in original
                        if record.attributes["status"] == status
                        and record.attributes["severity"] == rank}
            fragment = f"findings-{status}-{rank}"

            if not expected:
                assert not list(cell) and cell.text == "0", "An empty intersection must be inert"
                assert all(item.get("id") != fragment for item in selected), (
                    "Empty and unknown hashes must not activate a partial filter"
                )

                continue

            link, = cell.findall("a")
            noun = "finding" if len(expected) == 1 else "findings"
            label = f"{len(expected)} {status} {noun} with {rank} saved severity"
            assert cell.findtext("span") == link.text == str(len(expected)), (
                "Static and actionable counts must both describe exact saved findings"
            )
            assert link.attrib == {
                "href": f"#{fragment}", "aria-label": f"Show {label}", "hidden": "hidden",
            }, "Every actionable count must identify its destination without table context"
            target, = [item for item in selected if item.get("id") == fragment]
            assert target.get("tabindex") == "-1" and target.get("hidden") == "hidden", (
                "A selected cell needs a focusable summary adjacent to its cards"
            )
            assert target.text.startswith(f"Showing {label}.") and (
                target.find("a").get("href") == "#findings"
            ), "A filter must describe its selection and provide a working reset"
            assert {card.get("id") for card in cards
                    if card.get("data-finding-status") == target.get("data-status")
                    and card.get("data-finding-severities") == target.get("data-severity")} == (
                expected
            ), "Filter metadata must select exactly the original canonical cards"
            headings = [heading.get("id") for heading in findings.findall("h3")
                        if heading.get("data-finding-status") == status
                        and rank in heading.get("data-finding-severities").split()]
            assert headings == [f"findings-{status}"], "Only the matching heading should remain"
            linked.add(fragment)

    assert {item.get("id") for item in selected} == linked, "An orphaned filter can hide cards"
    assert len(original) == len(cards), "The summary must never duplicate canonical finding cards"
    assert list(findings).index(selected[-1]) < list(findings).index(cards[0]), (
        "Selection targets must precede the cards for sibling filtering and keyboard navigation"
    )


def test_HtmlFindingMatrixProgressivelyEnhancesOnlyTheScreenView():
    """Verify the full static view, screen-only controls and supported selector contracts."""

    rendered = RenderHtml(Fixture()).decode("utf-8")
    css = rendered.split("<style>", 1)[1].split("</style>", 1)[0]
    matrixCss = css.split(".finding-matrix a[hidden]", 1)[1].split(".finding-severity-filter", 1)[0]
    guard = ('@media screen {\n@supports selector(:target ~ [data-finding-severities]'
             ':not([data-finding-severities~="x"])) {\n')
    defaults, boundary, rules = matrixCss.partition(guard)

    assert defaults.strip() == ",.finding-matrix-selection[hidden] {display:none}" and boundary, (
        "Counts and canonical cards must remain visible in print and without filter support"
    )
    assert rules.endswith("}\n}\n") and (
        ".finding-matrix a[hidden] {display:inline-block;" in rules
        and ".finding-matrix .static-count {display:none}" in rules
        and ".finding-matrix-selection[hidden]:target {display:block}" in rules
    ), "Only a supported screen view may replace static counts with links and show a selection"

    for status in ("open", "confirmed", "dismissed", "resolved"):
        assert (f'.finding-matrix-selection[data-status="{status}"]:target ~ [data-finding-status]'
                f':not([data-finding-status="{status}"]) {{display:none}}') in rules, (
            "Each selected disposition must exclude every other disposition"
        )

    for severity in ("critical", "high", "medium", "low", "informational", "unknown"):
        assert (f'.finding-matrix-selection[data-severity="{severity}"]:target ~ '
                f'[data-finding-severities]:not([data-finding-severities~="{severity}"]) '
                '{display:none}') in rules, "Each selected severity must exclude nonmatching cards"


@pytest.mark.parametrize("severities,includeConfirmed", [
    ((), False), ((FindingSeverity.HIGH,), False),
    ((FindingSeverity.HIGH, FindingSeverity.UNKNOWN), False),
    ((FindingSeverity.UNKNOWN,), True),
], ids=["empty", "one-finding", "one-disposition", "one-severity"])
def test_HtmlFindingMatrixOmitsRedundantSingleAxisControls(severities, includeConfirmed):
    """Keep small snapshots on existing finding and severity navigation."""

    host, = Fixture().state.Objects(ObjectKind.HOST)
    state, _ = ModelState("synthetic").Apply(objects=(host,))
    records = tuple(Finding(host.Reference(), "synthetic.single-axis", severity.value,
                            "Retained finding", host.provenance, severity=severity)
                    for severity in severities)
    state, _ = ApplyFindings(state, records)

    if includeConfirmed:
        decision = replace(records[0], location_key="second")
        state, _ = ApplyFindings(state, (decision,))
        state, _ = TransitionFinding(state, decision.ToObject("synthetic").Reference(),
                                     FindingStatus.CONFIRMED, host.provenance[0], "Retained review")

    rendered = RenderHtml(ReportSnapshot(state))

    assert b"finding-matrix" not in rendered and b"data-finding-status=" not in rendered, (
        "An empty or single-axis snapshot should not publish redundant matrix controls"
    )


def test_HtmlFiltersBySavedFindingSeverityIncludingUnknown():
    """Hide nonmatching cards and empty disposition groups through native fragment state."""

    report = Fixture()
    host, = report.state.Objects(ObjectKind.HOST)
    extra = Finding(host.Reference(), "synthetic.unknown", "saved",
                    "Another unknown finding", host.provenance)
    state, _ = ApplyFindings(report.state, (extra,))
    rendered = RenderHtml(replace(report, state=state)).decode("utf-8")
    findingsHtml = rendered.split('<section id="findings">', 1)[1].split("</section>", 1)[0]
    findings = ElementTree.fromstring(f"<section>{findingsHtml}</section>")
    filters, = findings.findall('nav[@aria-labelledby="finding-severity-filter-label"]')
    assert filters.get("hidden") == "hidden", (
        'Severity filters must preserve unknowns and limit visibility changes to the '
        'intended screen rules'
    )
    assert filters.findtext('span[@id="finding-severity-filter-label"]') == (
        "Filter by saved severity"
    ), (
        'Severity filters must preserve unknowns and limit visibility changes to the '
        'intended screen rules'
    )
    assert [(link.get("href"), link.text) for link in filters.findall("a")] == [
        ("#findings", "All (5)"),
        ("#findings-severity-high", "High (1)"),
        ("#findings-severity-low", "Low (1)"),
        ("#findings-severity-informational", "Informational (1)"),
        ("#findings-severity-unknown", "Unknown (2)"),
    ], (
        'Severity filters must preserve unknowns and limit visibility changes to the '
        'intended screen rules'
    )
    selected, = findings.findall('p[@id="findings-severity-unknown"]')
    assert (selected.get("tabindex"), selected.get("hidden")) == ("-1", "hidden"), (
        'Severity filters must preserve unknowns and limit visibility changes to the '
        'intended screen rules'
    )
    assert selected.text.startswith("Showing Unknown (2)."), (
        'Severity filters must preserve unknowns and limit visibility changes to the '
        'intended screen rules'
    )
    assert {card.get("id"): card.get("data-finding-severities")
            for card in findings.findall("article")} == {
        f"finding-{entity.Reference()[7:]}": entity.attributes["severity"]
        for entity in state.Objects(ObjectKind.FINDING)
    }, (
        'Severity filters must preserve unknowns and limit visibility changes to the '
        'intended screen rules'
    )
    assert [heading.get("id") for heading in findings.findall("h3")
            if "unknown" in heading.attrib["data-finding-severities"].split()] == [
        "findings-open", "findings-confirmed"
    ], (
        'Severity filters must preserve unknowns and limit visibility changes to the '
        'intended screen rules'
    )
    stylesheet = rendered.split("<style>", 1)[1].split("</style>", 1)[0]
    unknownSelector = (
        '#findings-severity-unknown:target ~ [data-finding-severities]'
        ':not([data-finding-severities~="unknown"])'
    )
    defaults, guard, conditional = stylesheet.partition(
        f"@media screen {{\n@supports selector({unknownSelector}) {{\n"
    )
    assert guard, (
        'Severity filters must preserve unknowns and limit visibility changes to the '
        'intended screen rules'
    )
    assert ".finding-severity-filter[hidden] {display:none}" in defaults, (
        'Severity filters must preserve unknowns and limit visibility changes to the '
        'intended screen rules'
    )
    assert ".finding-severity-selection[hidden] {display:none}" in defaults, (
        'Severity filters must preserve unknowns and limit visibility changes to the '
        'intended screen rules'
    )
    screenRules, closing, tail = conditional.partition("\n}\n}\n")
    assert closing and not tail, (
        'Severity filters must preserve unknowns and limit visibility changes to the '
        'intended screen rules'
    )
    for rule in (
        ".finding-severity-filter[hidden] {display:flex}",
        ".finding-severity-selection[hidden]:target {display:block}",
        f"{unknownSelector} {{display:none}}",
    ):
        assert rule not in defaults and rule in screenRules, (
            'Severity filters must preserve unknowns and limit visibility changes to the '
            'intended screen rules'
        )


@pytest.mark.parametrize("verify,expectedIntegrity", [
    (False, "Bytes unchecked"), (True, "Bytes verified"),
], ids=["unchecked", "verified"])
def test_HtmlFindingLinkResolvesToEvidenceRowWithScopedHeaders(tmp_path, verify, expectedIntegrity):
    """Match a finding and its evidence row in both directions with byte-integrity context."""

    workspaceRoot, records = ReportExportContext(tmp_path, findings=False)
    store = LocalModelStore(workspaceRoot)
    state = store.Open()
    host, = state.Objects(ObjectKind.HOST)
    reference = records[1].reference
    provenance = replace(host.provenance[0], run_reference=records[1].evidence_id,
                         evidence_references=(reference,))
    finding = Finding(host.Reference(), "synthetic.evidence-row", 'stored/<port> & "details"',
                      "Retained <strong>interpretation & notes</strong>", (provenance,))
    state, delta = ApplyFindings(state, (finding,))
    store.Save(state, expected_revision=delta.previous_revision)
    report = ReportSnapshot(store.Open())

    if verify:
        report = reporting.VerifyReportEvidence(report, workspaceRoot)

    rendered = RenderHtml(report).decode("utf-8")
    findingsHtml = rendered.split('<section id="findings">', 1)[1].split("</section>", 1)[0]
    findings = ElementTree.fromstring(f"<section>{findingsHtml}</section>")
    article, = findings.findall("article")
    assert article.get("tabindex") == "-1", "Returning to the finding must focus its card"
    link, = (anchor for anchor in article.findall(".//a")
             if anchor.attrib["href"].startswith("#evidence-"))
    fragment = link.attrib["href"][1:]
    evidenceHtml = rendered.split('<section id="evidence">', 1)[1].split("</section>", 1)[0]
    evidence = ElementTree.fromstring(f"<section>{evidenceHtml}</section>")
    verifiedCount = 2 if verify else 0
    assert [(item.tag, item.text) for item in evidence.findall("dl/*")] == [
        ("dt", "Unique references"), ("dd", "2"),
        ("dt", "Byte-verified references"), ("dd", str(verifiedCount)),
        ("dt", "Unchecked references"), ("dd", str(2 - verifiedCount)),
    ], "Visible, named evidence totals must match the verified and unchecked rows"
    table = evidence.find(".//table")
    assert table is not None, "Saved evidence must remain in a native table"
    columns = ("Evidence", "Role", "Size", "Integrity", "Technical reference", "Linked findings")
    assert [(cell.tag, cell.get("scope"), cell.text) for cell in table.findall("thead/tr/*")] == [
        ("th", "col", label) for label in columns
    ], (
        'Finding evidence links must resolve to exact retained references in '
        'accessible evidence rows'
    )
    assert len(table.findall("tbody/tr")) == 2, (
        'Finding evidence links must resolve to exact retained references in '
        'accessible evidence rows'
    )
    row = table.find(f'tbody/tr[@id="{fragment}"]')
    assert row is not None, (
        'Finding evidence links must resolve to exact retained references in '
        'accessible evidence rows'
    )
    assert row.get("tabindex") == "-1", "Following the evidence fragment must focus its row"
    identity, role, size, integrity, details, linked = row
    assert (identity.tag, identity.get("scope"), identity.text) == ("th", "row", "Evidence 2"), (
        'Finding evidence links must resolve to exact retained references in '
        'accessible evidence rows'
    )
    assert link.text == f"{identity.text}: {reference.role}", (
        "The finding link must display the evidence row number and role"
    )
    assert [cell.tag for cell in (role, size, integrity, details, linked)] == ["td"] * 5, (
        'Finding evidence links must resolve to exact retained references in '
        'accessible evidence rows'
    )
    assert (role.text, size.text, integrity.text) == (
        reference.role, f"{reference.size_bytes} bytes", expectedIntegrity,
    ), (
        'Finding evidence links must resolve to exact retained references in '
        'accessible evidence rows'
    )
    assert details.findtext("details/pre") == CanonicalModelJson(reference).decode("utf-8"), (
        'Finding evidence links must resolve to exact retained references in '
        'accessible evidence rows'
    )
    assert linked.findtext("details/summary") == "View findings (1)", (
        "Linked evidence needs a native findings disclosure"
    )
    backlink, = linked.findall("details/ul/li/a")
    assert (backlink.get("href"), backlink.text) == (
        f"#{article.get('id')}", f"{finding.summary} · open · {finding.location_key}",
    ), "The evidence row must link back to the exact finding card"
    assert not list(backlink), "Saved finding labels must stay text inside evidence backlinks"
    other, = (item for item in table.findall("tbody/tr") if item != row)
    assert other[3].text == expectedIntegrity, "An uncited reference has its own byte status"
    assert other[-1].text == "None" and not other[-1].findall(".//a"), (
        "An unrelated evidence row must not imply a linked finding"
    )
    stylesheet = rendered.split("<style>", 1)[1].split("</style>", 1)[0]
    assert (
        '@media screen {#evidence tbody tr:target > *' in stylesheet
        and 'background:var(--report-panel-strong)' in stylesheet
        and '#evidence tbody tr:target > th[scope="row"]' in stylesheet
        and 'outline:2px solid var(--report-cyan)' in stylesheet
    ), "The linked evidence row needs a visible screen-only marker"


def test_HtmlEvidenceWithoutFindingsOmitsTheNavigationHint(tmp_path):
    """Keep record metadata available when no finding names the evidence."""

    workspaceRoot, _ = ReportExportContext(tmp_path, findings=False)
    state = LocalModelStore(workspaceRoot).Open()
    rendered = RenderHtml(ReportSnapshot(state)).decode("utf-8")
    evidenceHtml = rendered.split('<section id="evidence">', 1)[1].split("</section>", 1)[0]
    evidence = ElementTree.fromstring(f"<section>{evidenceHtml}</section>")
    row, = evidence.findall(".//tbody/tr")
    assert row.findtext("th") == "Evidence 1", "Keep evidence acquired without findings visible"
    assert row[-1].text == "None" and row[-1].find("details") is None, (
        "Uncited evidence must show its empty finding association"
    )
    assert "Follow a finding's evidence link" not in evidence.findtext("p", ""), (
        "Evidence without findings must omit the navigation hint"
    )


def test_HtmlCalculatesCanonicalSnapshotDigestOnce(monkeypatch):
    """Display the exact retained snapshot identity with one digest calculation per render."""

    report = Fixture()
    snapshotDigest = ReportSnapshot.SnapshotDigest
    expected = snapshotDigest(report)
    calls = 0

    def CountSnapshotDigest(snapshot):
        """Count digest calculations while using the real canonical model serializer."""

        nonlocal calls
        calls += 1

        return snapshotDigest(snapshot)

    monkeypatch.setattr(ReportSnapshot, "SnapshotDigest", CountSnapshotDigest)

    assert f"<code>{expected}</code>".encode() in RenderHtml(report), (
        'HTML must display the exact canonical retained snapshot digest'
    )
    assert calls == 1, "HTML recalculated the canonical snapshot digest"


def test_HtmlReusesEvidenceFragmentsByCompleteReference(monkeypatch):
    """Share anchors while keeping distinct roles and finding links for the same artifact."""

    report = Fixture()
    reference, = report.EvidenceReferences()
    alternate = replace(reference, role="stderr")
    host, = report.state.Objects(ObjectKind.HOST)
    provenance = replace(
        host.provenance[0], source_id="native.web-check",
        evidence_references=(reference, alternate),
        execution=AdapterExecution(ExecutionState.SUCCEEDED, 0, 0.1),
    )
    endpoint = SecurityObject(
        ObjectIdentity("synthetic", ObjectKind.ENDPOINT, "http://127.0.0.1/"), {}, (provenance,),
    )
    observation = Observation(
        "native.web-response-check", endpoint.Reference(),
        {"check_id": "native.html-reflection", "matched": False}, provenance,
    )
    state, _ = report.state.Apply(objects=(endpoint,), observations=(observation,))
    finding = Finding(endpoint.Reference(), "synthetic.shared-evidence", "stored",
                      "Retained evidence with two roles", (provenance,))
    state, _ = ApplyFindings(state, (finding,))
    report = replace(report, state=state)
    evidenceId = report_formats.EvidenceId
    fragments = {item: evidenceId(item) for item in (reference, alternate)}
    calls = []

    def CountEvidenceId(item):
        """Count calculations while preserving canonical fragment generation."""

        calls.append(item)

        return evidenceId(item)

    monkeypatch.setattr(report_formats, "EvidenceId", CountEvidenceId)
    payload = RenderHtml(report)
    assert RenderHtml(report) == payload, (
        'Evidence anchors must deduplicate complete references while preserving '
        'distinct roles and labels'
    )
    rendered = payload.decode("utf-8")
    dom = Dom()
    dom.feed(rendered)
    findingsHtml = rendered.split('<section id="findings">', 1)[1].split("</section>", 1)[0]
    findings = ElementTree.fromstring(f"<section>{findingsHtml}</section>")
    evidenceHtml = rendered.split('<section id="evidence">', 1)[1].split("</section>", 1)[0]
    evidence = ElementTree.fromstring(f"<section>{evidenceHtml}</section>")
    assert [item.text for item in evidence.findall("dl/dd")] == ["2", "0", "2"], (
        "Shared references count once and different roles for the same bytes count separately"
    )
    assert len(set(fragments.values())) == 2, (
        'Evidence anchors must deduplicate complete references while preserving '
        'distinct roles and labels'
    )

    expected = ((1, alternate, 1), (2, reference, len(state.Objects(ObjectKind.FINDING))))

    for index, item, findingLinks in expected:
        fragment = fragments[item]
        assert dom.ids.count(fragment) == 1, (
            'Evidence anchors must deduplicate complete references while preserving '
            'distinct roles and labels'
        )
        assert f'<a href="#{fragment}">{item.role}</a>' in rendered, (
            'Evidence anchors must deduplicate complete references while preserving '
            'distinct roles and labels'
        )
        label = f'<a href="#{fragment}">Evidence {index}: {item.role}</a>'
        assert findingsHtml.count(label) == findingLinks, (
            "Each finding link must use the display number for its complete evidence reference"
        )
        relationshipLinks = 1 if item == reference else 0
        assert dom.links.count(f"#{fragment}") == findingLinks + 1 + relationshipLinks, (
            "All citations must target the evidence row for their exact retained role"
        )
        referring = {
            f"#{article.get('id')}" for article in findings.findall("article")
            if article.find(f'.//a[@href="#{fragment}"]') is not None
        }
        backlinks = evidence.findall(f'.//tr[@id="{fragment}"]/td/details/ul/li/a')
        backlinkTargets = {link.get("href") for link in backlinks}
        assert len(backlinks) == findingLinks and backlinkTargets == referring, (
            "Evidence backlinks must preserve full reference identity and shared findings"
        )

    assert len(calls) == 4 and all(calls.count(item) == 2 for item in fragments), (
        "Each full evidence reference must have one identity calculation per render"
    )


def test_HtmlRelationshipProvenanceLinksOnlyItsSavedEvidence():
    """Expose each stored relation's evidence without borrowing from either endpoint."""

    report = Fixture()
    relation, = report.state.relations
    provenance, = relation.provenance
    original, = provenance.evidence_references
    alternate = replace(original, role="stderr")
    unrelated = replace(original, role="metadata")
    repeated = replace(
        provenance, run_reference="run:second", evidence_references=(original, alternate),
    )
    attributed = replace(relation, provenance=(provenance, repeated))
    empty = replace(
        relation, source_reference=relation.target_reference,
        target_reference=relation.source_reference,
        provenance=(replace(provenance, evidence_references=()),),
    )
    observation = Observation(
        "synthetic.retained-note", relation.source_reference, {},
        replace(provenance, run_reference="run:observation", evidence_references=(unrelated,)),
    )
    state, _ = report.state.Apply(
        relations=(attributed, empty), observations=(observation,),
    )
    rendered = RenderHtml(replace(report, state=state)).decode("utf-8")
    relationSection = rendered.split('<section id="relations">', 1)[1].split("</section>", 1)[0]
    evidenceSection = rendered.split('<section id="evidence">', 1)[1].split("</section>", 1)[0]
    relations = ElementTree.fromstring(f"<section>{relationSection}</section>")
    evidence = ElementTree.fromstring(f"<section>{evidenceSection}</section>")
    assert "metadata" in [item.findtext("td") for item in evidence.findall(".//tbody/tr")], (
        "The endpoint's unrelated observation must remain visible as separate retained evidence"
    )
    disclosures = {
        json.loads(item.findtext("pre", ""))["source_reference"]: item
        for item in relations.findall(".//tbody/tr/td/details")
    }
    links = disclosures[relation.source_reference].findall("ul/li/a")
    retainedRoles = []

    for link in links:
        target = link.get("href", "").removeprefix("#")
        row = evidence.find(f'.//tbody/tr[@id="{target}"]')
        assert row is not None, "A relationship citation must resolve to a retained evidence row"
        role = row.findtext("td")
        assert link.text == f"{row.findtext('th')}: {role}", (
            "Relationship citations must identify the exact retained row number and role"
        )
        retainedRoles.append(role)

    assert retainedRoles == ["stderr", "stdout"], (
        "The stored relation must cite each of its roles once in evidence-table order"
    )
    emptyDisclosure = disclosures[empty.source_reference]
    assert not emptyDisclosure.findall(".//a"), "A relation without evidence must have no link"
    assert emptyDisclosure.findtext("p") == "No evidence references were retained.", (
        "A relation without evidence must say that it has no retained evidence"
    )


def test_HostileHtmlXmlControlsAndBidiRemainVisibleInertText():
    """Stored hostile strings cannot escape text contexts or poison XML/control rendering."""

    hostile = '<script src=x>alert(1)</script><img src=x onerror="alert(1)">\x01\x1b\u202e'
    report = Fixture(summary=hostile, key='build:<svg onload="alert(1)">\u202e')
    dom = Dom()
    dom.feed(RenderHtml(report).decode("utf-8"))
    displayed = "".join(dom.text)
    junit = ElementTree.fromstring(SerializeJunit(report))

    assert "script" not in dom.tags and "img" not in dom.tags and "svg" not in dom.tags, (
        "HTML payload escaped inert report text"
    )
    assert "\\u0001" in displayed and "\\u001b" in displayed and "\\u202e" in displayed, (
        "Report emitted hidden terminal or bidirectional controls"
    )
    assert "\\u0001" in junit.find("testcase/failure").attrib["message"], (
        "XML-invalid controls were emitted rather than displayed safely"
    )
    summaries = {item["normalized"]["summary"] for item in json.loads(
        SerializeJson(report),
    )["findings"]}

    assert hostile in summaries, (
        "Safe presentation changed the canonical machine-readable finding interpretation"
    )


@pytest.mark.parametrize("family,identifier,version,url", [
    ("cve", "CVE-2025-12345", "synthetic", "https://www.cve.org/CVERecord?id=CVE-2025-12345"),
    ("cwe", "CWE-89", "4.20", "https://cwe.mitre.org/data/definitions/89.html"),
    ("capec", "CAPEC-66", "3.9", "https://capec.mitre.org/data/definitions/66.html"),
    ("attack", "T1059.001", "19", "https://attack.mitre.org/techniques/T1059/001/"),
    ("atlas", "AML.T0001", "synthetic", "https://atlas.mitre.org/techniques/AML.T0001"),
    ("owasp-top10", "A03:2021", "2021", "https://top10.owasp.org/2021/A03_2021-Injection/"),
])
def test_CanonicalReferencePublisherUrlsAreFixedAndVersionMetadataIsRetained(
    family, identifier, version, url,
):
    """Canonical navigation never accepts caller URL syntax or claims historical page pinning."""

    reference = ReportReference(family, identifier, version)

    assert reference.Url() == url, "Fixed canonical publisher URL changed"
    assert reference.ToDict()["catalog_version"] == version, "Catalog version was discarded"


@pytest.mark.parametrize("fields", [
    ("javascript", "CWE-89", "1"), ("cwe", "javascript:alert(1)", "1"),
    ("cwe", "CWE-89/../../x", "1"), ("cwe", "CWE-89?token=x", "1"),
    ("cwe", "CWE-89\n", "1"), ("cwe", "CWE-89\u202e", "1"),
    ("cwe", "CWE-0", "1"), ("cwe", "CWE-89", "\ud800"),
    ("cwe", "CWE-89", "\x01"), ("cwe", "CWE-89", "x" * 129),
    ("owasp-top10", "A03:2021", "2025"), ("owasp-top10", "A11:2021", "2021"),
])
def test_InvalidReferenceUrlControlAndUnicodeMetadataFailsClosed(fields):
    """Unsupported link identities cannot become credentials, traversal, or injected hyperlinks."""

    with pytest.raises(ValueError):
        ReportReference(*fields)


def test_ReferenceBindingsRequireActualFindingOwnershipAndLinkedEvidence():
    """A citation to another object or unrelated artifact cannot pretend to support a finding."""

    report = Fixture()
    binding = report.reference_bindings[0]
    host = report.state.Objects(ObjectKind.HOST)[0].Reference()
    evidence = replace(binding.provenance.evidence_references[0], sha256="b" * 64,
                       locator="blobs/sha256/" + "b" * 64)

    for context in (
        replace(binding, finding_reference=host),
        replace(binding, provenance=replace(binding.provenance, evidence_references=(evidence,))),
    ):
        with pytest.raises(ValueError, match="finding"):
            ReportSnapshot(report.state, (context,))

    with pytest.raises(ValueError, match="unique"):
        ReportSnapshot(report.state, (binding, binding))


@pytest.mark.parametrize("mutation", [
    "empty", "untyped", "duplicate", "relation", "no-evidence", "text",
])
def test_ReferenceContextRejectsMalformedOrUnattributedClaims(mutation):
    """Generic sequences, untyped values, and absent evidence cannot bypass context ownership."""

    binding = Fixture().reference_bindings[0]
    arguments = {}

    if mutation == "empty":
        arguments["references"] = ()

    elif mutation == "untyped":
        arguments["references"] = ({},)

    elif mutation == "duplicate":
        arguments["references"] = (binding.references[0],) * 2

    elif mutation == "relation":
        arguments["finding_reference"] = "relation:" + "a" * 64

    elif mutation == "no-evidence":
        arguments["provenance"] = replace(binding.provenance, evidence_references=())

    else:
        arguments["rationale"] = "\ud800"

    with pytest.raises(ValueError):
        replace(binding, **arguments)


def test_ReportIsImmutableAndByteVerificationCannotBeSuppliedByItsConstructor():
    """The pure constructor accepts neither a verified flag nor mutable context ownership."""

    report = Fixture()
    bindings = list(report.reference_bindings)
    frozen = ReportSnapshot(report.state, bindings)
    bindings.clear()

    assert frozen.reference_bindings == report.reference_bindings, "Caller mutation changed context"

    with pytest.raises(FrozenInstanceError):
        frozen.state = ModelState("other")

    with pytest.raises(TypeError):
        ReportSnapshot(report.state, _checked_evidence=report.EvidenceReferences())


def test_ReportContextAndCanonicalModelSizeLimitsFailBeforePublishing(monkeypatch):
    """Oversized model/context inputs cannot create an unbounded report projection."""

    report = Fixture()

    with pytest.raises(ValueError):
        ReportSnapshot(None)

    with pytest.raises(ValueError):
        ReportSnapshot(report.state, "all")

    with pytest.raises(ValueError):
        ReportSnapshot(report.state, ({},))

    with pytest.raises(ValueError):
        ReportSnapshot(report.state, report.reference_bindings * 1025)

    monkeypatch.setattr(reporting, "MAX_MODEL_BYTES", 1)

    with pytest.raises(ValueError, match="byte limit"):
        ReportSnapshot(report.state)


@pytest.mark.parametrize("exporter", EXPORTERS, ids=lambda function: function.__name__)
def test_AllFormatsEnforceTheFinalOutputByteLimit(monkeypatch, exporter):
    """Every artifact encoder uses the same finite bound rather than publishing partial output."""

    report = Fixture()
    monkeypatch.setattr(report_formats, "MAX_REPORT_BYTES", 1)

    with pytest.raises(ValueError, match="byte limit"):
        exporter(report)



def test_HtmlExplainsFindingsAndRemediationWithoutOpeningTechnicalDisclosures():
    """Human interpretation, subject and next action are readable before viewing raw metadata."""

    report = Fixture()
    dom = Dom()
    dom.feed(RenderHtml(report).decode("utf-8"))
    visible = " ".join(dom.primary_text)

    for expected in (
        "Result at a glance", "Open or confirmed findings need attention",
        "Synthetic check interpretation", "Host: 127.0.0.1", "What to do next",
        "Review the synthetic fixture", "Inspect local evidence", "did not succeed",
        "Marked resolved by an operator", "successful retesting is not established",
        "Scan completeness was not assessed", "Recorded source", "synthetic",
    ):
        assert expected in visible, f"Readable explanation was omitted: {expected}"

    assert "a" * 64 not in visible and report.SnapshotDigest() not in visible, (
        "Raw evidence and snapshot digests must remain inside technical disclosures"
    )
    assert "object:" not in visible and '"schema_version"' not in visible, (
        "Canonical identifiers and JSON must not replace readable report content"
    )
    assert "failed; exit 2" in visible, "Readable outcome must retain the actual failed execution"



def test_EmptyHtmlExplainsUnknownCoverageAndDoesNotSuggestASecureTarget():
    """Empty state distinguishes missing result records from a successful vulnerability check."""

    dom = Dom()
    dom.feed(RenderHtml(ReportSnapshot(ModelState("empty"))).decode("utf-8"))
    visible = " ".join(dom.primary_text)

    assert "Zero findings do not establish that a target is secure" in visible, (
        "An empty report must not imply that any vulnerability checks passed"
    )
    assert "No execution outcomes were retained" in visible, "Missing execution must remain unknown"
    assert "opening this report does not perform one" in visible, "Export cannot imply execution"
    assert "No objects of this kind were retained" in visible, "Missing inventory must be explicit"
    assert "No evidence references were retained in this snapshot" in visible, (
        "An empty evidence section must state that the snapshot contains no references"
    )
    assert "Unique references 0 Byte-verified references 0 Unchecked references 0" in visible, (
        "An empty evidence section must show all zero totals"
    )
    assert "Bytes verified" not in visible and "Bytes unchecked" not in visible, (
        "An empty evidence section must never claim a per-reference status"
    )
    assert [region["aria-labelledby"] for region in dom.tableRegions] == [
        "evidence-table-heading", "relationships-table-heading",
    ], (
        'An empty report must retain accessible evidence and relationship tables '
        'without invented inventory'
    )



def test_HtmlInventoryShowsRetainedFieldsAndKeepsUntrustedAddressesInert():
    """Hosts, ports, services and addresses are readable records rather than inferred findings."""

    original = Fixture()
    provenance = original.state.Objects(ObjectKind.HOST)[0].provenance
    objects = (
        SecurityObject(ObjectIdentity("synthetic", ObjectKind.PORT, "127.0.0.1/tcp/8080"),
                       {"protocol": "tcp", "number": 8080, "state": "open"}, provenance),
        SecurityObject(ObjectIdentity("synthetic", ObjectKind.SERVICE, "owned-http"),
                       {"name": "http", "version": {"unparsed": "unknown"}}, provenance),
        SecurityObject(ObjectIdentity("synthetic", ObjectKind.ENDPOINT,
                       "https://untrusted.invalid/<script>inert</script>"),
                       {"method": "GET", "status": 302}, provenance),
    )
    state, _ = original.state.Apply(objects=objects)
    rendered = RenderHtml(replace(original, state=state)).decode("utf-8")
    dom = Dom()
    dom.feed(rendered)
    visible = " ".join(dom.primary_text)

    for expected in ("Hosts (1)", "Ports (1)", "Services (1)", "Web addresses (1)",
                     "8080", "tcp", "http", "GET", "302 Found", "Not recorded"):
        assert expected in visible, f"Retained inventory field was not readable: {expected}"

    assert "script" not in dom.tags, "An untrusted inventory identity must stay escaped"
    assert not any("untrusted.invalid" in link for link in dom.links), (
        "Retained endpoint addresses cannot become arbitrary clickable external URLs"
    )
    assert all(link[1:] in dom.ids for link in dom.links if link.startswith("#")), (
        "Readable inventory lost a canonical object anchor"
    )
    labels = [region["aria-labelledby"] for region in dom.tableRegions]
    assert labels == [
        "operations-table-heading", "model-host-table-heading", "model-port-table-heading",
        "model-service-table-heading", "model-endpoint-table-heading",
        "finding-matrix-heading", "findings-severity-table-heading", "evidence-table-heading",
        "relationships-table-heading",
    ], (
        'Inventory must preserve saved identities and values in accessible canonical '
        'rows without active addresses'
    )
    assert dom.tableLabels == labels, (
        'Inventory must preserve saved identities and values in accessible canonical '
        'rows without active addresses'
    )
    assert set(labels) <= dom.headingIds, (
        'Inventory must preserve saved identities and values in accessible canonical '
        'rows without active addresses'
    )

    expected = {
        ObjectKind.HOST: (("Address", "Reported state"), ("Not recorded", "reported")),
        ObjectKind.PORT: (("Protocol", "Number", "Reported state"), ("tcp", "8080", "open")),
        ObjectKind.SERVICE: (("Name", "Version"), ("http", "Not recorded")),
        ObjectKind.ENDPOINT: (("Method", "HTTP status"), ("GET", "302 Found")),
    }

    for kind, (columns, values) in expected.items():
        tableHtml = rendered.split(f'aria-labelledby="model-{kind.value}-table-heading">', 1)[1]
        table = ElementTree.fromstring(tableHtml.split("</table>", 1)[0] + "</table>")
        columnHeaders = table.findall("thead/tr/*")
        assert [(cell.tag, cell.get("scope"), cell.text) for cell in columnHeaders] == [
            ("th", "col", column) for column in ("Saved identity", *columns, "Findings", "Details")
        ], (
            'Inventory must preserve saved identities and values in accessible canonical '
            'rows without active addresses'
        )
        entity, = state.Objects(kind)
        row, = table.findall("tbody/tr")
        identity, *cells = row
        assert row.get("id") == f"object-{entity.Reference()[7:]}", (
            'Inventory must preserve saved identities and values in accessible canonical '
            'rows without active addresses'
        )
        assert (identity.tag, identity.get("scope"), identity.text) == (
            "th", "row", entity.identity.key,
        ), (
            'Inventory must preserve saved identities and values in accessible canonical '
            'rows without active addresses'
        )
        assert [cell.tag for cell in cells] == ["td"] * (len(values) + 2), (
            'Inventory must preserve saved identities and values in accessible canonical '
            'rows without active addresses'
        )
        assert [cell.text for cell in cells[:-2]] == list(values), (
            'Inventory must preserve saved identities and values in accessible canonical '
            'rows without active addresses'
        )


def test_HtmlPortsOrderRetainedIntegersWithCanonicalTies():
    """Order saved integer ports while preserving retained display values and links."""

    report = Fixture()
    host, = report.state.Objects(ObjectKind.HOST)
    ports = tuple(SecurityObject(
        ObjectIdentity("synthetic", ObjectKind.PORT, f"127.0.0.1/{key}"),
        attributes, host.provenance,
    ) for key, attributes in (
        ("tcp/8080", {"protocol": "tcp", "number": 8080}),
        ("tcp/80", {"protocol": "tcp", "number": 80}),
        ("udp/443", {"protocol": "udp", "number": 443}),
        ("tcp/443", {"protocol": "tcp", "number": 443}),
        ("tcp/53", {"protocol": "tcp", "number": "53"}),
        ("tcp/21", {"protocol": "tcp"}),
        ("tcp/7", {"protocol": "tcp", "number": True}),
    ))
    state, _ = report.state.Apply(objects=ports)
    finding = Finding(ports[2].Reference(), "synthetic.port-order", "saved", "Port finding",
                      host.provenance)
    state, _ = ApplyFindings(state, (finding,))
    rendered = RenderHtml(replace(report, state=state)).decode("utf-8")
    modelHtml = rendered.split('<section id="model">', 1)[1].split("</section>", 1)[0]
    model = ElementTree.fromstring(f"<section>{modelHtml}</section>")
    table, = model.findall('.//table[@aria-labelledby="model-port-table-heading"]')
    numberHeader, = table.findall('thead/tr/th[@aria-sort="ascending"]')
    assert numberHeader.text == "Number", (
        'Port ordering must preserve exact saved values, stable ties and canonical '
        'finding links'
    )
    canonical = state.Objects(ObjectKind.PORT)
    ties = [entity for entity in canonical if entity.attributes.get("number") == 443]
    other = [entity for entity in canonical if type(entity.attributes.get("number")) is not int]
    expected = [ports[1], *ties, ports[0], *other]
    portRows = table.findall("tbody/tr")
    assert [(row.get("id"), row.findtext("th")) for row in portRows] == [
        (f"object-{entity.Reference()[7:]}", entity.identity.key) for entity in expected
    ], (
        'Port ordering must preserve exact saved values, stable ties and canonical '
        'finding links'
    )
    assert [row.findall("td")[1].text for row in portRows] == [
        "80", "443", "443", "8080",
        *(str(entity.attributes.get("number", "Not recorded")) for entity in other),
    ], (
        'Port ordering must preserve exact saved values, stable ties and canonical '
        'finding links'
    )
    ownerRow, = table.findall(f'.//tr[@id="object-{ports[2].Reference()[7:]}"]')
    findingLink, = ownerRow.findall("td/ul/li/a")
    fragment = f"finding-{finding.ToObject(state.workspace_id).Reference()[7:]}"
    assert findingLink.get("href") == f"#{fragment}", (
        'Port ordering must preserve exact saved values, stable ties and canonical '
        'finding links'
    )
    assert f'id="{fragment}"' in rendered, (
        'Port ordering must preserve exact saved values, stable ties and canonical '
        'finding links'
    )


def test_HtmlAssetPagesPreserveSortedRowsAndLinkedTargets():
    """Page a native inventory table while preserving late targets and asset filters."""

    report = Fixture()
    host, = report.state.Objects(ObjectKind.HOST)
    ports = tuple(SecurityObject(
        ObjectIdentity("synthetic", ObjectKind.PORT, f"127.0.0.1/tcp/{number}"),
        {"protocol": "tcp", "number": number}, host.provenance,
    ) for number in range(50, 0, -1))
    state, _ = report.state.Apply(objects=ports)
    atLimit = RenderHtml(replace(report, state=state))
    assert b"asset-page-links" not in atLimit, (
        'Inventory pagination must retain bounded ordered rows, focusable targets and '
        'exact finding links'
    )
    assert b"asset-table-page" not in atLimit, (
        'Inventory pagination must retain bounded ordered rows, focusable targets and '
        'exact finding links'
    )

    latePort = SecurityObject(
        ObjectIdentity("synthetic", ObjectKind.PORT, "127.0.0.1/tcp/unknown"),
        {"protocol": "tcp"}, host.provenance,
    )
    state, _ = state.Apply(objects=(latePort,))
    finding = Finding(latePort.Reference(), "synthetic.asset-page", "saved",
                      "Finding on late port", host.provenance)
    state, _ = ApplyFindings(state, (finding,))
    rendered = RenderHtml(replace(report, state=state)).decode("utf-8")
    modelHtml = rendered.split('<section id="model">', 1)[1].split("</section>", 1)[0]
    model = ElementTree.fromstring(f"<section>{modelHtml}</section>")
    links, = model.findall('nav[@class="asset-page-links"]')
    table, = model.findall('.//table[@aria-labelledby="model-port-table-heading"]')
    pages = table.findall("tbody")
    assert links.get("hidden") == "hidden", (
        'Inventory pagination must retain bounded ordered rows, focusable targets and '
        'exact finding links'
    )
    assert [len(page.findall("tr")) for page in pages] == [50, 1], (
        'Inventory pagination must retain bounded ordered rows, focusable targets and '
        'exact finding links'
    )
    assert [(link.get("href"), link.text) for link in links.findall("a")] == [
        ("#model-port-table-rows-1", "Rows 1–50"), ("#model-port-table-rows-51", "Row 51"),
    ], (
        'Inventory pagination must retain bounded ordered rows, focusable targets and '
        'exact finding links'
    )
    for page, link in zip(pages, links.findall("a"), strict=True):
        assert (page.get("id"), page.get("tabindex"), page.get("aria-label")) == (
            link.attrib["href"][1:], "-1", link.text,
        ), (
            'Inventory pagination must retain bounded ordered rows, focusable targets and '
            'exact finding links'
        )

    assert table.findtext('thead/tr/th[@aria-sort="ascending"]') == "Number", (
        'Inventory pagination must retain bounded ordered rows, focusable targets and '
        'exact finding links'
    )
    orderedRows = pages[0].findall("tr")
    assert [row.findall("td")[1].text for row in orderedRows] == [
        str(number) for number in range(1, 51)
    ], (
        'Inventory pagination must retain bounded ordered rows, focusable targets and '
        'exact finding links'
    )
    assert {row.get("data-asset-findings") for row in orderedRows} == {"none"}, (
        'Inventory pagination must retain bounded ordered rows, focusable targets and '
        'exact finding links'
    )
    lateRow, = pages[1].findall("tr")
    objectId = f"object-{latePort.Reference()[7:]}"
    assert (lateRow.get("id"), lateRow.get("tabindex"),
            lateRow.get("data-asset-findings"), lateRow.findall("td")[1].text) == (
        objectId, "-1", "present", "Not recorded",
    ), (
        'Inventory pagination must retain bounded ordered rows, focusable targets and '
        'exact finding links'
    )

    findingId = f"finding-{finding.ToObject(state.workspace_id).Reference()[7:]}"
    assert lateRow.find("td/ul/li/a").get("href") == f"#{findingId}", (
        'Inventory pagination must retain bounded ordered rows, focusable targets and '
        'exact finding links'
    )
    findingsHtml = rendered.split('<section id="findings">', 1)[1].split("</section>", 1)[0]
    findings = ElementTree.fromstring(f"<section>{findingsHtml}</section>")
    card, = findings.findall(f'article[@id="{findingId}"]')
    assert card.find("p/a").get("href") == f"#{objectId}", (
        'Inventory pagination must retain bounded ordered rows, focusable targets and '
        'exact finding links'
    )

    screen = "#model:not(:has(> .asset-findings-selection:target))"
    target = "> .asset-table-page:target, > .asset-table-page > tr:target"
    chosen = f"{screen} table:has({target})"
    expect = (
        f"@media screen {{\n@supports selector({chosen}) {{\n"
        f"{screen} .asset-page-links[hidden] {{display:flex}}\n"
        f"{screen} table:not(:has({target})) > .asset-table-page ~ .asset-table-page "
        "{display:none}\n"
        f"{chosen} > .asset-table-page:not(:target):not(:has(> tr:target)) {{display:none}}\n"
    )
    style = rendered.split("<style>", 1)[1].split("</style>", 1)[0]
    assert ".asset-page-links[hidden] {display:none}\n" + expect in style, (
        'Inventory pagination must retain bounded ordered rows, focusable targets and '
        'exact finding links'
    )
    assert style.count(".asset-page-links[hidden]") == 2, (
        'Inventory pagination must retain bounded ordered rows, focusable targets and '
        'exact finding links'
    )


def test_HtmlWebAddressesOrderSavedHttpStatuses():
    """Bring recorded HTTP errors together while preserving unknowns and finding links."""

    report = Fixture()
    host, = report.state.Objects(ObjectKind.HOST)
    endpoints = tuple(SecurityObject(
        ObjectIdentity("synthetic", ObjectKind.ENDPOINT, f"https://synthetic.invalid/{path}"),
        attributes, host.provenance,
    ) for path, attributes in (
        ("ok", {"status": 200}),
        ("client-error", {"status": 404}),
        ("server-error-a", {"status": 503}),
        ("server-error-b", {"status": 503}),
        ("text-status", {"status": "502"}),
        ("missing-status", {}),
        ("boolean-status", {"status": False}),
    ))
    state, _ = report.state.Apply(objects=endpoints)
    finding = Finding(endpoints[2].Reference(), "synthetic.endpoint-order", "saved",
                      "Endpoint finding", host.provenance)
    state, _ = ApplyFindings(state, (finding,))
    rendered = RenderHtml(replace(report, state=state)).decode("utf-8")
    modelHtml = rendered.split('<section id="model">', 1)[1].split("</section>", 1)[0]
    model = ElementTree.fromstring(f"<section>{modelHtml}</section>")
    table, = model.findall('.//table[@aria-labelledby="model-endpoint-table-heading"]')
    statusHeader, = table.findall('thead/tr/th[@aria-sort="descending"]')
    assert statusHeader.text == "HTTP status", (
        'HTTP status ordering must preserve saved errors, unknown values and '
        'canonical finding links'
    )
    canonical = state.Objects(ObjectKind.ENDPOINT)
    ties = [entity for entity in canonical if entity.attributes.get("status") == 503]
    other = [entity for entity in canonical if type(entity.attributes.get("status")) is not int]
    expected = [*ties, endpoints[1], endpoints[0], *other]
    endpointRows = table.findall("tbody/tr")
    assert [(row.get("id"), row.findtext("th")) for row in endpointRows] == [
        (f"object-{entity.Reference()[7:]}", entity.identity.key) for entity in expected
    ], (
        'HTTP status ordering must preserve saved errors, unknown values and '
        'canonical finding links'
    )
    assert [row.findall("td")[1].text for row in endpointRows] == [
        "503 Service Unavailable", "503 Service Unavailable", "404 Not Found", "200 OK",
        *(str(entity.attributes.get("status", "Not recorded")) for entity in other),
    ], (
        'HTTP status ordering must preserve saved errors, unknown values and '
        'canonical finding links'
    )
    ownerRow, = table.findall(f'.//tr[@id="object-{endpoints[2].Reference()[7:]}"]')
    findingLink, = ownerRow.findall("td/ul/li/a")
    fragment = f"finding-{finding.ToObject(state.workspace_id).Reference()[7:]}"
    assert findingLink.get("href") == f"#{fragment}", (
        'HTTP status ordering must preserve saved errors, unknown values and '
        'canonical finding links'
    )
    assert f'id="{fragment}"' in rendered, (
        'HTTP status ordering must preserve saved errors, unknown values and '
        'canonical finding links'
    )


def test_HtmlAssetTypesJumpToPopulatedInventoryGroups():
    """Give each populated inventory group a counted, keyboard-focusable fragment target."""

    report = Fixture()
    host, = report.state.Objects(ObjectKind.HOST)
    endpoints = tuple(SecurityObject(
        ObjectIdentity("synthetic", ObjectKind.ENDPOINT, address), {}, host.provenance,
    ) for address in ("https://first.invalid/", "https://second.invalid/"))
    state, _ = report.state.Apply(objects=endpoints)
    rendered = RenderHtml(replace(report, state=state)).decode("utf-8")
    inventoryHtml = rendered.split('<section id="model">', 1)[1].split("</section>", 1)[0]
    inventory = ElementTree.fromstring(f"<section>{inventoryHtml}</section>")
    groups = (
        ("model-host-table-heading", "Hosts (1)"),
        ("model-endpoint-table-heading", "Web addresses (2)"),
        ("model-other-objects-heading", "Other retained objects (1)"),
    )
    navigation, = inventory.findall('nav[@aria-label="Asset types"]')

    assert [(link.get("href"), link.text) for link in navigation.findall("a")] == [
        (f"#{headingId}", label) for headingId, label in groups
    ], (
        'Asset navigation must expose only populated groups and retain focusable '
        'canonical headings'
    )

    for headingId, label in groups:
        heading, = inventory.findall(f'h3[@id="{headingId}"]')
        assert (heading.get("tabindex"), heading.text) == ("-1", label), (
            'Asset navigation must expose only populated groups and retain focusable '
            'canonical headings'
        )

    assert inventory.findtext('h3[@id="model-port-table-heading"]') == "Ports (0)", (
        'Asset navigation must expose only populated groups and retain focusable '
        'canonical headings'
    )
    assert inventory.findtext('h3[@id="model-service-table-heading"]') == "Services (0)", (
        'Asset navigation must expose only populated groups and retain focusable '
        'canonical headings'
    )
    assert b'aria-label="Asset types"' not in RenderHtml(ReportSnapshot(ModelState("empty"))), (
        'Asset navigation must expose only populated groups and retain focusable '
        'canonical headings'
    )


def test_HtmlAssetFindingsUseExactSavedSubjects():
    """Links and filtering use exact saved subjects across shared labels and relations."""

    summary = "Saved interpretation <script>inert</script>"
    report = Fixture(summary=summary)
    host, = report.state.Objects(ObjectKind.HOST)
    asset, = report.state.Objects(ObjectKind.ASSET)
    address = "https://inventory.invalid/"
    endpoint = SecurityObject(
        ObjectIdentity("synthetic", ObjectKind.ENDPOINT, address), {}, host.provenance,
    )
    service = SecurityObject(
        ObjectIdentity("synthetic", ObjectKind.SERVICE, address), {}, host.provenance,
    )
    otherEndpoint = SecurityObject(
        ObjectIdentity("synthetic", ObjectKind.ENDPOINT, address + "other"), {}, host.provenance,
    )
    relation = Relation(
        RelationKind.RELATED_TO, service.Reference(), endpoint.Reference(),
        provenance=host.provenance,
    )
    state, _ = report.state.Apply(objects=(endpoint, service, otherEndpoint), relations=(relation,))
    state, _ = ApplyFindings(state, tuple(
        Finding(subject.Reference(), "synthetic.test-check", "tcp/443", summary, host.provenance)
        for subject in (endpoint, asset)
    ))
    rendered = RenderHtml(replace(report, state=state)).decode("utf-8")
    inventoryHtml = rendered.split('<section id="model">', 1)[1].split("</section>", 1)[0]
    findingsHtml = rendered.split('<section id="findings">', 1)[1].split("</section>", 1)[0]
    inventory = ElementTree.fromstring(f"<section>{inventoryHtml}</section>")
    findings = ElementTree.fromstring(f"<section>{findingsHtml}</section>")
    cards = {f"#{card.get('id')}": card for card in findings.findall("article")}
    entities = state.Objects(ObjectKind.FINDING)

    assert len(cards) == len(entities), (
        'Asset finding filters must use exact retained subjects without inferred '
        'matches or injected markup'
    )
    assert inventory.find(".//script") is None, (
        'Asset finding filters must use exact retained subjects without inferred '
        'matches or injected markup'
    )
    filters, = inventory.findall('nav[@aria-labelledby="asset-findings-filter-label"]')
    assert filters.get("hidden") == "hidden", (
        'Asset finding filters must use exact retained subjects without inferred '
        'matches or injected markup'
    )
    assert [(link.get("href"), link.text) for link in filters.findall("a")] == [
        ("#model", "All (5)"), ("#assets-with-findings", "With findings (3)"),
        ("#assets-without-findings", "Without findings (2)"),
    ], (
        'Asset finding filters must use exact retained subjects without inferred '
        'matches or injected markup'
    )
    withFindings, = inventory.findall('p[@id="assets-with-findings"]')
    withoutFindings, = inventory.findall('p[@id="assets-without-findings"]')
    assert (withFindings.get("hidden"), withFindings.get("tabindex")) == ("hidden", "-1"), (
        'Asset finding filters must use exact retained subjects without inferred '
        'matches or injected markup'
    )
    assert (withoutFindings.get("hidden"), withoutFindings.get("tabindex")) == ("hidden", "-1"), (
        'Asset finding filters must use exact retained subjects without inferred '
        'matches or injected markup'
    )
    assert withoutFindings.text == (
        "Showing 2 of 5 objects without retained findings for manual review. "
        "Security and check coverage remain unassessed. Group counts describe the full snapshot."
    ), (
        'Asset finding filters must use exact retained subjects without inferred '
        'matches or injected markup'
    )
    withSelector = (
        "#model:has(> #assets-with-findings:target) [data-asset-findings]"
        ':not([data-asset-findings="present"])'
    )
    withoutSelector = (
        "#model:has(> #assets-without-findings:target) [data-asset-findings]"
        ':not([data-asset-findings="none"])'
    )
    guard = (
        f"@media screen {{\n@supports selector({withSelector})\n"
        f"    and selector({withoutSelector}) {{\n"
    )
    defaults, guardStart, conditional = rendered.partition(guard)
    assert guardStart, (
        'Asset finding filters must use exact retained subjects without inferred '
        'matches or injected markup'
    )
    assert ".asset-findings-filter[hidden],.asset-findings-selection[hidden] {display:none}" in (
        defaults
    ), (
        'Asset finding filters must use exact retained subjects without inferred '
        'matches or injected markup'
    )
    screenRules = conditional.split("\n}\n}\n", 1)[0]
    assert f"{withSelector} {{display:none}}" in screenRules, (
        'Asset finding filters must use exact retained subjects without inferred '
        'matches or injected markup'
    )
    assert f"{withoutSelector} {{display:none}}" in screenRules, (
        'Asset finding filters must use exact retained subjects without inferred '
        'matches or injected markup'
    )

    for subject in (host, endpoint, asset):
        reference = subject.Reference()
        objectId = f"object-{reference[7:]}"
        entry, = (inventory.findall(f'.//tr[@id="{objectId}"]')
                  + inventory.findall(f'.//details[@id="{objectId}"]/..'))
        assert entry.get("data-asset-findings") == "present", (
            'Asset finding filters must use exact retained subjects without inferred '
            'matches or injected markup'
        )
        expected = [
            (
                f"#finding-{entity.Reference()[7:]}",
                f"{summary} · {entity.attributes['status']} · {entity.attributes['location_key']}",
            )
            for entity in entities if entity.attributes["subject_reference"] == reference
        ]
        links = inventory.findall(f'.//tr[@id="{objectId}"]/td/ul/li/a')
        links += inventory.findall(f'.//details[@id="{objectId}"]/../ul/li/a')
        assert [(link.get("href"), link.text) for link in links] == expected, (
            'Asset finding filters must use exact retained subjects without inferred '
            'matches or injected markup'
        )

        for fragment, _ in expected:
            card = cards[fragment]
            assert card.get("tabindex") == "-1", (
                'Asset finding filters must use exact retained subjects without inferred '
                'matches or injected markup'
            )
            assert card.findtext("h4") == summary, (
                'Asset finding filters must use exact retained subjects without inferred '
                'matches or injected markup'
            )
            assert card.find("p/a").get("href") == f"#{objectId}", (
                'Asset finding filters must use exact retained subjects without inferred '
                'matches or injected markup'
            )

    serviceRow = inventory.find(f'.//tr[@id="object-{service.Reference()[7:]}"]')
    assert serviceRow is not None, (
        'Asset finding filters must use exact retained subjects without inferred '
        'matches or injected markup'
    )
    assert serviceRow.get("data-asset-findings") == "none", (
        'Asset finding filters must use exact retained subjects without inferred '
        'matches or injected markup'
    )
    assert serviceRow.findall("td")[-2].text == "None retained", (
        'Asset finding filters must use exact retained subjects without inferred '
        'matches or injected markup'
    )
    assert serviceRow.findall(".//a") == [], (
        'Asset finding filters must use exact retained subjects without inferred '
        'matches or injected markup'
    )
    assert inventory.find('h3[@id="model-service-table-heading"]').get("data-asset-findings") == (
        "none"
    ), (
        'Asset finding filters must use exact retained subjects without inferred '
        'matches or injected markup'
    )
    assert inventory.find('div[@aria-labelledby="model-service-table-heading"]').get(
        "data-asset-findings"
    ) == "none", (
        'Asset finding filters must use exact retained subjects without inferred '
        'matches or injected markup'
    )
    assert inventory.find(f'.//tr[@id="object-{otherEndpoint.Reference()[7:]}"]').get(
        "data-asset-findings"
    ) == "none", (
        'Asset finding filters must use exact retained subjects without inferred '
        'matches or injected markup'
    )
    endpointHeading, = inventory.findall('h3[@id="model-endpoint-table-heading"]')
    assert endpointHeading.get("data-asset-findings") is None, (
        'Asset finding filters must use exact retained subjects without inferred '
        'matches or injected markup'
    )
    assert inventory.find('div[@aria-labelledby="model-endpoint-table-heading"]').get(
        "data-asset-findings"
    ) is None, (
        'Asset finding filters must use exact retained subjects without inferred '
        'matches or injected markup'
    )


def test_RetainedReportRowsIndexEveryObservationOnceAndPreserveItsOwner(monkeypatch):
    """Keep canonical order, missing asset fields and distinct finding evidence attribution."""

    state = Fixture().state
    asset = state.Objects(ObjectKind.ASSET)[0]
    entities = state.Objects(ObjectKind.FINDING)
    directProvenance = next(record for record in entities[0].provenance
                            if record.evidence_references)
    directEvidence = directProvenance.evidence_references[0]
    secondEntity = entities[1]
    secondEvidence = replace(directEvidence, role="second-finding")
    secondProvenance = replace(directProvenance, evidence_references=(secondEvidence,))
    secondWithEvidence = replace(secondEntity, provenance=(secondProvenance,))
    state = replace(state, objects=tuple(
        secondWithEvidence if entity == secondEntity else entity for entity in state.objects
    ))
    entities = state.Objects(ObjectKind.FINDING)
    sourceEvidence = replace(directEvidence, role="source-assertion")
    attribution = replace(directProvenance, evidence_references=(sourceEvidence,))
    source = Observation("finding-intelligence", entities[0].Reference(), {
        "source_assertions": [
            {"association_state": "candidate", "record": {"feed": IntelligenceFeed.CVE.value,
                "data": {"cvss": [{"base_score": None}]}}},
            {"association_state": "candidate", "record": {"feed": IntelligenceFeed.EPSS.value,
                "data": {"probability": 0.12}}},
        ],
    }, attribution)
    assetObservation = Observation("asset-inventory", asset.Reference(), {}, attribution)
    state, _ = state.Apply(observations=(source, assetObservation))
    expected = {
        entity.Reference(): tuple(item for item in state.observations
                                  if item.subject_reference == entity.Reference())
        for entity in entities
    }
    subjectReads = 0
    original = Observation.__getattribute__

    def CountSubjectReads(observation, fieldName):
        """Count only canonical subject lookups during the row projection."""

        nonlocal subjectReads

        if fieldName == "subject_reference":
            subjectReads += 1

        return original(observation, fieldName)

    with monkeypatch.context() as counting:
        counting.setattr(Observation, "__getattribute__", CountSubjectReads)
        rows = reporting.ProjectRetainedReportRows(state)

    assert subjectReads == len(state.observations), "Projection rescanned observation history"
    assert tuple(rows.objects.values()) == state.objects, "Canonical object order changed"
    assert rows.assetsByKind[ObjectKind.ASSET] == ((asset.Reference(), asset),), (
        "Asset projection changed canonical identity, provenance or missing fields"
    )
    assert tuple(row.entity for row in rows.findings) == entities, "Finding order changed"
    assert {row.reference: row.observations for row in rows.findings} == expected, (
        "Finding history lost its canonical order or acquired observations from another object"
    )
    assert rows.findings[0].evidence == (directEvidence,), "Direct evidence linkage changed"
    assert rows.findings[1].evidence == (secondEvidence,), "Evidence crossed finding boundaries"
    retainedSource = next(item for item in rows.findings[0].observations
                          if item.kind == "finding-intelligence")
    assert retainedSource.attributes == source.attributes, "Candidate source assertion changed"
    assert retainedSource.provenance.evidence_references == (sourceEvidence,), (
        "Source evidence was blended with direct finding evidence"
    )



def test_HtmlNativeResponseRowsRequireAttributedEvidenceAndAnExactObservation():
    """Keep failed or ambiguous native response records in technical history only."""

    report = Fixture()
    host = report.state.Objects(ObjectKind.HOST)[0]
    attributed = replace(host.provenance[0], source_id="native.web-check",
                         execution=AdapterExecution(ExecutionState.SUCCEEDED, 0, 0.1))
    endpoint = SecurityObject(ObjectIdentity("synthetic", ObjectKind.ENDPOINT,
                                             "http://127.0.0.1/<script>inert</script>"), {},
                              (attributed,))
    lexical = {"check_id": "native.html-reflection", "matched": False}
    records = (
        Observation("native.web-response-check", endpoint.Reference(), lexical, attributed),
        Observation("native.web-response-check", endpoint.Reference(),
                    {"check_id": "native.html-reflection", "matched": 1}, attributed),
        Observation("native.web-response-check", endpoint.Reference(),
                    {"check_id": "native.sql-boolean-sample"}, attributed),
        Observation("native.web-response-check", host.Reference(), lexical, attributed),
        Observation("native.web-response-check", endpoint.Reference(), lexical, host.provenance[0]),
        Observation("native.web-response-check", endpoint.Reference(), lexical,
                    replace(attributed, evidence_references=())),
        Observation("native.web-response-check", endpoint.Reference(), lexical,
                    replace(attributed, execution=host.provenance[0].execution)),
    )
    state, _ = report.state.Apply(objects=(endpoint,), observations=records)
    dom = Dom()
    dom.feed(RenderHtml(replace(report, state=state)).decode("utf-8"))
    visible = " ".join(dom.primary_text)

    assert visible.count("Lexical marker not observed") == 1, (
        "Only the exact native negative observation belongs in the readable rows."
    )
    assert "Response captured; assessment pending" not in visible, (
        "An absent match field must not be displayed as a SQL sample."
    )
    assert "script" not in dom.tags and all(
        link[1:] in dom.ids for link in dom.links if link.startswith("#")
    ), "Native response subject labels must stay inert and all evidence links must resolve."
    assert any(region.get("aria-labelledby") == "native-response-table-heading"
               and region.get("tabindex") == "0" for region in dom.tableRegions), (
        'Native response rows must share their visible heading with an accessible '
        'canonical table region'
    )
    assert "native-response-table-heading" in dom.headingIds, (
        'Native response rows must share their visible heading with an accessible '
        'canonical table region'
    )
    assert dom.tableLabels == [region["aria-labelledby"] for region in dom.tableRegions], (
        'Native response rows must share their visible heading with an accessible '
        'canonical table region'
    )


def IntelReport(assertions, *, unmatched=None):
    """Attach explicit synthetic retained assertion metadata to one existing finding."""

    report = Fixture()
    entity = report.state.Objects(ObjectKind.FINDING)[0]
    observation = Observation("finding-intelligence", entity.Reference(), {
        "source_assertions": assertions, "unmatched_identifiers": unmatched or [],
    }, entity.provenance[0])
    state, _ = report.state.Apply(observations=(observation,))

    return replace(report, state=state)



def test_HtmlIntelExplainsDistinctSourceMeaningsWithoutChangingFindingState():
    """Readable source meanings keep provenance and unknown target applicability separate."""

    assertions = []

    for feed, data in (
        (IntelligenceFeed.CVE.value, {
            "state": "PUBLISHED", "description": "Synthetic affected product description",
            "cvss": [{"version": "3.1", "base_score": 9.8, "assessor": "CNA"}],
        }),
        (IntelligenceFeed.KEV.value, {
            "name": "Synthetic vulnerability", "required_action": "Apply vendor guidance",
        }),
        (IntelligenceFeed.EPSS.value, {"probability": 0.12, "percentile": 0.91}),
        (IntelligenceFeed.CWE.value, {"name": "Synthetic weakness", "status": "Draft"}),
    ):
        assertions.append({
            "record": {"feed": feed, "identifier": "CVE-2025-12345", "catalog_version": "v1",
                       "effective_at": "2026-10-13T00:00:00Z", "data": data},
            "source": {"publisher": "Synthetic publisher", "origin": "synthetic"},
            "association_state": "candidate",
            "stale": feed == IntelligenceFeed.EPSS.value,
        })

    report = IntelReport(assertions, unmatched=["CVE-2025-99999"])
    before = SerializeJson(report)
    dom = Dom()
    dom.feed(RenderHtml(report).decode("utf-8"))
    visible = " ".join(dom.primary_text)

    for expected in (
        "CVE-2025-99999", "Synthetic affected product description", "9.8/10", "CNA",
        "Source required action", "Apply vendor guidance", "known exploitation",
        "not a probability of compromise for this target", "0.12", "0.91", "Synthetic weakness",
        "Target applicability: not determined", "candidate", "stale", "Synthetic publisher",
        "Source origin: synthetic", "FuzzyRoutines",
    ):
        assert expected in visible, f"Human intelligence explanation lost a source fact: {expected}"

    assert SerializeJson(report) == before, "Human interpretation must not mutate the report model"
    assert "does not prove that this target is affected" in visible, (
        "A source association cannot manufacture a target applicability decision"
    )



@pytest.mark.parametrize("assertions,expected", [
    (None, "Readable source details are unavailable"),
    ([None], "Unsupported assertion structure"),
    ([{"record": {"data": None}}], "Readable assertion fields were not retained"),
    ([{"record": {"data": {}, "feed": "unsupported"}}], "Association: Unknown"),
    ([{"record": {"data": {"cvss": [None]}, "feed": IntelligenceFeed.CVE.value}}],
     "Source state: Unknown"),
])
def test_HtmlIntelPreservesUnsupportedOrMissingAssertionFieldsAsUnknown(assertions, expected):
    """An arbitrary observation cannot create trusted facts or crash the readable rendering."""

    dom = Dom()
    dom.feed(RenderHtml(IntelReport(assertions)).decode("utf-8"))
    visible = " ".join(dom.primary_text)

    assert expected in visible, "Missing or unsupported fields need an explicit explanation"
    assert "Target applicability: affected" not in visible, (
        "Malformed or missing intelligence data cannot become a target verdict"
    )


@pytest.mark.parametrize("value,label", [(0.0, "Very low"), (5.0, "Medium"), (10.0, "Very high"),
                                        (None, "Unknown"), (True, "Unknown"), (-1, "Unknown")])
def test_HtmlScaleUsesExplicitCvssInputsAndKeepsMissingScoresUnknown(value, label):
    """The actual consumer renders five library memberships without manufacturing a source score."""

    dom = Dom()
    dom.feed(report_formats.SeverityScale(value))
    visible = " ".join(dom.primary_text)

    assert label in visible, "CVSS input must retain its expected UFS linguistic level"
    assert "Membership grades are not probabilities" in visible, (
        "The HTML must explain the scientific meaning of the displayed membership grades"
    )
    assert "conventional CVSS severity labels have a separate definition" in visible, (
        "The pilot UFS scale must remain distinct from the CVSS source classification"
    )
    assert dom.tags.count("meter") == (0 if label == "Unknown" else 5), (
        "Missing or invalid source scores cannot become numeric zero memberships"
    )
    assert [term for field, term in dom.attributes if field == "data-ufs-level"] == [
        "Min", "Low", "Med", "High", "Max",
    ], "Each membership must use its actual FuzzyRoutines term for color."
    assert "fuzzyroutines" in " ".join(dom.text) and "scale_profile" in " ".join(dom.text), (
        "Saved HTML must retain library, scale and full rule metadata for offline reproduction"
    )



@pytest.mark.parametrize("status,expected", [(200, "200 OK"), (204, "204 No Content"),
                                           (599, "599"), (None, "Not recorded")])
def test_HtmlHttpStatusesKeepExactCodeAndExplainKnownResponseMeaning(status, expected):
    """Readable response labels explain known HTTP codes without recategorizing unknown status."""

    provenance = Fixture().state.Objects(ObjectKind.HOST)[0].provenance
    entity = SecurityObject(ObjectIdentity("synthetic", ObjectKind.ENDPOINT, "owned-address"),
                            {"status": status}, provenance)

    assert report_formats.AttributeText(entity, "status") == expected, (
        "HTTP presentation must retain the source code and a standard phrase only when known"
    )
