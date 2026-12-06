import contextlib
import hashlib
import io
import json
import logging
import sys
import tempfile
import traceback
from pathlib import Path

events = []
def audit(event, args):
    if event.startswith("socket."):
        events.append(event)
        raise AssertionError("Unexpected socket event")
sys.addaudithook(audit)

from fuzzy1337 import graphql_import
from fuzzy1337.cli import Main

assert "site-packages" in str(graphql_import.__file__)
source = Path("tests/contract/fixtures/graphql_introspection.owned.json").read_bytes()
marker = "fixture-canary-offline-only"
source = source.replace(b"synthetic-private-default", marker.encode())
assert marker.encode() in source
endpoint = "https://example.test/graphql"
imported = graphql_import.ImportGraphQl(source, workspace_id="owned", endpoint_url=endpoint)
assert len(imported.operations) == 5
assert marker not in json.dumps(imported.ToDict())

failures = {}
for name, url, expected in [
    ("userinfo", f"https://operator:{marker}@example.test/graphql", "without credentials"),
    ("malformed authority", f"https://operator:{marker}@example.test\N{FULLWIDTH COLON}443/graphql", "URL authority is invalid"),
    ("invalid port", "https://example.test:invalid-port/graphql", "URL authority is invalid"),
    ("unexpected query", f"{endpoint}?access_token={marker}", "without query"),
]:
    try:
        graphql_import.ImportGraphQl(source, workspace_id="owned", endpoint_url=url)
    except ValueError as error:
        stream = io.StringIO()
        logger = logging.Logger("acceptance")
        logger.addHandler(logging.StreamHandler(stream))
        logger.exception("Import rejected")
        message = str(error)
        transcript = "".join(traceback.format_exception(error))
        assert expected in message and marker not in transcript and marker not in stream.getvalue()
        assert error.__context__ is None and error.__cause__ is None
        failures[name] = {"type": type(error).__name__, "traceback_contains_marker": marker in transcript, "log_contains_marker": marker in stream.getvalue()}
    else:
        raise AssertionError("Invalid endpoint was accepted")

def invoke(*arguments):
    output = io.StringIO()
    errors = io.StringIO()
    with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
        status = Main([*map(str, arguments), "--json"])
    assert status == 0, status
    assert marker not in output.getvalue() and marker not in errors.getvalue()
    return json.loads(output.getvalue())

with tempfile.TemporaryDirectory(dir="_build") as temp_dir:
    root = Path(temp_dir)
    html = f"<form method='post' action='/save'><input type='password' name='password' value='{marker}'></form>"
    row = {"applicability": "applicable", "secure": True, "http_only": True, "same_site": "lax"}
    document = {"schema_version": 1, "profile": "session", "document_url": "https://example.test/account", "html": html, "cookie_facts": [row]}
    left, right = root/"before.json", root/"after.json"
    left.write_text(json.dumps(document))
    row["secure"] = False
    right.write_text(json.dumps(document))
    for source_path in (left, right):
        result = invoke("response", "review-posture", source_path)
        assert result["state"] == "completed"
        assert result["input_sha256"] == hashlib.sha256(source_path.read_bytes()).hexdigest()
    report = root/"comparison.html"
    result = invoke("response", "compare-posture", left, right, "--output-html", report)
    assert result["state"] == "completed"
    page = report.read_text()
    assert result["result"]["checks"]["cookies"]["outcome"] == "changed"
    assert marker not in page and "Missing Secure" in page and "Changed" in page

assert not events
print(json.dumps({"installed_wheel": True, "graphql_operations": len(imported.operations), "graphql_metadata_contains_marker": False, "graphql_controls": failures, "session_review_successes": 2, "session_cli_json_contains_marker": False, "changed_cookie_comparison_html_contains_marker": False, "changed_cookie_observation_in_html": True, "socket_events": len(events)}, sort_keys=True))
