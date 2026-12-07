"""Run and record the selected offline regression once on the integrated revision."""
from datetime import datetime, timezone
from pathlib import Path
import json
import os
import subprocess
import sys
import time
import xml.etree.ElementTree as ET

root = Path.cwd()
output = Path(sys.argv[1]).resolve()
output.mkdir(parents=True, exist_ok=True)
units = """
artifact_inputs bridge_sarif cyclonedx_license_policy docker_inventory docker_isolation_view
docker_lifecycle_view documentation_custody documentation_publication_policy documentation_render
evidence findings graphql_import graphql_sdl grpc_inventory image_sbom_view kubernetes_inventory
locale_documentation model model_save_wire_boundary openapi openapi_commands openapi_yaml
path_rendering python_style report_commands reporting retained_runtime_custody saved_session_cookies
saved_session_forms saved_session_url_posture sbom_commands sbom_graph sbom_spdx syslog_artifacts
syslog_commands syslog_records websocket_inventory workspace
""".split()
files = [f"tests/unit/test_{name}.py" for name in units] + [
    "tests/contract/test_report_export_formats_contract.py",
    "tests/integration/test_path_rendering_workflow.py",
    "tests/integration/test_report_export.py",
    "tests/e2e/test_syslog_cli.py",
    "tests/e2e/test_path_rendering_cli.py",
    "tests/e2e/test_bridge_sarif_cli.py",
]
assert len(set(files)) == len(files) and all((root / file).is_file() for file in files)
env = dict(os.environ, PYTHONPATH=os.pathsep.join(map(str,(root/"src",root))))
started = datetime.now(timezone.utc)
t = time.monotonic()
args = ["-m","pytest","-n","4","--dist=loadfile","-q","--no-cov",*files,"--junitxml="+str(output/"regression.xml")]
p = subprocess.run([sys.executable,*args],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,env=env)
text = p.stdout
(output/"regression.log").write_text(text)
xml = ET.parse(output/"regression.xml")
sums = {k:sum(int(node.get(k,"0")) for node in xml.iter("testsuite")) for k in ("tests","failures","errors","skipped")}
rec = {"develop":subprocess.check_output(["git","rev-parse","HEAD"],text=True).strip(),
       "started_utc":started.isoformat(),"ended_utc":datetime.now(timezone.utc).isoformat(),
       "elapsed_seconds":round(time.monotonic()-t,2),"exit":p.returncode,"python":sys.version.split()[0],
       "files":files,"pytest_arguments":args[:-1]+["--junitxml=regression.xml"],"results":sums}
(output/"regression.json").write_text(json.dumps(rec,indent=2)+"\n")
print(rec["develop"],rec["elapsed_seconds"],sums,flush=True)
if p.returncode: print(text[-1200:])
sys.exit(p.returncode)
