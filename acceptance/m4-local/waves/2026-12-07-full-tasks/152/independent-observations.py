"""Cross-check one selected Kubernetes export, router and API audit pair offline."""
from datetime import datetime
import hashlib
import json
from pathlib import Path
import sys

root = Path(sys.argv[1])
results = {}
for phase, expected in (("permitted", 200), ("revoked", 403)):
    folder = root / phase

    def Read(name: str) -> dict:
        return json.loads((folder / (name + ".json")).read_bytes())

    inventory = Read("inventory")
    delivery = Read("delivery")
    ingress = Read("ingress")
    audit = Read("audit")
    assert hashlib.sha256((folder / "inventory.json").read_bytes()).hexdigest() == delivery["inventory_sha256"]
    selected = delivery["components"]
    by_kind_name = {(obj["kind"], obj["metadata"]["name"]): obj for obj in inventory["items"]}
    for logical, kind in (
        ("ingress", "Ingress"), ("service", "Service"), ("pod", "Pod"),
        ("network_policy", "NetworkPolicy"), ("service_account", "ServiceAccount"),
        ("role_binding", "RoleBinding"), ("role", "Role"),
    ):
        pin = selected[logical]
        if pin is None:
            assert logical == "role_binding" and phase == "revoked"
            continue
        actual = by_kind_name[kind, pin["name"]]["metadata"]
        assert (actual["uid"], actual["resourceVersion"]) == (pin["uid"], pin["resource_version"])
    service = by_kind_name["Service", selected["service"]["name"]]["spec"]
    receiver = delivery["receiver"]
    assert delivery["client_status"] == ingress["OriginStatus"] == ingress["DownstreamStatus"] == 200
    assert ingress["ServiceURL"] == f"http://{service['clusterIP']}:{service['ports'][0]['port']}"
    assert ingress["RequestPath"] == "/status/" + receiver["request_id"]
    assert receiver["api_status"] == audit["responseStatus"]["code"] == expected
    assert receiver["audit_id"] == audit["auditID"] and audit["stage"] == "ResponseComplete"
    assert audit["user"]["extra"]["authentication.kubernetes.io/pod-uid"] == [selected["pod"]["uid"]]
    assert audit["user"]["uid"] == selected["service_account"]["uid"]
    assert audit["objectRef"]["resource"] == "configmaps"
    assert audit["objectRef"]["name"] == selected["resource"]["name"] and audit["verb"] == "get"
    assert audit["objectRef"]["namespace"] == delivery["namespace"]
    t = []
    for value in (delivery["client_started"], audit["requestReceivedTimestamp"], audit["stageTimestamp"], delivery["client_finished"]):
        t.append(datetime.fromisoformat(value))
    assert t == sorted(t)
    results[phase] = {
        "cluster": delivery["cluster_uid"], "pod": selected["pod"]["uid"],
        "service_account": selected["service_account"]["uid"], "resource": selected["resource"],
        "ingress_status": 200, "authorization_status": expected,
        "audit_id": audit["auditID"],
    }
a, b = results.values()
assert all(a[key] == b[key] for key in ("cluster", "pod", "service_account", "resource", "ingress_status"))
assert a["audit_id"] != b["audit_id"]
print(json.dumps(results, indent=2))
