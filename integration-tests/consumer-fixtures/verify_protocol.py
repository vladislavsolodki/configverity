import hashlib
import json
from pathlib import Path
import sys

from verify_black_box import run, write


CLOCK = "2026-12-02T12:00:00Z"
APP_CANDIDATE = "app.candidate"


def identity(document):
    encoded = json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    return "sha256:" + hashlib.sha256(encoded).hexdigest()


def payload(kind, **fields):
    return {"schemaVersion": 1, "kind": kind, **fields}


def relations(root):
    observed = [
        {"id": logical, "kind": kind, "type": category, "export": "value", "required": True, "bindings": {"*": logical}}
        for logical, kind, category in (("configured", "binder", "duration"), ("used", "componentSetting", "duration"),
                                        ("active", "componentActivation", "activation"))
    ]
    policy = write(root, "sensitivity.json", "contract", application="routing", environment="lab", mode="configuration-only",
                   observations=observed,
                   rules=[
                       {"id": "runtime-matches-binding", "observation": "configured", "operator": "sameAs", "other": "used"},
                       {"id": "activation", "observation": "active", "operator": "eq", "value": False},
                   ], matrix={
                       "artifacts": [{"id": "app", "release": "current"}],
                       "inputs": [{"id": "baseline"}, {"id": "candidate"}],
                       "budget": {"maxExperiments": 2, "attempts": 1, "timeoutMillis": 50, "totalMillis": 200},
                       "sensitivities": [{"id": "setting-changes", "before": "app.baseline", "after": APP_CANDIDATE,
                                          "observation": "used", "operator": "changed"}],
                   })
    plan = root / "sensitivity-plan.json"
    run("matrix", "plan", policy, "-o", plan)
    capture = json.loads(run("prepare", policy, "current"))
    capture_id = identity(capture)
    plan_id = identity(json.loads(plan.read_bytes()))

    def evidence(name, derived, actual, active, matrix_cell):
        readings = [{**{key: spec[key] for key in ("id", "kind", "type")}, "state": "present", "value": value}
                    for spec, value in zip(observed, (derived, actual, active))]
        snapshot = payload("snapshot", application="routing", release="current", environment="lab", instance="one",
                           capturePlan=capture_id, capturedAt=CLOCK, profilesKnown=True, observations=readings)
        result = payload("experimentResult", plan=plan_id, cell=matrix_cell, artifact="app",
                         input=matrix_cell.split(".")[1], attempt=name, context="ctx", recordedAt=CLOCK,
                         status="completed", snapshot=snapshot)
        path = root / (name + "-result.json")
        path.write_text(json.dumps({**result, "snapshotAssociation": identity(result)}))
        return path

    baseline = evidence("baseline", "1s", "1s", False, "app.baseline")
    candidate = evidence("candidate", "2s", "1s", True, APP_CANDIDATE)
    report = json.loads(run("matrix", "verify", policy, plan, baseline, candidate, "--format", "json", status=1))
    failures = {item["id"] for item in report["cells"][APP_CANDIDATE]["checks"] if item["outcome"] == "violation"}
    assert failures == {"runtime-matches-binding", "activation"}
    assert report["sensitivity"][0]["outcome"] == "violation"
    corrected = evidence("corrected", "2s", "2s", False, APP_CANDIDATE)
    run("matrix", "verify", policy, plan, baseline, corrected, "--format", "json")
    return [11, 12, 13]


def protected_import(root):
    canary = "configverity-private-metadata-test"
    selected = [
        {"id": "credential", "binding": "app.credential", "kind": "environment", "type": "string", "export": "presence"},
        {"id": "unapproved", "binding": "app.unapproved", "kind": "environment", "type": "string", "export": "value"},
    ]
    plan = write(root, "actuator-plan.json", "capturePlan", application="routing", release="current", observations=selected)
    auth = write(root, "actuator-auth.json", "captureAuthorization", application="routing", release="current",
                 environment="lab", instance="one", observations=selected[:1], profiles=["default"])
    inputs = root / "actuator.json"
    inputs.write_text(json.dumps({"activeProfiles": [], "defaultProfiles": ["default"], "propertySources": [
        {"name": canary, "properties": {
            "app.credential": {"value": "******", "origin": f"file:/tmp/{canary}"},
            "app.unapproved": {"value": canary, "origin": f"exception {canary}"},
        }},
    ]}))
    output = run("import", "actuator", plan, auth, inputs, "--captured-at", CLOCK)
    assert canary.encode() not in output
    states = {item["id"]: item["state"] for item in json.loads(output)["observations"]}
    assert states == {"credential": "protected", "unapproved": "unavailable"}
    return [46, 49, 50]


def main():
    root = Path(sys.argv[1]).resolve()
    root.mkdir(mode=0o700)
    cases = []
    selection = {"id": "timeout", "kind": "binder", "type": "duration", "export": "value", "required": True,
                 "bindings": {"previous": "legacy.timeout", "candidate": "routing.timeout"}}
    rule = {"id": "bound", "observation": "timeout", "operator": "max", "value": "5s"}
    contract = write(root, "contract.json", "contract", application="routing", environment="lab", mode="configuration-only",
                     observations=[selection], rules=[rule])
    plans = {release: json.loads(run("prepare", contract, release)) for release in ("previous", "candidate")}
    assert plans["previous"]["observations"][0]["binding"] != plans["candidate"]["observations"][0]["binding"]

    def snapshot(name, release="candidate", instance="one", state="present", value="1s", source="environment", captured=CLOCK,
                 observations=True):
        body = {"id": "timeout", "kind": "binder", "type": "duration", "state": state,
                "source": source, "provenance": "available"}
        if state == "present":
            body["value"] = value
        return write(root, name + ".json", "snapshot", application="routing", release=release, environment="lab", instance=instance,
                     capturePlan=identity(plans[release]), capturedAt=captured, profilesKnown=True,
                     activeProfiles=["lab"], defaultProfiles=["default"], observations=[body] if observations else [])

    previous = snapshot("previous", release="previous", value="1000ms")
    candidate = snapshot("candidate")
    compare = json.loads(run("compare", contract, previous, candidate, "--format", "json"))
    assert compare["outcome"] == "pass"
    cases.extend([5, 9, 10])
    changed_source = snapshot("source", source="packaged")
    assert json.loads(run("compare", contract, candidate, changed_source, "--format", "json", status=1))["checks"][0]["reason"] == "source-changed"
    cases.append(6)
    absent = snapshot("absent", state="missing")
    invalid = snapshot("invalid", state="invalid")
    for path in (absent, invalid):
        result = json.loads(run("verify", contract, path, "--format", "json", status=2))
        assert result["outcome"] == "incomplete"
    cases.extend([3, 4])
    profile_rule = {"id": "production-profile", "operator": "activeProfile", "value": "production"}
    profiles = write(root, "profiles.json", "contract", application="routing", environment="lab", mode="configuration-only",
                     observations=[selection], rules=[rule, profile_rule])
    result = json.loads(run("verify", profiles, candidate, "--format", "json", status=1))
    assert any(item["id"] == "production-profile" and item["outcome"] == "violation" for item in result["checks"])
    cases.append(2)
    over = snapshot("over", value="10s")
    approval = {"id": "exact", "observation": "timeout", "dimension": "value", "from": "1s", "to": "10s",
                "reason": "synthetic gate regression", "required": True}

    def policy(name, **options):
        return write(root, name + ".json", "gatePolicy", application="routing", environment="lab", previous="previous",
                     candidate="candidate", maxAgeMillis=30000, **options)

    allowed = policy("allowed", transitions=[approval])
    gate = json.loads(run("gate", contract, allowed, previous, over, "--at", CLOCK, "--format", "json", status=1))
    checks = {item["id"]: item["outcome"] for item in gate["checks"]}
    assert checks["exact"] == "pass" and checks["bound"] == "violation"
    cases.append(45)
    wrong = policy("wrong-approval", transitions=[{**approval, "to": "9s"}])
    gate = json.loads(run("gate", contract, wrong, previous, over, "--at", CLOCK, "--format", "json", status=1))
    assert any(item["reason"] == "transition-does-not-match-approval" for item in gate["checks"])
    cases.append(44)
    membership = policy("membership", expectedInstances=["one", "two"], equivalentObservations=["timeout"])
    run("gate", contract, membership, previous, candidate, "--at", CLOCK, status=2)
    cases.append(56)
    run("gate", contract, membership, previous, candidate, "--at", CLOCK, "--instance", candidate, status=2)
    cases.append(55)
    replica = snapshot("replica", instance="two", value="2s")
    run("gate", contract, membership, previous, candidate, "--at", CLOCK, "--instance", replica, status=1)
    cases.append(57)
    stale = snapshot("stale", instance="two", captured="2026-12-01T10:00:00Z")
    run("gate", contract, membership, previous, candidate, "--at", CLOCK, "--instance", stale, status=2)
    cases.append(58)
    replica = snapshot("corrected-replica", instance="two", value="1000ms")
    run("gate", contract, membership, previous, candidate, "--at", CLOCK, "--instance", replica)
    malformed = root / "malformed.json"
    malformed.write_text('{"schemaVersion":1,"kind":"contract","kind":"snapshot"}')
    run("validate", malformed, status=2)
    cases.append(52)
    malformed.write_text("[" * 33 + "null" + "]" * 33)
    run("validate", malformed, status=2)
    malformed.write_text(" " * ((1 << 20) + 1))
    run("validate", malformed, status=2)
    cases.append(53)
    malicious = json.loads(contract.read_bytes())
    malicious["rules"][0]["id"] = "rule\x1b[31m<script>"
    malformed.write_text(json.dumps(malicious))
    run("validate", malformed, status=2)
    cases.append(54)
    cases.extend(relations(root))
    cases.extend(protected_import(root))
    (root / "outcomes.json").write_text(json.dumps({"passedReferenceScenarios": sorted(cases)}))
    print(json.dumps({"passedReferenceScenarios": sorted(cases)}))


if __name__ == "__main__":
    main()
