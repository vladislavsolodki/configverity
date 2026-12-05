import json
import os
from pathlib import Path
import subprocess
import sys


ROOT = Path(__file__).parent.resolve()
ARTIFACTS = ROOT / "artifacts"
CANARY = "configverity-lab-protected-reference"
PREVIOUS_BASELINE = "previous.baseline"
CANDIDATE_BRIDGE = "candidate.bridge"


def write(directory, name, kind, **body):
    path = directory / name
    path.write_text(json.dumps({"schemaVersion": 1, "kind": kind, **body}, indent=2))
    return path


def run(*arguments, status=0, env=None):
    completed = subprocess.run([ARTIFACTS / "configverity", *arguments], capture_output=True, env=env, timeout=180)
    if completed.returncode != status:
        raise RuntimeError(f"{arguments[0]} returned {completed.returncode}: {completed.stderr.decode()}")
    assert CANARY.encode() not in completed.stdout + completed.stderr
    return completed.stdout


def main():
    output = Path(sys.argv[1]).resolve()
    output.mkdir(mode=0o700)
    budget = {"maxExperiments": 25, "attempts": 2, "timeoutMillis": 20000, "totalMillis": 150000}
    old = {"id": "previous", "release": "previous"}
    new = {"id": "candidate", "release": "candidate"}
    artifacts = {artifact["id"]: str(ARTIFACTS / f"routing-{artifact['id']}.jar") for artifact in (old, new)}
    baseline = {"id": "baseline", "variables": {"FIXTURE_ROUTING_ENABLED": "off", "FIXTURE_ROUTING_MODE": "primary",
                                                 "FIXTURE_ROUTING_SECRET": "empty"}}
    regression = {"id": "candidate", "variables": {"FIXTURE_ROUTING_ENABLED": "on", "FIXTURE_ROUTING_MODE": "primary",
                                                   "FIXTURE_ROUTING_SECRET": "alternate-route"}}
    bridge = {"id": "bridge", "variables": {"FIXTURE_ROUTING_MODE": "bridge"}}
    assertions = [{"id": name, "source": "junit", "required": True, "tests": {"*": "routing#" + name}}
                  for name in ("route.contract", "route.interaction")]
    document = write(output, "contract.json", "contract", application="routing", environment="lab", mode="behavior-only",
                     observations=[], rules=[], assertions=assertions, matrix={
                         "artifacts": [old, new], "inputs": [baseline, regression, bridge], "budget": budget,
                         "paths": [
                             {"id": "configuration-first", "cells": [PREVIOUS_BASELINE, "previous.candidate", CANDIDATE_BRIDGE]},
                             {"id": "bridge", "cells": [PREVIOUS_BASELINE, "previous.bridge", CANDIDATE_BRIDGE]},
                             {"id": "application-first", "cells": [PREVIOUS_BASELINE, "candidate.baseline", CANDIDATE_BRIDGE]},
                             {"id": "rollback", "cells": [CANDIDATE_BRIDGE, "previous.candidate", PREVIOUS_BASELINE]},
                         ]})
    environment = {**os.environ, "LAB_OFF": "false", "LAB_ON": "true", "LAB_PRIMARY": "primary", "LAB_BRIDGE": "bridge",
                   "LAB_EMPTY": "", "FEASIBILITY_PRIVATE_TOKEN": CANARY}
    runner = write(output, "runner.json", "trustedRunner", context="lab-v1", executable=sys.executable,
                   arguments=[str(ROOT / "driver.py")], artifacts=artifacts, environment=["JAVA_HOME", "FEASIBILITY_PRIVATE_TOKEN"],
                   variables={"off": "LAB_OFF", "on": "LAB_ON", "primary": "LAB_PRIMARY", "bridge": "LAB_BRIDGE",
                              "empty": "LAB_EMPTY", "alternate-route": "FEASIBILITY_PRIVATE_TOKEN"},
                   variableTargets={"FIXTURE_ROUTING_ENABLED": ["off", "on"], "FIXTURE_ROUTING_MODE": ["primary", "bridge"],
                                    "FIXTURE_ROUTING_SECRET": ["empty", "alternate-route"], "FIXTURE_DIAGNOSTICS": ["on"]})
    plan = output / "plan.json"
    results = output / "matrix"
    run("matrix", "plan", document, "-o", plan)
    run("matrix", "run", document, plan, "--runner", runner, "--results", results, env=environment)
    evidence = sorted(results.glob("*.json"))
    assert len(evidence) == 12
    matrix = json.loads(run("matrix", "verify", document, plan, *evidence, "--format", "json", status=1))
    assert matrix["paths"] == {"bridge": "pass", "configuration-first": "violation",
                               "application-first": "pass", "rollback": "violation"}
    missing = json.loads(run("matrix", "verify", document, plan, "--format", "json", status=2))
    assert set(missing["paths"].values()) == {"incomplete"}
    run("matrix", "verify", document, plan, evidence[0], evidence[0], "--format", "json", status=2)
    invalid = output / "unassociated.json"
    invalid.write_text(json.dumps({**json.loads(evidence[0].read_bytes()), "artifact": "unassociated"}))
    run("matrix", "verify", document, plan, invalid, "--format", "json", status=2)
    request = write(output, "isolation-request.json", "isolationRequest", artifact=new, baseline=baseline, budget=budget,
                    category="assertion", target="route.interaction", changes=[
                        {"id": "enable", "actions": [{"operation": "envChange", "target": "FIXTURE_ROUTING_ENABLED", "reference": "on"}]},
                        {"id": "select", "actions": [{"operation": "envChange", "target": "FIXTURE_ROUTING_SECRET", "reference": "alternate-route"}]},
                        {"id": "unrelated", "actions": [{"operation": "envAdd", "target": "FIXTURE_DIAGNOSTICS", "reference": "on"}]},
                    ])
    report_path = output / "isolation.json"
    run("isolate", document, request, "--runner", runner, "--output", report_path, env=environment)
    report = json.loads(report_path.read_bytes())
    assert report["outcome"] == "verified_1_minimal" and report["retained"] == ["enable", "select"]
    bundle = output / "bundle"
    run("bundle", "create", document, request, report_path, bundle)
    run("bundle", "validate", bundle)
    replay = json.loads(run("replay", bundle, "--runner", runner, env=environment))
    assert replay["outcome"] == "reproduced"
    different = json.loads(run("replay", bundle, "--runner", runner, "--artifact", "previous", "--release", "previous",
                               env=environment, status=1))
    assert different["outcome"] == "different_failure"
    assert not any(CANARY.encode() in item.read_bytes() for item in output.rglob("*") if item.is_file())
    summary = {"matrix": matrix["paths"], "isolation": report["outcome"], "replay": replay["outcome"],
               "different": different["outcome"], "protectedCanaryMatches": 0,
               "passedReferenceScenarios": [14, 15, 16, 17, 20, 23, 31, 32, 33, 37, 38, 39, 40, 41, 42, 43]}
    (output / "outcomes.json").write_text(json.dumps(summary))
    print(json.dumps(summary))


if __name__ == "__main__":
    main()
