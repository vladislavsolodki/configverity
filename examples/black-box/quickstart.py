import argparse
import json
import os
from pathlib import Path
import subprocess
import sys


HERE = Path(__file__).parent.resolve()


def save(directory, name, kind, **fields):
    destination = directory / name
    destination.write_text(json.dumps({"schemaVersion": 1, "kind": kind, **fields}, indent=2))
    return destination


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    binary = args.cli.resolve()
    output = args.output.resolve()
    output.mkdir(mode=0o700)
    env = {**os.environ, "DEMO_ROUTE_OLD": "manual", "DEMO_ROUTE_NEW": "automatic",
           "DEMO_POLICY_OLD": "warn", "DEMO_POLICY_NEW": "enforce", "DEMO_LOG_NEW": "debug"}

    def cli(*arguments, status=0):
        result = subprocess.run([binary, *arguments], env=env, capture_output=True, timeout=30)
        if result.returncode != status:
            raise RuntimeError(result.stderr.decode())
        return result.stdout

    artifact = {"id": "checkout", "release": "current"}
    baseline = {"id": "baseline", "variables": {"CHECKOUT_ROUTE": "route-old", "CHECKOUT_POLICY": "policy-old"}}
    candidate = {"id": "candidate", "variables": {"CHECKOUT_ROUTE": "route-new", "CHECKOUT_POLICY": "policy-new"}}
    budget = {"maxExperiments": 12, "attempts": 2, "timeoutMillis": 6000, "totalMillis": 18000}
    contract = save(output, "contract.json", "contract", application="checkout", environment="demo", mode="behavior-only",
                    observations=[], rules=[],
                    assertions=[{"id": "checkout-approved", "source": "structured", "required": True}],
                    matrix={"artifacts": [artifact], "inputs": [baseline, candidate], "budget": budget})
    runner = save(output, "runner.json", "trustedRunner", executable=sys.executable, context="checkout-demo-v1",
                  arguments=[str(HERE / "test_driver.py")], artifacts={"checkout": str(HERE / "application.py")},
                  variables={"route-old": "DEMO_ROUTE_OLD", "route-new": "DEMO_ROUTE_NEW",
                             "policy-old": "DEMO_POLICY_OLD", "policy-new": "DEMO_POLICY_NEW", "log-new": "DEMO_LOG_NEW"},
                  variableTargets={"CHECKOUT_ROUTE": ["route-old", "route-new"], "CHECKOUT_POLICY": ["policy-old", "policy-new"],
                                   "LOG_LEVEL": ["log-new"]})
    plan = output / "plan.json"
    results = output / "attempts"
    cli("matrix", "plan", contract, "-o", plan)
    cli("matrix", "run", contract, plan, "--runner", runner, "--results", results)
    report = json.loads(cli("matrix", "verify", contract, plan, *sorted(results.glob("*.json")), "--format", "json", status=1))
    assert report["cells"]["checkout.baseline"]["outcome"] == "pass"
    assert report["cells"]["checkout.candidate"]["outcome"] == "violation"
    changes = [
        {"id": name, "actions": [{"operation": operation, "target": target, "reference": reference}]}
        for name, operation, target, reference in (
            ("route", "envChange", "CHECKOUT_ROUTE", "route-new"),
            ("policy", "envChange", "CHECKOUT_POLICY", "policy-new"),
            ("logs", "envAdd", "LOG_LEVEL", "log-new"),
        )
    ]
    request = save(output, "request.json", "isolationRequest", artifact=artifact, baseline=baseline, changes=changes,
                   target="checkout-approved", category="assertion", budget=budget)
    isolation = output / "isolation.json"
    cli("isolate", contract, request, "--runner", runner, "-o", isolation)
    evidence = json.loads(isolation.read_bytes())
    assert evidence["outcome"] == "verified_1_minimal" and evidence["retained"] == ["route", "policy"]
    bundle = output / "bundle"
    cli("bundle", "create", contract, request, isolation, bundle)
    replay = json.loads(cli("replay", bundle, "--runner", runner))
    assert replay["outcome"] == "reproduced"
    print("Baseline passes. Candidate violates checkout-approved. Route and policy reproduce the failure together.")


if __name__ == "__main__":
    main()
