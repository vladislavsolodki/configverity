import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time

from verify_black_box import ARTIFACTS, ROOT, run, write


def action(key):
    return {"operation": "envChange", "target": key, "reference": "on"}


def group(name, *keys):
    return {"id": name, "actions": [action(key) for key in keys]}


def main():
    output = Path(sys.argv[1]).resolve()
    output.mkdir(mode=0o700)
    artifact = output / "artifact.ref"
    artifact.write_text("synthetic application artifact")
    environment = {**os.environ, "LAB_OFF": "0", "LAB_ON": "1"}
    contract = write(output, "contract.json", "contract", application="synthetic", environment="lab", mode="behavior-only",
                     observations=[], rules=[], assertions=[{"id": "target", "source": "structured", "required": True}])
    groups = [group("a", "A"), group("b", "B"), group("c", "C")]

    def request(name, actions=groups, max_experiments=30, attempts=2):
        return write(output, name + "-request.json", "isolationRequest", artifact={"id": "app", "release": "current"},
                     baseline={"id": "baseline", "variables": dict.fromkeys("ABC", "off")},
                     changes=actions, target="target", category="assertion",
                     budget={"maxExperiments": max_experiments, "attempts": attempts,
                             "timeoutMillis": 12000, "totalMillis": 30000})

    def runner(mode, suffix="", fixed_mode=None):
        return write(output, mode + suffix + "-runner.json", "trustedRunner", context="context-v1", executable=sys.executable,
                     arguments=[str(ROOT / "synthetic_driver.py"), fixed_mode or mode, str(output / (mode + "-state"))],
                     artifacts={"app": str(artifact), "fixed": str(artifact)},
                     variables={"off": "LAB_OFF", "on": "LAB_ON"}, variableTargets={key: ["off", "on"] for key in "ABC"})

    def isolate(document, execution, *options, status=0):
        return json.loads(run("isolate", contract, document, "--runner", execution, *options, env=environment, status=status))

    cases = []
    single = isolate(request("single"), runner("single"))
    assert single["outcome"] == "verified_1_minimal" and single["retained"] == ["a"]
    cases.extend([22, 29])
    atomic = isolate(request("atomic", [group("pair", "A", "B"), group("other", "C")]), runner("pair"))
    assert atomic["retained"] == ["pair"] and atomic["outcome"] == "verified_1_minimal"
    cases.append(24)
    non_monotonic = isolate(request("non-monotonic"), runner("non-monotonic"))
    assert non_monotonic["retained"] == ["a"] and non_monotonic["outcome"] == "verified_1_minimal"
    cases.append(25)
    flaky = isolate(request("flaky"), runner("flaky"), status=2)
    assert flaky["outcome"] == "inconclusive"
    cases.append(26)
    budget = isolate(request("budget", max_experiments=2), runner("single", "-budget"))
    assert budget["outcome"] == "confirmed_original"
    cases.append(27)
    smaller = isolate(request("smaller", max_experiments=3), runner("pair", "-bounded"))
    assert smaller["outcome"] == "confirmed_reduced"
    cases.append(30)
    for mode, number, outcome in (("skipped", 19, "inconclusive"), ("missing", 18, "inconclusive"),
                                  ("infrastructure", 21, "execution_error")):
        report = isolate(request(mode), runner(mode), status=2)
        assert report["outcome"] == outcome
        cases.append(number)

    progress = output / "progress"
    interrupted_request, interrupt_runner = request("interrupt"), runner("interrupt")
    invocation = [ARTIFACTS / "configverity", "isolate", contract, interrupted_request,
                  "--runner", interrupt_runner, "--progress", progress]
    with subprocess.Popen(invocation, env=environment, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
        try:
            limit = time.monotonic() + 8
            while time.monotonic() < limit and not list(progress.glob("*.json")) and process.poll() is None:
                time.sleep(0.025)
            assert list(progress.glob("*.json")) and process.poll() is None
            process.terminate()
            stdout, stderr = process.communicate(timeout=10)
            assert process.returncode == 2, (stdout, stderr)
        finally:
            if process.poll() is None:
                process.kill()
    (output / "interrupt-state").write_text("continue")
    resumed = isolate(interrupted_request, interrupt_runner, "--progress", progress, "--resume", "--reuse-max-age", "5m")
    assert resumed["outcome"] == "verified_1_minimal"
    cases.append(28)

    report_path = output / "single-report.json"
    report_path.write_text(json.dumps(single))
    single_request = output / "single-request.json"
    bundle = output / "bundle"
    run("bundle", "create", contract, single_request, report_path, bundle)
    run("bundle", "validate", bundle)
    fixed_runner = runner("fixed")
    fixed = json.loads(run("replay", bundle, "--runner", fixed_runner, "--artifact", "fixed", "--release", "fixed",
                           env=environment, status=1))
    assert fixed["outcome"] == "not_reproduced"
    cases.append(34)
    missing_input = json.loads(run("replay", bundle, "--runner", fixed_runner, env={}, status=2))
    assert missing_input["outcome"] == "execution_error"
    cases.append(35)
    recipe = bundle / "experiment.json"
    recipe.write_text(json.dumps({**json.loads(recipe.read_bytes()), "command": ["untrusted"]}))
    manifest = bundle / "manifest.json"
    data = json.loads(manifest.read_bytes())
    data["files"]["experiment.json"] = "sha256:" + hashlib.sha256(recipe.read_bytes()).hexdigest()
    manifest.write_text(json.dumps(data))
    run("bundle", "validate", bundle, status=2)
    cases.extend([36, 51])
    (output / "outcomes.json").write_text(json.dumps({"passedReferenceScenarios": sorted(cases)}))
    print(json.dumps({"passedReferenceScenarios": sorted(cases)}))


if __name__ == "__main__":
    main()
