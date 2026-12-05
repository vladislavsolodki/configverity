import argparse
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import os
import statistics
import subprocess
import sys
import time

from final_benchmark_comparator import decision, envcause_isolation, replay, script_matrix, trace_records, verify_reduction
from final_benchmark_fixture import APPROVAL, BUDGET, OBSERVATION, PATHS, RULES, SETTINGS
from final_benchmark_fixture import digest, document, inputs, traced_attempt, write


FIXTURE = Path(__file__).with_name("final_benchmark_fixture.py")
EXPECTED_RETAINED = ["FIXTURE_ROUTING_ENABLED", "FIXTURE_ROUTING_SECRET"]
CANDIDATE_BRIDGE = "candidate.bridge"
EXPECTED_PATHS = {"bridge": "pass", "direct": "violation", "rollback": "violation"}


def native_declarations(directory, artifacts, configs, environment, combined, simplified):
    variables, targets, references = {}, {}, {}
    for name, values in configs.items():
        references[name] = {}
        for key, value in values.items():
            previous = next((refs[key] for input_name, refs in references.items()
                             if input_name != name and configs[input_name][key] == value), None)
            if previous is None:
                previous = name + "-" + key
                variable = "CV_ROUTING_INPUT_" + str(len(variables))
                variables[previous] = variable
                targets.setdefault(key, []).append(previous)
                environment[variable] = value
            references[name][key] = previous
    releases = {release: {"id": release, "release": release, "digest": digest(path.read_bytes())}
                for release, path in artifacts.items()}
    baseline = {"id": "baseline", "variables": references["baseline"]}
    current = {"id": "candidate", "variables": references["candidate"]}
    groups = [{"id": "env." + key, "actions": [{"operation": "envChange", "target": key, "reference": reference}]}
              for key, reference in sorted(references["candidate"].items()) if reference != references["baseline"][key]]
    contract = document("contract", application="routing", environment="benchmark", observations=[OBSERVATION] if combined else [],
                        rules=RULES if combined else [], assertions=[{"id": name, "source": "junit", "required": True,
                                                                      "tests": {"*": "routing#" + name}}
                                                                     for name in SETTINGS["assertions"]])
    if combined:
        contract["matrix"] = {"artifacts": list(releases.values()),
                              "inputs": [baseline, current, {"id": "bridge", "variables": references["bridge"]}],
                              "paths": [{"id": key, "cells": [".".join(state) for state in states]} for key, states in PATHS.items()],
                              "budget": BUDGET}
    contract["mode"] = "combined" if combined else "behavior-only"
    if simplified and combined:
        contract["diagnosis"] = {"cell": "candidate.candidate", "fromInput": "baseline",
                                 "target": "assertion:" + SETTINGS["target"]}
    runner = document("trustedRunner", context="benchmark", executable=sys.executable, arguments=[str(FIXTURE)],
                      environment=["JAVA_HOME", "CV_FINAL_ARTIFACTS", "CV_FINAL_COLLECTOR", "CV_FINAL_REFERENCE", "CV_FINAL_TRACE"],
                      artifacts={key: str(path) for key, path in artifacts.items()}, variables=variables, variableTargets=targets)
    request = document("isolationRequest", artifact=releases["candidate"], baseline=baseline, changes=groups,
                       target=SETTINGS["target"], category="assertion", budget=BUDGET)
    return write(directory / "contract.json", contract), write(directory / "runner.json", runner), request


def native_command_runner(binary, environment, token, stdout):
    def run(*command, expected=0):
        result = subprocess.run([binary, *command], env=environment, timeout=360, capture_output=True)
        stdout.extend((result.stdout, result.stderr))
        if token.encode() in result.stdout + result.stderr or result.returncode != expected:
            raise RuntimeError(f"ConfigVerity {command[0]} returned {result.returncode} (expected {expected})")
        return json.loads(result.stdout) if result.stdout else None

    return run


def native_run(binary, directory, artifacts, configs, environment, approved, combined, token, simplified):
    contract, runner, request = native_declarations(directory, artifacts, configs, environment, combined, simplified)
    stdout = []
    run = native_command_runner(binary, environment, token, stdout)
    isolation_seconds = None
    started = time.monotonic()
    if combined:
        policy = write(directory / "policy.json", document("gatePolicy", application="routing", environment="benchmark",
                       previous="previous", candidate="candidate", maxAgeMillis=180000, paths=list(PATHS), transitions=[APPROVAL]))
        contract_arg = ["--contract", contract] if simplified else [contract]
        isolate = ["--isolate"] if simplified else ["--cell", "candidate.candidate", "--from-input", "baseline",
                                                     "--target", "assertion:" + SETTINGS["target"]]
        report = run("diagnose", *contract_arg, "--runner", runner, "--work", directory / "diagnosis", "--policy", policy,
                     "--baseline", approved[0], "--candidate", approved[1], *isolate, "--replay", "--format", "json", expected=1)
        elapsed = time.monotonic() - started
        write(directory / "report.json", report)
        gate = report["releaseGate"]
        transition = next(check["outcome"] for check in gate["checks"] if check["id"] == APPROVAL["id"])
        paths, gate_outcome = report["matrix"]["paths"], gate["outcome"]
        isolated, replay_report = report["isolation"], report["replay"]
        if (paths, gate_outcome, transition) != (EXPECTED_PATHS, "violation", "pass"):
            raise ValueError(f"incorrect native release decision: {paths}, {gate_outcome}, {transition}")
        controls = native_controls(run, directory, contract, approved)
    else:
        request_path = write(directory / "request.json", request)
        isolated_path = directory / "isolated.json"
        bundle = directory / "bundle"
        run("isolate", contract, request_path, "--runner", runner, "--output", isolated_path)
        isolated = json.loads(isolated_path.read_bytes())
        isolation_seconds = time.monotonic() - started
        run("bundle", "create", contract, request_path, isolated_path, bundle)
        replay_report = run("replay", bundle, "--runner", runner)
        paths, gate_outcome, transition, controls = {}, None, None, {}
        elapsed = time.monotonic() - started
    records = trace_records(Path(environment["CV_FINAL_TRACE"]))
    retained = [group.removeprefix("env.") for group in isolated["retained"]]
    if isolated["outcome"] != "verified_1_minimal" or replay_report["outcome"] != "reproduced":
        raise ValueError("native isolation or replay did not establish the targeted outcome")
    replay_rows = [row for row in records if row["cell"] == "isolation"][-2:]
    for row in replay_rows:
        row["cell"] = "replay"
    if list(verify_reduction(records, configs, set(retained), combined)):
        raise ValueError("native isolation did not perform all required attempts")
    return finish(directory, records, retained, elapsed, token, stdout, paths, gate_outcome, transition, controls,
                  isolation_seconds=isolation_seconds, cache_hits=None)


def native_controls(run, directory, contract, approved):
    matrix = directory / "diagnosis" / "matrix"
    results = sorted(matrix.glob("*.json"))
    policy = document("gatePolicy", application="routing", environment="benchmark", previous="previous", candidate="candidate",
                      maxAgeMillis=180000, paths=["bridge"], transitions=[APPROVAL])
    policy_path = write(directory / "control-policy.json", policy)
    plan = directory / "control-plan.json"
    run("matrix", "plan", contract, "--output", plan)
    entries = {path: json.loads(path.read_bytes()) for path in results}
    clock = max(datetime.fromisoformat(record["snapshot"]["capturedAt"]) for record in entries.values())
    gate = ["gate", contract, policy_path, *approved, "--plan", plan, "--at", clock.isoformat(), "--format", "json"]

    def evaluate(paths, code):
        run(*gate, *(value for path in paths for value in ("--result", path)), expected=code)

    evaluate(results, 0)
    selected = [path for path, record in entries.items() if record["cell"] != CANDIDATE_BRIDGE]
    evaluate(selected, 2)
    candidate = next(path for path, record in entries.items() if record["cell"] == CANDIDATE_BRIDGE)
    previous = next(record for record in entries.values() if record["cell"] == "previous.bridge")
    substituted = write(directory / "substituted-result.json", {**entries[candidate], "snapshot": previous["snapshot"]})
    evaluate([substituted if result == candidate else result for result in results], 2)
    gate[gate.index("--at") + 1] = (clock + timedelta(minutes=4)).isoformat()
    evaluate(results, 2)
    gate[gate.index("--at") + 1] = clock.isoformat()
    gate[2] = write(directory / "wrong-approval.json", {**policy, "transitions": [{**APPROVAL, "to": "1600ms"}]})
    evaluate(results, 1)
    return {"bridgePositive": "pass", "missingAttempt": "incomplete", "wrongApproval": "violation",
            "staleEvidence": "incomplete", "substitutedSnapshot": "rejected"}


def comparator_run(binary, directory, artifacts, configs, environment, approved, combined, token, _simplified):
    collector = Path(environment["CV_FINAL_COLLECTOR"]) if combined else None
    trace = Path(environment["CV_FINAL_TRACE"])
    expected_digest = digest(artifacts["candidate"].read_bytes())

    def attempt(values, cell):
        started = time.monotonic()
        if digest(artifacts["candidate"].read_bytes()) != expected_digest:
            raise ValueError("candidate artifact changed")
        row = traced_attempt(artifacts["candidate"], values, token, collector, trace, cell)
        if time.monotonic() - started > BUDGET["timeoutMillis"] / 1000:
            raise TimeoutError("experiment duration exhausted")
        return row

    started = time.monotonic()
    paths, gate_outcome, transition, controls = {}, None, None, {}
    if combined:
        records, identities = script_matrix(artifacts, configs, collector, token, trace)
        before, after = [json.loads(path.read_bytes()) for path in approved]
        clock = datetime.now(timezone.utc)
        report = decision(records, identities, before, after, APPROVAL, clock)
        paths, gate_outcome, transition = report["paths"], report["releaseGate"], report["approval"]
        if (paths, gate_outcome, transition) != (EXPECTED_PATHS, "violation", "pass"):
            raise ValueError("script did not make the required release decision")
        controls = comparator_controls(records, identities, before, after, clock)
        write(directory / "scripted-gate.json", report)
    reduced, native_seconds, native_launches, cache_hits, output = envcause_isolation(binary, FIXTURE, directory, configs, environment, attempt)
    elapsed = time.monotonic() - started
    isolation_seconds = elapsed if not combined else None
    if replay(directory, configs, artifacts["candidate"], reduced, attempt) != "reproduced":
        raise ValueError("scripted replay did not reproduce")
    evidence = trace_records(trace)
    return finish(directory, evidence, reduced, time.monotonic() - started, token, [output], paths, gate_outcome, transition,
                  controls, isolation_seconds=isolation_seconds, envcause_seconds=native_seconds,
                  envcause_launches=native_launches, cache_hits=cache_hits)


def comparator_controls(records, identities, before, after, clock):
    def bridge_gate(rows, approval, at):
        return decision(rows, identities, before, after, approval, at, required_paths={"bridge": PATHS["bridge"]})["releaseGate"]

    bridge = bridge_gate(records, APPROVAL, clock)
    missing = bridge_gate({**records, CANDIDATE_BRIDGE: []}, APPROVAL, clock)
    wrong = bridge_gate(records, {**APPROVAL, "to": "1600ms"}, clock)
    stale = bridge_gate(records, APPROVAL, clock + timedelta(minutes=4))
    candidate, second = records[CANDIDATE_BRIDGE]
    substituted = {**candidate, "snapshot": records["previous.bridge"][0]["snapshot"]}
    mismatch = bridge_gate({**records, CANDIDATE_BRIDGE: [substituted, second]}, APPROVAL, clock)
    if (bridge, missing, wrong, stale, mismatch) != ("pass", "incomplete", "violation", "incomplete", "incomplete"):
        raise ValueError("script did not reject missing, stale, substituted or unapproved evidence")
    return {"bridgePositive": bridge, "missingAttempt": missing, "wrongApproval": wrong, "staleEvidence": stale,
            "substitutedSnapshot": "rejected"}


def finish(directory, trace, retained, elapsed, token, output, paths, gate, transition, controls, **measurement):
    if retained != EXPECTED_RETAINED:
        raise ValueError(f"wrong retained set: {retained}")
    replay_rows = [row for row in trace if row["cell"] == "replay"]
    if len(replay_rows) != 2 or any(row["assertions"][SETTINGS["target"]] != "fail" for row in replay_rows):
        raise ValueError("missing independent replay attempts")
    canary = token.encode()
    if any(canary in value for value in output) or any(canary in path.read_bytes() for path in directory.rglob("*") if path.is_file()):
        raise ValueError("a protected canary appeared in benchmark exports")
    isolation = [row for row in trace if row["cell"] == "isolation"]
    summary = {"seconds": elapsed, "paths": paths, "gate": gate, "approval": transition, "controls": controls, "canaryMatches": 0,
               "isolationLaunches": len(isolation), "distinctIsolationInputs": len({tuple(row["changeKeys"]) for row in isolation}),
               "matrixLaunches": len(trace) - len(isolation) - len(replay_rows), "replayLaunches": len(replay_rows),
               "retained": retained, "medianStartupSeconds": statistics.median(row["startupSeconds"] for row in trace), **measurement}
    write(directory / "outcomes.json", summary)
    return summary


def run_pair(arguments, artifacts, combined, index, methods):
    root = arguments.output / str(index)
    root.mkdir(mode=0o700)
    configurations = inputs(combined)
    token = arguments.reference.read_text(encoding="utf-8")
    approved = None
    if combined:
        independent = root / "runtime-captures.jsonl"
        captures = [traced_attempt(artifacts[release], configurations[input_name], token, arguments.collector, independent, label)
                    for release, input_name, label in (("previous", "baseline", "approved-baseline"), ("candidate", "bridge", "external-candidate"))]
        approved = [write(root / f"approved-{index}.json", row["snapshot"]) for index, row in enumerate(captures)]
    runners = {"configverity": (native_run, arguments.cli), "envcause": (comparator_run, arguments.envcause)}
    if index % 2 == 0:
        methods = list(reversed(methods))
    output = {}
    for method in methods:
        directory = root / method
        directory.mkdir(mode=0o700)
        environment = {"PATH": os.environ["PATH"], "JAVA_HOME": os.environ["JAVA_HOME"], "CV_FINAL_ARTIFACTS": str(arguments.artifacts),
                       "CV_FINAL_REFERENCE": str(arguments.reference), "CV_FINAL_TRACE": str(directory / "attempts.jsonl")}
        if combined:
            environment["CV_FINAL_COLLECTOR"] = str(arguments.collector)
        run, binary = runners[method]
        outcome = run(binary, directory, artifacts, configurations, environment, approved, combined, token, arguments.simplified)
        output[method] = outcome
        print(json.dumps({"trial": index, "implementation": method, **outcome}), flush=True)
    return output


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("workload", choices=("isolation", "release"))
    parser.add_argument("output", type=Path)
    for name in ("cli", "envcause", "artifacts", "reference"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--collector", type=Path)
    parser.add_argument("--trials", type=int, default=3)
    parser.add_argument("--warmup", action="store_true")
    parser.add_argument("--simplified", action="store_true")
    parser.add_argument("--implementation", choices=("configverity", "envcause", "both"), default="both")
    arguments = parser.parse_args()
    for name in ("output", "cli", "envcause", "artifacts", "reference", "collector"):
        value = getattr(arguments, name)
        if value is not None:
            setattr(arguments, name, value.resolve())
    combined = arguments.workload == "release"
    if combined and arguments.collector is None:
        parser.error("release benchmark requires the prepared capture fixture")
    artifacts = {release: arguments.artifacts / f"routing-{release}.jar" for release in ("previous", "candidate")}
    methods = ["configverity", "envcause"] if arguments.implementation == "both" else [arguments.implementation]
    arguments.output.mkdir(mode=0o700)
    paths = {**artifacts, "configverity": arguments.cli, "envcause": arguments.envcause}
    if combined:
        paths["collector"] = arguments.collector
    write(arguments.output / "artifacts.json", {key: digest(path.read_bytes()) for key, path in paths.items()})
    if arguments.warmup:
        run_pair(arguments, artifacts, combined, 0, methods)
    trials = [run_pair(arguments, artifacts, combined, index, methods) for index in range(1, arguments.trials + 1)]
    write(arguments.output / "measurements.json", trials)


if __name__ == "__main__":
    main()
