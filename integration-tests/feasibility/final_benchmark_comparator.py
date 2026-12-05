from collections import defaultdict
from datetime import datetime
import itertools
import json
from pathlib import Path
import subprocess
import sys
import time
import uuid

from compare import read_env, write_env
from final_benchmark_fixture import BUDGET, OBSERVATION, PATHS, RULES, SETTINGS
from final_benchmark_fixture import canonical, digest, snapshot, traced_attempt, write


def trace_records(trace):
    return [json.loads(line) for line in trace.read_text(encoding="utf-8").splitlines()]


def status(outcomes):
    if "violation" in outcomes:
        return "violation"
    return "pass" if all(outcome == "pass" for outcome in outcomes) else "incomplete"


def window(evidence, release, clock, max_age):
    try:
        observation, = evidence["observations"]
        expected = snapshot(release, 0)
        captured = datetime.fromisoformat(evidence["capturedAt"])
        if any(evidence[name] != expected[name] for name in ("application", "environment", "release", "capturePlan")):
            return None
        if not -1 <= (clock - captured).total_seconds() <= max_age:
            return None
        if (observation["id"], observation["kind"], observation["type"], observation["state"]) != (
                OBSERVATION["id"], OBSERVATION["kind"], OBSERVATION["type"], "present"):
            return None
        return int(observation["value"].removesuffix("ns")) if observation["value"].endswith("ns") else None
    except (TypeError, KeyError, ValueError):
        return None


def duration_ns(value):
    for suffix, multiplier in (("ms", 1000000), ("ns", 1), ("s", 1000000000)):
        if value.endswith(suffix):
            return int(value.removesuffix(suffix)) * multiplier
    raise ValueError("unsupported benchmark duration")


def permanent(observed):
    if observed is None:
        return "incomplete"
    lower, upper = [duration_ns(rule["value"]) for rule in RULES]
    return "pass" if lower <= observed <= upper else "violation"


def cell_status(rows, release, identity, clock, max_age):
    if len(rows) != BUDGET["attempts"] or len({record["attempt"] for record in rows}) != BUDGET["attempts"]:
        return "incomplete"
    outcomes = []
    for record in rows:
        recorded = datetime.fromisoformat(record["recordedAt"])
        if record["identity"] != identity or not -1 <= (clock - recorded).total_seconds() <= max_age:
            return "incomplete"
        assertions = record["assertions"]
        if set(assertions) != set(SETTINGS["assertions"]) or not set(assertions.values()) <= {"pass", "fail"}:
            return "incomplete"
        configuration = permanent(window(record.get("snapshot"), release, clock, max_age))
        outcomes.append((tuple(sorted(assertions.items())), configuration))
    if outcomes[0] != outcomes[1]:
        return "incomplete"
    assertions, configuration = outcomes[0]
    behavior = "violation" if "fail" in dict(assertions).values() else "pass"
    return status([behavior, configuration])


def decision(records, identities, baseline, candidate, approval, clock, max_age=180, required_paths=PATHS):
    if len({record["attempt"] for rows in records.values() for record in rows}) != sum(map(len, records.values())):
        raise ValueError("attempt identities must be unique")
    cells = {key: cell_status(records.get(key, ()), key.partition(".")[0], identity, clock, max_age)
             for key, identity in identities.items()}
    paths = {name: status([cells[".".join(state)] for state in states]) for name, states in required_paths.items()}
    before = window(baseline, "previous", clock, max_age)
    after = window(candidate, "candidate", clock, max_age)
    if before is None or after is None:
        transition = "incomplete"
    else:
        approved = (duration_ns(approval["from"]), duration_ns(approval["to"]))
        transition = "pass" if before != after and (before, after) == approved else "violation"
    return {"paths": paths, "cells": cells, "approval": transition,
            "releaseGate": status([*paths.values(), permanent(after), transition])}


def script_matrix(artifacts, configurations, collector, token, trace):
    release_hashes = {key: digest(path.read_bytes()) for key, path in artifacts.items()}
    records, identities = {}, {}
    for release, name in itertools.product(artifacts, configurations):
        cell = release + "." + name
        values = configurations[name]
        identity = digest(canonical([release_hashes[release], values, cell]))
        results = []
        for _ in range(BUDGET["attempts"]):
            started = time.monotonic()
            row = traced_attempt(artifacts[release], values, token, collector, trace, cell)
            if time.monotonic() - started > BUDGET["timeoutMillis"] / 1000:
                raise TimeoutError("matrix experiment duration exhausted")
            results.append({**row, "identity": identity, "attempt": uuid.uuid4().hex})
        identities[cell], records[cell] = identity, results
    return records, identities


def isolation_outcomes(records, combined):
    seen = defaultdict(list)
    for row in records:
        if row["cell"] != "isolation":
            continue
        outcome = row["assertions"]
        if set(outcome) != set(SETTINGS["assertions"]) or not set(outcome.values()) <= {"pass", "fail"}:
            raise ValueError("unusable isolation evidence")
        if combined:
            observed = row["snapshot"]["observations"][0]["value"]
            if permanent(duration_ns(observed)) != "pass":
                raise ValueError("unusable configuration evidence")
        seen[frozenset(row["changeKeys"])].append(outcome[SETTINGS["target"]])
    return seen


def verify_reduction(records, configurations, retained, combined):
    baseline, full = configurations["baseline"], configurations["candidate"]
    all_changes = {key for key in baseline if baseline[key] != full[key]}
    if not retained or not retained <= all_changes:
        raise ValueError("invalid retained changes")
    required = [(set(), "pass"), (all_changes, "fail"), (retained, "fail")]
    required.extend((retained - {key}, "pass") for key in retained)
    seen = isolation_outcomes(records, combined)
    for changes, expected in required:
        observations = seen[frozenset(changes)]
        if any(value != expected for value in observations):
            raise ValueError("unstable or incorrect target evidence")
        for _ in range(BUDGET["attempts"] - len(observations)):
            yield changes, expected


def envcause_isolation(binary, fixture, output, configurations, environment, attempt):
    baseline, full = configurations["baseline"], configurations["candidate"]
    good, bad, reduced, report = [output / name for name in ("baseline.env", "candidate.env", "reduced.env", "envcause.json")]
    write_env(good, baseline)
    write_env(bad, full)
    started = time.monotonic()
    run = subprocess.run([binary, "--good", good, "--bad", bad, "--junit", "result.xml", "--repeat", "2", "--verify-repeat", "2",
                          "--parallel", "1", "--timeout", "30", "--max-tests", "40", "--write-repro", reduced,
                          "--report-json", report, "--", sys.executable, fixture, "--junit", "result.xml"],
                         env=environment, cwd=output, capture_output=True, timeout=330)
    if run.returncode != 0:
        raise RuntimeError(f"EnvCause returned {run.returncode}")
    native_seconds = time.monotonic() - started
    observed = read_env(reduced, baseline)
    retained = {key for key, value in observed.items() if baseline[key] != value}
    if any(full[key] != observed[key] for key in retained):
        raise ValueError("unexpected retained input values")
    trace = Path(environment["CV_FINAL_TRACE"])
    records = trace_records(trace)
    native_launches = sum(row["cell"] == "isolation" for row in records)
    native_report = json.loads(report.read_bytes())
    if int(native_report["command_executions"]) != native_launches:
        raise ValueError("EnvCause launch count differs from completed attempt trace")
    for changes, expected in verify_reduction(records, configurations, retained, bool(environment.get("CV_FINAL_COLLECTOR"))):
        if native_launches >= 2 * BUDGET["maxExperiments"] or time.monotonic() - started >= 330:
            raise TimeoutError("matched isolation budget exhausted")
        candidate = {**baseline, **{key: full[key] for key in changes}}
        row = attempt(candidate, "isolation")
        if row["assertions"][SETTINGS["target"]] != expected:
            raise ValueError("additional removal verification did not match")
        native_launches += 1
    records = trace_records(trace)
    if time.monotonic() - started > 330 or list(verify_reduction(records, configurations, retained, bool(environment.get("CV_FINAL_COLLECTOR")))):
        raise ValueError("matched minimality was not established")
    return sorted(retained), native_seconds, int(native_report["command_executions"]), int(native_report["cache_hits"]), run.stdout + run.stderr


def replay(output, configurations, artifact, retained, attempt):
    baseline, full = configurations["baseline"], configurations["candidate"]
    form = {"target": SETTINGS["target"], "candidateArtifact": digest(artifact.read_bytes()), "reference": "private-file",
            "baseline": baseline, "patch": {key: full[key] for key in retained}, "attempts": BUDGET["attempts"]}
    bundle = write(output / "scripted-reproduction.json", form)
    manifest = write(output / "scripted-reproduction-checksum.json", {bundle.name: digest(bundle.read_bytes())})
    if digest(bundle.read_bytes()) != json.loads(manifest.read_bytes())[bundle.name]:
        raise ValueError("reproduction integrity check failed")
    saved = json.loads(bundle.read_bytes())
    if saved != form or saved["candidateArtifact"] != digest(artifact.read_bytes()):
        raise ValueError("reproduction identity check failed")
    evidence = [attempt({**saved["baseline"], **saved["patch"]}, "replay") for _ in range(saved["attempts"])]
    if any(row["assertions"].get(saved["target"]) != "fail" for row in evidence):
        raise ValueError("protected replay did not reproduce")
    return "reproduced"
