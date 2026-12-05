import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
import urllib.request

from driver import ROOT, PORT, assertion_outcomes, write_junit
from secret_reference import REFERENCE, SECRET_KEY


SETTINGS = json.loads((ROOT / "inputs.json").read_bytes())
WINDOW_OBSERVATION = "routing.window"
OBSERVATION = {"id": WINDOW_OBSERVATION, "kind": "binder", "type": "duration", "export": "value",
               "required": True, "bindings": {"*": "fixture.routing.window"}}
RULES = [{"id": "minimum-window", "observation": WINDOW_OBSERVATION, "operator": "min", "value": "500ms"},
         {"id": "maximum-window", "observation": WINDOW_OBSERVATION, "operator": "max", "value": "2s"}]
APPROVAL = {"id": "window-migration", "observation": WINDOW_OBSERVATION, "dimension": "value",
            "from": "1000ms", "to": "1500ms", "reason": "approved routing window change", "required": True}
BUDGET = {"maxExperiments": 20, "attempts": 2, "timeoutMillis": 30000, "totalMillis": 330000}
PATHS = {**SETTINGS["paths"], "rollback": [["candidate", "bridge"], ["previous", "candidate"], ["previous", "baseline"]]}


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def digest(value):
    return "sha256:" + hashlib.sha256(value).hexdigest()


def document(kind, **fields):
    return {"schemaVersion": 1, "kind": kind, **fields}


def write(path, data):
    with path.open("x", encoding="utf-8") as file:
        json.dump(data, file, indent=2)
        file.write("\n")
    return path


def inputs(combined):
    baseline = {**SETTINGS["baseline"], SECRET_KEY: ""}
    candidate = {**baseline, **SETTINGS["changes"]["enable-routing"],
                 **SETTINGS["changes"]["equivalent-window"], **SETTINGS["changes"]["enable-diagnostics"],
                 SECRET_KEY: REFERENCE}
    if combined:
        candidate["FIXTURE_ROUTING_WINDOW"] = "1500ms"
    return {"baseline": baseline, "candidate": candidate, "bridge": {**candidate, **SETTINGS["bridge"]}}


def now():
    return datetime.now(timezone.utc).isoformat()


def check_environment(values, token):
    if set(values) != set(inputs(False)["baseline"]) or not token:
        raise ValueError("unexpected routing environment or missing private reference")
    if values[SECRET_KEY] not in {"", REFERENCE}:
        raise ValueError("unexpected protected input identity")


def stop_fixture(process):
    if process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=2)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=2)


def launch(jar, values, token, collector=None):
    check_environment(values, token)
    environment = {**values, "FEASIBILITY_PRIVATE_TOKEN": token}
    if environment[SECRET_KEY] == REFERENCE:
        environment[SECRET_KEY] = token
    java = str(Path(os.environ["JAVA_HOME"]) / "bin" / "java")
    with tempfile.TemporaryDirectory() as directory, tempfile.TemporaryFile() as logs:
        snapshot = Path(directory) / "capture.json"
        command = [java, "-jar", str(jar)]
        if collector is not None:
            environment["FEASIBILITY_CAPTURE_FILE"] = str(snapshot)
            command = [java, f"-Dloader.path={collector}", "-cp", str(jar), "org.springframework.boot.loader.launch.PropertiesLauncher"]
        started = time.monotonic()
        with subprocess.Popen(command, env=environment, stdin=subprocess.DEVNULL, stdout=logs, stderr=logs) as process:
            try:
                for _ in range(400):
                    if process.poll() is not None or time.monotonic() - started > 20:
                        break
                    match = PORT.search(os.pread(logs.fileno(), 262144, 0))
                    if match and (collector is None or snapshot.is_file()):
                        startup = time.monotonic() - started
                        endpoint = f"http://127.0.0.1:{int(match.group(1))}/route"
                        with urllib.request.urlopen(endpoint, timeout=5) as response:
                            route = response.read(64).decode()
                        captured = None if collector is None else json.loads(snapshot.read_bytes())[WINDOW_OBSERVATION]["nanoseconds"]
                        return assertion_outcomes(route), captured, startup
                    time.sleep(0.05)
                raise TimeoutError("routing fixture readiness deadline")
            finally:
                stop_fixture(process)


def snapshot(release, observed):
    binding = {key: value for key, value in OBSERVATION.items() if key not in {"required", "bindings"}}
    binding["binding"] = OBSERVATION["bindings"]["*"]
    plan = document("capturePlan", application="routing", release=release, observations=[binding])
    evidence = {"id": binding["id"], "kind": binding["kind"], "type": binding["type"],
                "state": "present", "value": f"{observed}ns"}
    return document("snapshot", application="routing", release=release, environment="benchmark", instance="fixture",
                    capturePlan=digest(canonical(plan)), capturedAt=now(), profilesKnown=False, observations=[evidence])


def traced_attempt(jar, values, token, collector, trace, cell):
    outcomes, observed, startup = launch(jar, values, token, collector)
    baseline = inputs(collector is not None)["baseline"]
    record = {"cell": cell, "recordedAt": now(), "startupSeconds": startup, "assertions": outcomes,
              "changeKeys": sorted(key for key in values if values[key] != baseline[key])}
    if observed is not None:
        record["snapshot"] = snapshot(jar.stem.removeprefix("routing-"), observed)
    with trace.open("a", encoding="utf-8") as file:
        file.write(json.dumps(record) + "\n")
    return record


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--junit", type=Path)
    options = parser.parse_args()
    directory = Path(os.environ["CV_FINAL_ARTIFACTS"])
    if options.junit:
        artifact = directory / "routing-candidate.jar"
        cell = "isolation"
        junit = options.junit
    else:
        artifact = Path(os.environ["CONFIGVERITY_ARTIFACT"])
        if artifact.parent != directory:
            raise ValueError("artifact outside trusted benchmark fixture")
        cell = os.environ["CONFIGVERITY_EXPERIMENT"]
        junit = Path(os.environ["CONFIGVERITY_JUNIT"])
    junit.unlink(missing_ok=True)
    token = Path(os.environ["CV_FINAL_REFERENCE"]).read_text(encoding="utf-8")
    collector = os.environ.get("CV_FINAL_COLLECTOR") or None
    if collector is not None:
        collector = Path(collector)
    values = {key: os.environ[key] for key in inputs(False)["baseline"]}
    result = traced_attempt(artifact, values, token, collector, Path(os.environ["CV_FINAL_TRACE"]), cell)
    assertions = result["assertions"]
    if options.junit:
        assertions = {SETTINGS["target"]: assertions[SETTINGS["target"]]}
    elif collector is not None:
        write(Path(os.environ["CONFIGVERITY_SNAPSHOT"]), result["snapshot"])
    write_junit(junit, assertions)
    return int("fail" in assertions.values())


if __name__ == "__main__":
    raise SystemExit(main())
