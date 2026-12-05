import argparse
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time
import urllib.request
import xml.etree.ElementTree as ET


ROOT = Path(__file__).resolve().parent
PORT = re.compile(rb"Tomcat started on port (\d+)")


def fetch(port, endpoint):
    with urllib.request.urlopen(f"http://127.0.0.1:{port}{endpoint}", timeout=5) as response:
        return response.read(1024 * 1024).decode("utf-8")


def wait_for_port(process, logs, deadline):
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError("application terminated before readiness")
        match = PORT.search(os.pread(logs.fileno(), 262144, 0))
        if match:
            return int(match.group(1))
        time.sleep(0.05)
    raise TimeoutError("application startup deadline")


def run_application(release, inspection=None, overrides=None, snapshot=None):
    jar = ROOT / "application" / "target" / f"routing-{release}.jar"
    java = str(Path(os.environ["JAVA_HOME"]) / "bin" / "java") if "JAVA_HOME" in os.environ else "java"
    environment = {key: value for key, value in os.environ.items()
                   if key.startswith("FIXTURE_") or key in {"PATH", "FEASIBILITY_PRIVATE_TOKEN"}}
    environment.update(overrides or {})
    command = [java, "-jar", str(jar)]
    if snapshot is not None:
        collector = ROOT / "collector" / "target" / "capture-probe.jar"
        environment["FEASIBILITY_CAPTURE_FILE"] = str(snapshot)
        command = [
            java, f"-Dloader.path={collector}", "-cp", str(jar),
            "org.springframework.boot.loader.launch.PropertiesLauncher",
        ]
    with (
        tempfile.TemporaryFile() as logs,
        tempfile.TemporaryFile() as unused,
        subprocess.Popen(command, env=environment, stdin=unused, stdout=logs, stderr=logs) as process,
    ):
        try:
            deadline = time.monotonic() + 20
            port = wait_for_port(process, logs, deadline)
            result = fetch(port, "/route")
            evidence = fetch(port, inspection) if inspection else None
            while snapshot is not None and not snapshot.exists():
                if time.monotonic() >= deadline or process.poll() is not None:
                    raise RuntimeError("capture did not complete")
                time.sleep(0.05)
            return result, evidence
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=3)


def assertion_outcomes(route):
    return {
        "route.contract": "pass" if route == "ok" else "fail",
        "route.interaction": "fail" if route == "interaction-failed" else "pass",
    }


def write_junit(destination, outcomes):
    suite = ET.Element("testsuite", name="routing")
    for case, outcome in outcomes.items():
        element = ET.SubElement(suite, "testcase", classname="routing", name=case)
        if outcome != "pass":
            ET.SubElement(element, "failure" if outcome == "fail" else outcome)
    ET.ElementTree(suite).write(destination, encoding="utf-8", xml_declaration=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("release", choices=("previous", "candidate"))
    parser.add_argument("--junit", type=Path, required=True)
    parser.add_argument("--assertion", choices=("route.contract", "route.interaction"))
    args = parser.parse_args()
    args.junit.unlink(missing_ok=True)
    route, _ = run_application(args.release)
    outcomes = assertion_outcomes(route)
    selected = outcomes if args.assertion is None else {args.assertion: outcomes[args.assertion]}
    write_junit(args.junit, selected)
    return int("fail" in selected.values())


if __name__ == "__main__":
    raise SystemExit(main())
