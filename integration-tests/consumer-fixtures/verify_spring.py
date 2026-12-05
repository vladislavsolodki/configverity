import argparse
import json
import os
from pathlib import Path
import subprocess


ROOT = Path(__file__).parent.resolve()
CANARY = "configverity-lab-placeholder-canary"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("output", type=Path)
    parser.add_argument("--java", type=Path, required=True)
    parser.add_argument("--maven-app", type=Path, required=True)
    parser.add_argument("--gradle-app", type=Path, required=True)
    args = parser.parse_args()
    directory = args.output.resolve()
    directory.mkdir(mode=0o700)
    cli = ROOT / "artifacts" / "configverity"
    old_binding = "server.error.include-message"
    new_binding = "spring.web.error.include-message"
    contract = directory / "contract.json"
    contract.write_text(json.dumps({
        "schemaVersion": 1, "kind": "contract", "application": "lab", "environment": "test", "mode": "configuration-only",
        "observations": [
            {"id": "error-message", "kind": "binder", "type": "string", "export": "value", "required": True,
             "bindings": {"previous": old_binding, "candidate": new_binding}},
            {"id": "private-alias", "kind": "environment", "type": "string", "export": "value", "required": False,
             "bindings": {"*": "lab.private-alias"}},
            {"id": "release-default", "kind": "binder", "type": "string", "export": "value", "required": True,
             "bindings": {"*": "lab.release-default"}},
            {"id": "absent-secret", "kind": "environment", "type": "string", "export": "presence", "required": False,
             "bindings": {"*": "lab.absent-secret"}},
        ],
        "rules": [{"id": "expected-error-mode", "observation": "error-message", "operator": "eq", "value": "always"}],
    }))
    snapshots = []
    for release, binding, application in (("previous", old_binding, args.maven_app), ("candidate", new_binding, args.gradle_app)):
        capture = directory / f"{release}-plan.json"
        authorization = directory / f"{release}-authorization.json"
        snapshot = directory / f"{release}-snapshot.json"
        command = [cli, "prepare", contract, release, "-o", capture]
        subprocess.run(command, check=True, timeout=20)
        plan = json.loads(capture.read_bytes())
        authorization.write_text(json.dumps({
            **plan, "kind": "captureAuthorization", "environment": "test",
            "instance": "lab-" + release, "profiles": ["default"],
        }))
        capture_flags = [
            "-Dconfigverity.startup.enabled=true", f"-Dconfigverity.startup.plan={capture}",
            f"-Dconfigverity.startup.authorization={authorization}", f"-Dconfigverity.startup.output={snapshot}",
        ]
        options = ["--lab.private-alias=${LAB_PRIVATE_TOKEN}"]
        environment = {**os.environ, "LAB_PRIVATE_TOKEN": CANARY, "JAVA_HOME": str(args.java.resolve().parent.parent),
                       binding.upper().replace(".", "_").replace("-", ""): "always"}
        if application.suffix == ".jar":
            launch = [args.java, *capture_flags, "-jar", application, *options]
        else:
            libraries = application.parent.parent / "lib" / "*"
            launch = [args.java, *capture_flags, "-cp", libraries,
                      "io.github.vladislavsolodki.configveritylab.ConsumerApplication", *options]
        before_disabled = set(directory.iterdir())
        disabled = [argument for argument in launch if argument != "-Dconfigverity.startup.enabled=true"]
        idle = subprocess.run(disabled, cwd=directory, env=environment, capture_output=True, check=True, timeout=25)
        assert set(directory.iterdir()) == before_disabled
        assert CANARY.encode() not in idle.stdout + idle.stderr
        evidence = subprocess.run(launch, env=environment, capture_output=True, check=True, timeout=25)
        assert CANARY.encode() not in evidence.stdout + evidence.stderr + snapshot.read_bytes()
        captured = json.loads(snapshot.read_bytes())
        states = {item["id"]: item["state"] for item in captured["observations"]}
        assert states == {"error-message": "present", "private-alias": "protected", "release-default": "present",
                          "absent-secret": "missing"}
        selected = {item["id"]: item for item in captured["observations"]}
        assert selected["error-message"]["value"] == "always"
        assert selected["release-default"]["value"] == f"{release}-default"
        subprocess.run([cli, "verify", contract, snapshot, "--format", "json"], check=True, timeout=20)
        snapshots.append(snapshot)
    result = subprocess.run([cli, "compare", contract, *snapshots, "--format", "json"], capture_output=True, timeout=20)
    findings = {item["id"]: item for item in json.loads(result.stdout)["checks"]}
    assert findings["error-message"]["outcome"] == "pass"
    assert findings["private-alias"]["outcome"] == "incomplete" and result.returncode == 1
    assert findings["release-default"]["reason"] == "value-changed"
    summary = {"migration": "equivalent", "protected": "incomplete", "canaryMatches": 0,
               "passedReferenceScenarios": [1, 7, 8, 9, 10, 47, 48]}
    (directory / "outcomes.json").write_text(json.dumps(summary))
    print(json.dumps(summary))


if __name__ == "__main__":
    main()
