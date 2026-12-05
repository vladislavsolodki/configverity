import argparse
import hashlib
import json
import os
import secrets
import subprocess
import tarfile
import time
from pathlib import Path


FIXTURE = Path(__file__).resolve().parent
CONTRACT_FILE = "configverity.yml"
RUNNER_FILE = "runner.json"
POLICY_FILE = "policy.json"


def install(archive, directory):
    checksum = next(line.split()[0] for line in archive.with_name("SHA256SUMS").read_text().splitlines()
                    if line.split()[-1].lstrip("*") == archive.name)
    observed = hashlib.sha256(archive.read_bytes()).hexdigest()
    if observed != checksum:
        raise ValueError("CLI archive checksum mismatch")
    directory.mkdir()
    with tarfile.open(archive, "r:gz") as contents:
        contents.extractall(directory, filter="data")
    return directory / "configverity", checksum


def command(cli, directory, arguments, expected, environment=None):
    execution = subprocess.run([cli, *arguments], cwd=directory, env=environment,
                               text=True, capture_output=True, check=False)
    if execution.returncode != expected:
        raise RuntimeError(f"{arguments[0]} returned {execution.returncode}, expected {expected}")


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def diagnosis(cli, directory, environment, name, expected, *options):
    arguments = ["diagnose", "--contract", CONTRACT_FILE, "--runner", RUNNER_FILE,
                 "--format", "json", "--output", name, *options]
    command(cli, directory, arguments, expected, environment)
    return json.loads((directory / name).read_bytes())


def checked_run(args):
    start = time.perf_counter()
    args.output.mkdir()
    cli, checksum = install(args.archive, args.output / "installation")
    installed = time.perf_counter()
    trials = args.output / "trials"
    trials.mkdir()
    command(cli, trials, ["init"], 0)
    command(cli, trials, ["validate", CONTRACT_FILE], 0)
    command(cli, trials, ["diagnose", "--contract", CONTRACT_FILE, "--runner", "runner.yml",
                          "--format", "json", "--output", "starter.json"], 2)
    starter = json.loads((trials / "starter.json").read_bytes())
    require(starter["matrix"]["outcome"] == "pass" and "releaseGate" not in starter, "starter matrix did not pass")
    (trials / CONTRACT_FILE).write_bytes((FIXTURE / CONTRACT_FILE).read_bytes())
    (trials / POLICY_FILE).write_bytes((FIXTURE / POLICY_FILE).read_bytes())
    runner = (FIXTURE / RUNNER_FILE).read_text().replace("/absolute/git_test_driver.py", str(FIXTURE / "git_test_driver.py"))
    (trials / RUNNER_FILE).write_text(runner.replace("/absolute/git-2.43.0", str(args.git)))
    canary = "protected-git-" + secrets.token_urlsafe(16)
    environment = dict(os.environ, CV_PRIMARY="nmb", CV_LEGACY="nmb",
                       CV_AUTHOR_BASELINE="fixture-author", CV_AUTHOR_MIGRATED=canary)
    authored = time.perf_counter()
    smoke = diagnosis(cli, trials, environment, "smoke.json", 2)
    require(smoke["outcome"] == "incomplete" and smoke["matrix"]["outcome"] == "pass" and "releaseGate" not in smoke,
            "matrix-only command did not preserve the missing release gate")
    first = time.perf_counter()
    policy = ("--policy", POLICY_FILE)
    environment["CV_LEGACY"] = "legacy"
    regression = diagnosis(cli, trials, environment, "regression.json", 1, *policy, "--isolate", "--replay")
    require(regression["mode"] == "behavior-only" and regression["releaseGate"]["outcome"] == "violation",
            "release gate did not preserve the behavioral violation")
    require(regression["matrix"]["paths"] == {"migrate": "violation", "retain": "pass"}, "unexpected deployment paths")
    isolation = regression["isolation"]
    require(isolation["outcome"] == "verified_1_minimal" and isolation["retained"] == ["env.CV_BRANCH"],
            "isolation did not confirm the expected 1-minimal set")
    require(regression["replay"]["outcome"] == "reproduced", "protected replay did not reproduce the Git assertion")
    reproduced = time.perf_counter()
    environment["CV_LEGACY"] = "nmb"
    corrected = diagnosis(cli, trials, environment, "corrected.json", 0, *policy)
    require(corrected["releaseGate"]["outcome"] == "pass", "the corrected Git configuration did not pass")
    require("isolation" not in corrected and "replay" not in corrected, "unrequested diagnosis work ran")
    files = [path for path in trials.rglob("*") if path.is_file()]
    require(not any(canary.encode() in path.read_bytes() for path in files), "protected canary found in evidence")
    return {"archiveSha256": checksum, "installSeconds": installed - start, "preparedSetupSeconds": authored - installed,
            "firstExperimentSeconds": first - authored, "diagnosisAndReplaySeconds": reproduced - first,
            "totalSeconds": time.perf_counter() - start, "matrixWithoutPolicy": smoke["matrix"]["outcome"],
            "regressionGate": regression["releaseGate"]["outcome"], "correctedGate": corrected["releaseGate"]["outcome"],
            "minimizedChanges": regression["isolation"]["retained"], "replay": regression["replay"]["outcome"],
            "scannedFiles": len(files), "canaryMatches": 0}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--archive", required=True, type=Path)
    parser.add_argument("--git", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    args.archive, args.git, args.output = [path.resolve() for path in (args.archive, args.git, args.output)]
    report = checked_run(args)
    (args.output / "measurements.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report))


if __name__ == "__main__":
    main()
