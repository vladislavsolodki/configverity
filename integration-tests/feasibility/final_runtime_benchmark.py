import argparse
import json
from pathlib import Path
import subprocess
import time
import zipfile

from final_benchmark_fixture import digest, document, write


MAIN_CLASS = "io.github.vladislavsolodki.configverity.feasibility.RuntimeComparison"
SOURCE = Path(__file__).parent.joinpath(*MAIN_CLASS.split(".")).with_suffix(".java")
OLD_PROPERTY = "server.error.include-message"
NEW_PROPERTY = "spring.web.error.include-message"
OBSERVATIONS = [("message", "binder", "string", {"previous": OLD_PROPERTY, "candidate": NEW_PROPERTY}),
                ("window", "binder", "duration", {"*": "bench.window"}),
                ("scope", "binder", "string", {"*": "bench.scope"}),
                ("configured", "binder", "integer", {"*": "bench.pool.configured"}),
                ("used", "componentSetting", "integer", {"*": "bench.pool.used"})]


def run(command, expected=0):
    result = subprocess.run(command, capture_output=True, timeout=30)
    if result.returncode != expected:
        raise RuntimeError(f"runtime benchmark expected {expected}, received {result.returncode}: {result.stderr.decode()[-1500:]}")
    return result.stdout


def package_libraries(arguments, output):
    previous = output / "previous-libs"
    previous.mkdir()
    with zipfile.ZipFile(arguments.maven_app) as archive:
        for name in archive.namelist():
            base = Path(name).name
            if name.startswith("BOOT-INF/lib/") and base.endswith(".jar") and not base.startswith("configverity-spring-boot-"):
                (previous / base).write_bytes(archive.read(name))
    candidate = sorted(path for path in arguments.gradle_libraries.glob("*.jar")
                       if not path.name.startswith(("configverity-spring-boot-", "configverity-lab-spring")))
    return {"previous": sorted(previous.glob("*.jar")), "candidate": candidate}


def declarations(cli, directory):
    specs = [{"id": identity, "kind": kind, "type": kind_type, "export": "value", "required": True, "bindings": bindings}
             for identity, kind, kind_type, bindings in OBSERVATIONS]
    content = document("contract", application="runtime-benchmark", environment="benchmark", mode="configuration-only",
                       observations=specs, rules=[{"id": "pool-setting", "operator": "sameAs", "observation": "used", "other": "configured"}])
    contract = write(directory / "contract.json", content)
    capture = {}
    for release in ("previous", "candidate"):
        plan = directory / (release + "-plan.json")
        run([cli, "prepare", contract, release, "--output", plan])
        permission = {**json.loads(plan.read_bytes()), "kind": "captureAuthorization", "environment": "benchmark",
                      "instance": "runtime-fixture", "profiles": ["default"]}
        capture[release] = (plan, write(directory / (release + "-authorization.json"), permission))
    return contract, capture


def cases():
    return (("previous", "baseline", OLD_PROPERTY, "1s", 8), ("candidate", "defective", NEW_PROPERTY, "1000ms", 4),
            ("candidate", "corrected", NEW_PROPERTY, "1000ms", 8))


def collect(arguments, directory, libraries, mode, capture):
    outputs = {}
    for release, scenario, key, window, used in cases():
        output = directory / (mode + "-" + scenario + ".txt")
        classes = directory / "classes"
        native_library = [arguments.collector] if mode == "configverity" else []
        classpath = ":".join(map(str, [classes, *libraries[release], *native_library]))
        plan, authorization = capture.get(release, ("unused", "unused"))
        application_args = [f"--{key}=always", f"--bench.window={window}", "--bench.pool.configured=8", f"--bench.pool.actual={used}"]
        if release == "candidate":
            application_args.append("--bench.scope=stable")
        run([arguments.java, "-cp", classpath, MAIN_CLASS, mode, release, output, plan, authorization, key, *application_args])
        outputs[scenario] = output
    return outputs


def native_results(cli, contract, outputs):
    comparison = json.loads(run([cli, "compare", contract, outputs["baseline"], outputs["defective"], "--format", "json"], expected=1))
    failure = json.loads(run([cli, "verify", contract, outputs["defective"], "--format", "json"], expected=1))
    fixed = json.loads(run([cli, "verify", contract, outputs["corrected"], "--format", "json"]))
    checks = {check["id"]: check for check in comparison["checks"]}
    return {"renamedPropertyEquivalent": checks["message"]["outcome"] == "pass",
            "typedDurationEquivalent": checks["window"]["outcome"] == "pass",
            "provenanceChange": checks["scope"]["reason"] == "source-changed",
            "componentDifference": checks["used"]["reason"] == "value-changed",
            "componentMismatchRejected": failure["outcome"] == "violation", "correctedComponentPassed": fixed["outcome"] == "pass"}


def spring_results(outputs):
    previous, defective, corrected = [outputs[name].read_text(encoding="utf-8").splitlines()
                                      for name in ("baseline", "defective", "corrected")]
    return {"renamedPropertyEquivalent": previous[0] == defective[0] == "always",
            "typedDurationEquivalent": int(previous[1]) == int(defective[1]) == 1000000000,
            "provenanceChange": previous[2] == defective[2] and previous[3] != defective[3],
            "componentDifference": int(previous[5]) != int(defective[5]),
            "componentMismatchRejected": int(defective[4]) != int(defective[5]),
            "correctedComponentPassed": int(corrected[4]) == int(corrected[5])}


def main():
    parser = argparse.ArgumentParser()
    for name in ("cli", "java", "collector", "maven-app", "gradle-libraries"):
        parser.add_argument("--" + name, required=True, type=Path)
    parser.add_argument("output", type=Path)
    arguments = parser.parse_args()
    for key, path in vars(arguments).items():
        setattr(arguments, key, path.resolve())
    directory = arguments.output
    directory.mkdir(mode=0o700)
    libraries = package_libraries(arguments, directory)
    classes = directory / "classes"
    classes.mkdir()
    compiler = arguments.java.with_name("javac")
    classpath = ":".join(map(str, [*libraries["previous"], arguments.collector]))
    run([compiler, "--release", "21", "-cp", classpath, "-d", classes, SOURCE])
    start = time.monotonic()
    contract, capture = declarations(arguments.cli, directory)
    native = native_results(arguments.cli, contract, collect(arguments, directory, libraries, "configverity", capture))
    elapsed_native = time.monotonic() - start
    start = time.monotonic()
    spring = spring_results(collect(arguments, directory, libraries, "spring", {}))
    elapsed_spring = time.monotonic() - start
    if native != spring or not all(native.values()):
        raise ValueError(f"runtime scenario mismatch: ConfigVerity {native}, Spring {spring}")
    summary = {"configverity": native, "spring": spring, "configveritySeconds": elapsed_native, "springSeconds": elapsed_spring,
               "artifactDigests": {"mavenApplication": digest(arguments.maven_app.read_bytes()),
                                   "collector": digest(arguments.collector.read_bytes()), "cli": digest(arguments.cli.read_bytes()),
                                   "springLibraries": {release: {path.name: digest(path.read_bytes()) for path in files}
                                                       for release, files in libraries.items()}}}
    write(directory / "outcomes.json", summary)
    print(json.dumps({key: value for key, value in summary.items() if key != "artifactDigests"}))


if __name__ == "__main__":
    main()
