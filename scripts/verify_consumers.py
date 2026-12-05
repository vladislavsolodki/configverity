"""Install the staged collector and exercise the 58-case external consumer contract."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET


ROOT = Path(__file__).resolve().parents[1]


def stage_verification_metadata(spring, staging):
    """Use fixture pins when provided, or extend the shared pins with checked staged artifacts."""
    target = spring / "gradle" / "verification-metadata.xml"
    if target.exists():
        return
    gradle = ROOT / "collectors" / "spring-boot" / "gradle"
    metadata = ET.parse(gradle / target.name)
    namespace = "https://schema.gradle.org/dependency-verification"
    ET.register_namespace("", namespace)
    components = metadata.getroot().find(f"{{{namespace}}}components")
    group, name, version = "io.github.vladislavsolodki", "configverity-spring-boot", "1.0.0"
    component = ET.SubElement(components, f"{{{namespace}}}component", group=group, name=name, version=version)
    directory = staging.joinpath(*group.split("."), name, version)
    for suffix in ("jar", "module", "pom"):
        item = directory / f"{name}-{version}.{suffix}"
        expected = item.with_suffix(f".{suffix}.sha256").read_text(encoding="ascii").strip()
        checksum = hashlib.sha256(item.read_bytes()).hexdigest()
        if checksum != expected:
            raise RuntimeError(f"staged collector checksum mismatch: {item.name}")
        artifact = ET.SubElement(component, f"{{{namespace}}}artifact", name=item.name)
        ET.SubElement(artifact, f"{{{namespace}}}sha256", value=checksum)
    target.parent.mkdir(exist_ok=True)
    metadata.write(target, encoding="UTF-8", xml_declaration=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--previous", type=Path, required=True)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--maven-repository", type=Path, required=True)
    parser.add_argument("--maven", default="mvn")
    parser.add_argument("--java-home", type=Path, required=True)
    parser.add_argument("--fixtures", type=Path, default=ROOT / "integration-tests" / "consumer-fixtures")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    location = args.output.resolve()
    ignored = shutil.ignore_patterns(".git", ".gradle", "__pycache__", "artifacts", "results", "target", "build",
                                    "maven-cache", "gradle-cache")
    shutil.copytree(args.fixtures.resolve(), location, ignore=ignored)
    artifacts = location / "artifacts"
    artifacts.mkdir()
    for path, target in ((args.cli, "configverity"), (args.previous, "routing-previous.jar"), (args.candidate, "routing-candidate.jar")):
        shutil.copy2(path, artifacts / target)
    environment = {**os.environ, "JAVA_HOME": str(args.java_home.resolve())}
    results = location / "results"
    results.mkdir()
    for test in ("black_box", "protocol", "isolation"):
        subprocess.run([sys.executable, f"verify_{test}.py", results / test], cwd=location, check=True, env=environment)
    spring = location / "spring"
    stage = args.maven_repository.resolve()
    stage_verification_metadata(spring, stage)
    subprocess.run([args.maven, "-C", "-B", "-q", f"-Dmaven.repo.local={location / 'maven-cache'}",
                    f"-DconfigverityRepository={stage.as_uri()}", "package"], cwd=spring, env=environment, check=True)
    wrapper = ROOT / "collectors" / "spring-boot" / "gradlew"
    gradle_environment = {**environment, "GRADLE_USER_HOME": str(location / "gradle-cache")}
    subprocess.run([wrapper, "--no-daemon", "--dependency-verification", "strict",
                    f"-PconfigverityRepository={stage.as_uri()}", "installDist"], cwd=spring,
                   env=gradle_environment, check=True)
    subprocess.run([sys.executable, "verify_spring.py", results / "spring",
                    "--java", args.java_home.resolve() / "bin" / "java",
                    "--maven-app", spring / "target" / "consumer-0.0.1-SNAPSHOT.jar",
                    "--gradle-app", spring / "build" / "install" / "configverity-lab-spring" / "bin" / "configverity-lab-spring"],
                   cwd=location, check=True, env=environment)
    passed = {case for path in results.glob("*/outcomes.json")
              for case in json.loads(path.read_text())["passedReferenceScenarios"]}
    if passed != set(range(1, 59)):
        raise RuntimeError(f"unverified scenarios: {sorted(set(range(1, 59)) - passed)}")
    print("All 58 consumer scenarios passed")


if __name__ == "__main__":
    main()
