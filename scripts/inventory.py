"""Inventory declared dependency coordinates for the source-level security check."""

import argparse
import json
from pathlib import Path
import subprocess


ROOT = Path(__file__).resolve().parents[1]


def go_modules():
    remaining = subprocess.check_output(["go", "list", "-m", "-json", "all"], cwd=ROOT, text=True)
    decoder = json.JSONDecoder()
    while remaining.strip():
        remaining = remaining.lstrip()
        module, end = decoder.raw_decode(remaining)
        remaining = remaining[end:]
        if not module.get("Main"):
            path, version = module["Path"], module["Version"]
            yield ("golang", "", path, version, "required")


def java_modules():
    collector = ROOT / "collectors" / "spring-boot" / "gradle" / "locks"
    scopes = {}
    for path in sorted(collector.glob("*.lockfile")):
        for line in path.read_text().splitlines():
            if line.startswith("#") or line.startswith("empty=") or not line:
                continue
            package, configurations = line.split("=", 1)
            group, artifact, version = package.split(":")
            runtime = bool({"runtimeClasspath", "compileClasspath"} & set(configurations.split(",")))
            key = (group, artifact, version)
            scopes[key] = scopes.get(key, False) or runtime
    for (group, artifact, version), runtime in scopes.items():
        yield ("maven", group, artifact, version, "required" if runtime else "optional")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--version", default="1.0.0")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    components = []
    for ecosystem, group, name, version, scope in sorted([*go_modules(), *java_modules()]):
        coordinate = f"{group}/{name}" if group else name
        reference = f"pkg:{ecosystem}/{coordinate}@{version}"
        component = {"type": "library", "name": name, "version": version, "purl": reference,
                     "bom-ref": reference, "scope": scope}
        if group:
            component["group"] = group
        components.append(component)
    output = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
              "metadata": {"component": {"type": "application", "name": "ConfigVerity", "version": args.version}},
              "components": components}
    with args.output.open("x", encoding="utf-8") as file:
        json.dump(output, file, indent=2)
        file.write("\n")
    print(f"{len(components)} resolved components")


if __name__ == "__main__":
    main()
