"""Describe the packaged CLI, collector runtime, and shipped Javadoc assets."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
from urllib.parse import quote
import xml.etree.ElementTree as ET
import zipfile


APACHE_2_0 = "Apache-2.0"
GO_LICENSES = {
    "github.com/inconshreveable/mousetrap": APACHE_2_0,
    "github.com/spf13/cobra": APACHE_2_0,
    "github.com/spf13/pflag": "BSD-3-Clause",
    "go.yaml.in/yaml/v3": "MIT AND Apache-2.0",
    "golang.org/x/net": "BSD-3-Clause",
    "golang.org/x/sys": "BSD-3-Clause",
    "stdlib": "BSD-3-Clause",
}
MAVEN_NS = {"m": "http://maven.apache.org/POM/4.0.0"}
COLLECTOR_CLASSES = "io/github/vladislavsolodki/configverity/"


def sha256(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def component(kind, name, version, reference, license_expression, **fields):
    return {"type": kind, "name": name, "version": version, "bom-ref": reference,
            "licenses": [{"expression": license_expression}], **fields}


def library(name, version, ecosystem, coordinate, license_expression, **fields):
    purl = f"pkg:{ecosystem}/{quote(coordinate, safe='/')}@{quote(version, safe='.-')}"
    return component("library", name, version, purl, license_expression, purl=purl, scope="required", **fields)


def artifact(path, version, reference, kind="file", **fields):
    return component(kind, path.name, version, reference, APACHE_2_0,
                     hashes=[{"alg": "SHA-256", "content": sha256(path)}], **fields)


def cli_components(binary, version):
    build = json.loads(subprocess.check_output(["go", "version", "-m", "-json", binary]))
    if build["Path"] != "github.com/vladislavsolodki/configverity/cmd/configverity":
        raise ValueError("unexpected CLI build identity")
    settings = {setting["Key"]: setting["Value"] for setting in build["Settings"]}
    if settings.get("CGO_ENABLED") != "0":
        raise ValueError("CLI must use the verified pure-Go build configuration")
    reference = f"configverity-cli:{settings['GOOS']}/{settings['GOARCH']}"
    cli = artifact(binary, version, reference, "application",
                   purl=f"pkg:golang/github.com/vladislavsolodki/configverity@{quote(version, safe='.-')}")
    modules = [library("stdlib", build["GoVersion"].removeprefix("go"), "golang", "stdlib", GO_LICENSES["stdlib"])]
    for module in build.get("Deps", []):
        name = module["Path"]
        if "Replace" in module or not module.get("Sum", "").startswith("h1:"):
            raise ValueError(f"unverified Go dependency {name}")
        modules.append(library(name, module["Version"], "golang", name, GO_LICENSES[name],
                               properties=[{"name": "configverity:go:moduleChecksum", "value": module["Sum"]}]))
    modules.extend(toolchain_vendor_components(binary, build["GoVersion"]))
    return cli, modules


def toolchain_vendor_components(binary, version):
    """Resolve linked standard-library vendor packages omitted by Go build metadata."""
    goroot, installed = subprocess.check_output(["go", "env", "GOROOT", "GOVERSION"], text=True).splitlines()
    if installed != version:
        raise ValueError("toolchain vendor inventory requires the Go version used to build the CLI")
    symbols = subprocess.check_output(["go", "tool", "nm", binary])
    inventory = Path(goroot, "src", "vendor", "modules.txt").read_text(encoding="utf-8")
    for name, vendor_version in re.findall(r"^# (\S+) (v\S+)$", inventory, re.MULTILINE):
        if f" vendor/{name}/".encode() in symbols:
            yield library(name, vendor_version, "golang", name, GO_LICENSES[name])


def collector_dependencies(directory, filename, version):
    pom = directory / (filename + ".pom")
    module = directory / (filename + ".module")
    metadata = json.loads(module.read_bytes())
    runtime, = (variant for variant in metadata["variants"] if variant["name"] == "runtimeElements")
    declared = [(item["group"], item["module"], item["version"]["requires"]) for item in runtime.get("dependencies", [])]
    project = ET.parse(pom).getroot()
    model = tuple(project.findtext(f"m:{field}", namespaces=MAVEN_NS) for field in ("groupId", "artifactId", "version"))
    after_publication = [(item.findtext("m:groupId", namespaces=MAVEN_NS), item.findtext("m:artifactId", namespaces=MAVEN_NS),
                          item.findtext("m:version", namespaces=MAVEN_NS), item.findtext("m:scope", namespaces=MAVEN_NS))
                         for item in project.findall("m:dependencies/m:dependency", MAVEN_NS)]
    expected = [(group, name, revision, "runtime") for group, name, revision in declared]
    if model != ("io.github.vladislavsolodki", "configverity-spring-boot", version) or after_publication != expected:
        raise ValueError("collector publication metadata disagrees")
    if len(declared) != 1 or declared[0][:2] != ("com.google.code.gson", "gson"):
        raise ValueError("unexpected collector runtime dependencies")
    group, name, revision = declared[0]
    jar = directory / (filename + ".jar")
    published, = runtime["files"]
    if published["name"] != jar.name or published["sha256"] != sha256(jar):
        raise ValueError("collector JAR differs from publication metadata")
    with zipfile.ZipFile(jar) as archive:
        entries = archive.namelist()
        if {"META-INF/LICENSE", "META-INF/spring.factories"} - set(entries) or any(
                name.endswith(".jar") or name.endswith(".class") and not name.startswith(COLLECTOR_CLASSES) for name in entries):
            raise ValueError("collector JAR contains unexpected dependencies or lacks required resources")
    return jar, pom, module, library(name, revision, "maven", f"{group}/{name}", APACHE_2_0, group=group)


def runtime_annotations(tree_path, version, gson):
    tree = json.loads(tree_path.read_bytes())
    collector, = tree["children"]
    runtime_gson, = collector["children"]
    annotation, = runtime_gson["children"]
    expected = [("io.github.vladislavsolodki", "configverity-spring-boot", "compile"),
                (gson["group"], gson["name"], "runtime"), ("com.google.errorprone", "error_prone_annotations", "runtime")]
    actual = [(node["groupId"], node["artifactId"], node["scope"]) for node in (collector, runtime_gson, annotation)]
    if actual != expected or collector["version"] != version or runtime_gson["version"] != gson["version"] or annotation.get("children"):
        raise ValueError("resolved collector runtime differs from publication metadata")
    return library(annotation["artifactId"], annotation["version"], "maven",
                   f"{annotation['groupId']}/{annotation['artifactId']}", APACHE_2_0, group=annotation["groupId"])


def javadoc_dependencies(path):
    with zipfile.ZipFile(path) as archive:
        resources = {
            "jquery": ("legal/jquery.md", r"## jQuery v([0-9.]+)", "npm", "MIT"),
            "jquery-ui": ("legal/jqueryUI.md", r"## jQuery UI v([0-9.]+)", "npm", "MIT"),
            "dejavu-fonts": ("legal/dejavufonts.md", r"## DejaVu fonts v([0-9.]+)", "generic", "Bitstream-Vera AND LicenseRef-Arev"),
        }
        for name, (entry, heading, ecosystem, license_expression) in resources.items():
            content = archive.read(entry).decode()
            match = re.match(heading, content)
            if not match:
                raise ValueError(f"unidentified Javadoc resource {name}")
            yield library(name, match[1], ecosystem, name, license_expression)


def assemble(binary, collector, runtime_tree, version):
    cli, cli_deps = cli_components(binary, version)
    filename = "configverity-spring-boot-" + version
    jar, pom, module, gson = collector_dependencies(collector, filename, version)
    annotations = runtime_annotations(runtime_tree, version, gson)
    javadoc = collector / (filename + "-javadoc.jar")
    documentation_deps = list(javadoc_dependencies(javadoc))
    library_jar = artifact(jar, version, "configverity-collector", "library")
    docs_jar = artifact(javadoc, version, "configverity-collector-javadoc")
    source_jar = artifact(collector / (filename + "-sources.jar"), version, "configverity-collector-sources")
    files = [cli, library_jar, docs_jar, source_jar,
             artifact(pom, version, "configverity-collector-pom"), artifact(module, version, "configverity-collector-module")]
    parent = component("application", "ConfigVerity distribution", version, "configverity-distribution", APACHE_2_0)
    children = [(parent, files), (cli, cli_deps), (library_jar, [gson]), (gson, [annotations]), (docs_jar, documentation_deps)]
    components = files + cli_deps + [gson, annotations] + documentation_deps
    graph = [{"ref": source["bom-ref"], "dependsOn": sorted(target["bom-ref"] for target in targets)}
             for source, targets in children]
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "metadata": {"component": parent}, "components": sorted(components, key=lambda row: row["bom-ref"]),
            "dependencies": sorted(graph, key=lambda row: row["ref"])}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--collector", type=Path, required=True)
    parser.add_argument("--runtime-tree", type=Path, required=True)
    parser.add_argument("--version", help="Artifact version; defaults to the packaged CLI version")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    version = args.version or subprocess.check_output([args.cli.resolve(), "version"], text=True).strip()
    result = assemble(args.cli, args.collector, args.runtime_tree, version)
    with args.output.open("x", encoding="utf-8") as sink:
        json.dump(result, sink, indent=2)
        sink.write("\n")


if __name__ == "__main__":
    main()
