"""Build and compare native CLI binaries before writing a deterministic archive."""

import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile
import zipfile


ROOT = Path(__file__).resolve().parents[1]


def build(binary, version):
    option = "-X github.com/vladislavsolodki/configverity/internal/cli.Version=" + version
    subprocess.run(["go", "build", "-trimpath", "-buildvcs=false", "-ldflags", option,
                    "-o", binary, "./cmd/configverity"], cwd=ROOT, check=True,
                   env={**os.environ, "CGO_ENABLED": "0"})
    assert subprocess.check_output([binary, "version"], text=True).strip() == version


def archive(path, files, windows):
    if windows:
        with zipfile.ZipFile(path, "x", compression=zipfile.ZIP_DEFLATED) as output:
            for name, content, mode in files:
                entry = zipfile.ZipInfo(name)
                entry.create_system = 3
                entry.external_attr = mode << 16
                output.writestr(entry, content, compress_type=zipfile.ZIP_DEFLATED)
    else:
        with (
            path.open("xb") as file,
            gzip.GzipFile(filename="", mode="wb", fileobj=file, mtime=0) as compressed,
            tarfile.open(fileobj=compressed, mode="w") as output,
        ):
            for name, content, mode in files:
                entry = tarfile.TarInfo(name)
                entry.size, entry.mode, entry.mtime = len(content), mode, 0
                output.addfile(entry, io.BytesIO(content))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--version", default="1.0.0")
    parser.add_argument("--local-candidate", action="store_true", help="Permit a dirty checkout for local verification")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if not re.fullmatch(r"\d+\.\d+\.\d+(?:-[A-Za-z0-9.-]+)?", args.version, flags=re.ASCII):
        parser.error("invalid version")
    platform = json.loads(subprocess.check_output(["go", "env", "-json", "GOOS", "GOARCH", "GOHOSTOS", "GOHOSTARCH"]))
    system, architecture = platform["GOOS"], platform["GOARCH"]
    if (system, architecture) != (platform["GOHOSTOS"], platform["GOHOSTARCH"]):
        parser.error("packaging requires native binary verification")
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    dirty = bool(subprocess.check_output(["git", "status", "--short", "--untracked-files=normal"], cwd=ROOT, text=True))
    # The local escape hatch retains dirty metadata so a working-tree build is distinguishable.
    if dirty and "-" not in args.version and not args.local_candidate:
        parser.error("stable packaging requires a clean revision; use --local-candidate for local verification")
    metadata = {
        "version": args.version, "sourceRevision": revision, "workingTreeChanges": dirty,
        "platform": system, "architecture": architecture,
        "toolchain": subprocess.check_output(["go", "version"], cwd=ROOT, text=True).strip(),
    }
    windows = system == "windows"
    executable = "configverity.exe" if windows else "configverity"
    args.output.mkdir()
    with tempfile.TemporaryDirectory() as first, tempfile.TemporaryDirectory() as second:
        binaries = [Path(folder) / executable for folder in (first, second)]
        for binary in binaries:
            build(binary, args.version)
        first_bytes, second_bytes = [binary.read_bytes() for binary in binaries]
        if first_bytes != second_bytes:
            raise RuntimeError("CLI builds differ")
        files = [(executable, first_bytes, 0o755)]
    for name in ("LICENSE", "THIRD_PARTY_NOTICES.md", "schemas/v1.json"):
        files.append((name, (ROOT / name).read_bytes(), 0o644))
    # Keep links to repository-only files usable from an extracted archive.
    source_url = f"https://github.com/vladislavsolodki/configverity/blob/{revision}/"
    readme = (ROOT / "README.md").read_bytes().decode("utf-8")
    readme = re.sub(r"\]\((?=docs/|(?:CONTRIBUTING|SECURITY)\.md[)#])", f"]({source_url}", readme)
    files.append(("README.md", readme.encode("utf-8"), 0o644))
    files.append(("build.json", (json.dumps(metadata, sort_keys=True, indent=2) + "\n").encode(), 0o644))
    extension = "zip" if windows else "tar.gz"
    package = args.output / f"configverity-{args.version}-{system}-{architecture}.{extension}"
    archive(package, files, windows)
    digest = hashlib.sha256(package.read_bytes()).hexdigest()
    (args.output / "SHA256SUMS").write_text(f"{digest}  {package.name}\n", encoding="ascii", newline="\n")
    print(package)


if __name__ == "__main__":
    main()
