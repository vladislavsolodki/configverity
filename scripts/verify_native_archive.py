import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tarfile
import tempfile
import zipfile


CONTRACT_FILE = "configverity.yml"


def verify_checksum(directory):
    checksum, name = (directory / "SHA256SUMS").read_text(encoding="ascii").strip().split("  ")
    if Path(name).name != name:
        raise ValueError("unexpected archive path in checksum file")
    archive = directory / name
    with archive.open("rb") as source:
        if hashlib.file_digest(source, "sha256").hexdigest() != checksum:
            raise ValueError("native archive checksum mismatch")
    return archive


def extract_cli(archive, directory, system):
    executable = "configverity.exe" if system == "windows" else "configverity"
    required = {executable, "build.json", "LICENSE", "THIRD_PARTY_NOTICES.md"}
    if system == "windows":
        with zipfile.ZipFile(archive) as package:
            verify_contents(package.namelist(), required)
            for name in sorted(required):
                package.extract(name, directory)
    else:
        with tarfile.open(archive, "r:gz") as package:
            verify_contents(package.getnames(), required)
            for name in sorted(required):
                package.extract(name, directory, filter="data")
    for name in ("LICENSE", "THIRD_PARTY_NOTICES.md"):
        source = Path(__file__).resolve().parents[1] / name
        if (directory / name).read_bytes() != source.read_bytes():
            raise ValueError(f"archive legal document differs from source: {name}")
    return directory / executable


def verify_contents(names, required):
    """Require one copy of each distribution file and the consolidated legal layout."""
    if len(set(names)) != len(names) or not required.issubset(names):
        raise ValueError("archive has duplicate or missing distribution entries")
    if any(name.startswith("licenses/") for name in names):
        raise ValueError("archive uses superseded separate license files")


def run(binary, *arguments, status=0):
    result = subprocess.run([binary, *arguments], cwd=binary.parent, capture_output=True, text=True, timeout=30)
    if result.returncode != status:
        raise ValueError(f"{arguments[0]} returned {result.returncode} instead of {status}\n{result.stderr}")
    return result.stdout.strip()


def verify_archive(directory, system, architecture):
    archive = verify_checksum(directory)
    with tempfile.TemporaryDirectory() as working:
        binary = extract_cli(archive, Path(working), system)
        metadata = json.loads(binary.with_name("build.json").read_bytes())
        if (metadata["platform"], metadata["architecture"]) != (system, architecture):
            raise ValueError("archive platform does not match the hosted check")
        if run(binary, "version") != metadata["version"]:
            raise ValueError("native archive version mismatch")
        run(binary, "init")
        run(binary, "validate", CONTRACT_FILE)
        run(binary, "matrix", "plan", CONTRACT_FILE, "--output", "plan.json")
        report = json.loads(run(binary, "matrix", "verify", CONTRACT_FILE, "plan.json", "--format", "json", status=2))
        if report["mode"] != "behavior-only" or report["outcome"] != "incomplete":
            raise ValueError("native offline verifier accepted missing results")
        print(f"Verified {metadata['version']} on {system} {architecture}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("archive_directory", type=Path)
    parser.add_argument("--system", choices=("linux", "windows", "darwin"), required=True)
    parser.add_argument("--architecture", choices=("amd64", "arm64"), required=True)
    args = parser.parse_args()
    verify_archive(args.archive_directory, args.system, args.architecture)


if __name__ == "__main__":
    main()
