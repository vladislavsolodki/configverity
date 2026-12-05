import argparse
import os
from pathlib import Path
import subprocess
import tempfile


SCANNER = "github.com/google/osv-scanner/v2/cmd/osv-scanner"
PINS = (
    SCANNER + "@v2.7.1",
    "go.opentelemetry.io/otel@v1.47.0",
    "go.opentelemetry.io/otel/trace@v1.47.0",
    "golang.org/x/crypto@v0.59.0",
)


def build(output):
    environment = {**os.environ, "GOWORK": "off", "GOTOOLCHAIN": "local"}
    target = output.resolve()
    with tempfile.TemporaryDirectory(dir=target.parent) as work:
        staging = Path(work) / "scanner"
        commands = (("mod", "init", "example.invalid/configverity-audit-tools"),
                    ("get", *PINS), ("mod", "verify"),
                    ("build", "-trimpath", "-o", staging, SCANNER))
        for arguments in commands:
            subprocess.run(["go", *arguments], cwd=work, check=True, env=environment)
        os.link(staging, output)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    build(args.output)


if __name__ == "__main__":
    main()
