import json
import os
from pathlib import Path
import subprocess
import sys


def main():
    result = subprocess.run([sys.executable, os.environ["CONFIGVERITY_ARTIFACT"]], capture_output=True, timeout=5)
    if result.returncode != 0:
        return 2
    valid = result.stdout.strip() == b"approved"
    output = {"schemaVersion": 1, "kind": "behavioralResult", "experiment": os.environ["CONFIGVERITY_EXPERIMENT"],
              "attempt": os.environ["CONFIGVERITY_ATTEMPT"],
              "assertions": [{"id": "checkout-approved", "outcome": "pass" if valid else "fail"}]}
    Path(os.environ["CONFIGVERITY_RESULT"]).write_text(json.dumps(output))
    return int(not valid)


if __name__ == "__main__":
    sys.exit(main())
