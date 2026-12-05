import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path


result = Path(os.environ["CONFIGVERITY_RESULT"])
source = Path(sys.argv[1])
with tempfile.TemporaryDirectory(dir=result.parent) as work:
    directory = Path(work)
    wrapper = directory / "git"
    wrapper.write_text('GIT_AUTHOR_NAME="$CV_AUTHOR" exec "$CONFIGVERITY_ARTIFACT" -c "init.defaultBranch=$CV_BRANCH" "$@"\n')
    wrapper.chmod(0o700)
    environment = dict(os.environ, GIT_TEST_INSTALLED=work, TEST_OUTPUT_DIRECTORY=work)
    test = subprocess.run(["/bin/sh", "t0001-init.sh", "--run=57"], cwd=source / "t",
                          env=environment, capture_output=True, text=True, check=False)
    lines = test.stdout.splitlines()
    title = "57 - overridden default initial branch name (config)"
    status = {0: ("ok", "pass"), 1: ("not ok", "fail")}.get(test.returncode)
    if status is None or lines.count(f"{status[0]} {title}") != 1:
        sys.exit(3)

result.write_text(json.dumps({"kind": "behavioralResult", "schemaVersion": 1,
                             "experiment": os.environ["CONFIGVERITY_EXPERIMENT"],
                             "attempt": os.environ["CONFIGVERITY_ATTEMPT"],
                             "assertions": [{"id": "initial-branch", "outcome": status[1]}]}))
