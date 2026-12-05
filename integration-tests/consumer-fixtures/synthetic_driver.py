import json
import os
from pathlib import Path
import sys
import time


def target_assertions(mode, fail):
    if mode == "missing":
        return []
    if mode == "skipped":
        return [{"id": "target", "outcome": "skipped"}]
    return [{"id": "target", "outcome": "fail" if fail else "pass"}]


def main():
    mode, location = sys.argv[1:3]
    a, b, c = [os.environ.get(name) == "1" for name in "ABC"]
    if mode == "infrastructure":
        return 2
    fail = {
        "single": a,
        "pair": a and b,
        "non-monotonic": a and (not c or b),
        "interrupt": a,
        "flaky": a,
    }.get(mode, False)
    if mode == "flaky" and a:
        counter = Path(location)
        runs = int(counter.read_text()) + 1 if counter.exists() else 1
        counter.write_text(str(runs))
        fail = runs % 2 == 0
    if mode == "interrupt" and a and not Path(location).exists():
        time.sleep(10)
    assertions = target_assertions(mode, fail)
    document = {"schemaVersion": 1, "kind": "behavioralResult", "experiment": os.environ["CONFIGVERITY_EXPERIMENT"],
                "attempt": os.environ["CONFIGVERITY_ATTEMPT"], "assertions": assertions}
    Path(os.environ["CONFIGVERITY_RESULT"]).write_text(json.dumps(document))
    return int(fail)


if __name__ == "__main__":
    sys.exit(main())
