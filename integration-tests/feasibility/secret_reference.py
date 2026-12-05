import os
from pathlib import Path

from driver import main


SECRET_KEY = "FIXTURE_ROUTING_SECRET"
REFERENCE = "reference.routing-secret"
REFERENCE_FILE = "ROUTING_REFERENCE_FILE"


def resolve(values, path):
    if values.get(SECRET_KEY) != REFERENCE:
        return values
    token = path.read_text(encoding="utf-8")
    return {**values, SECRET_KEY: token, "FEASIBILITY_PRIVATE_TOKEN": token}


if __name__ == "__main__":
    os.environ.update(resolve(os.environ, Path(os.environ[REFERENCE_FILE])))
    raise SystemExit(main())
