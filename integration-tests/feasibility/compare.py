"""Private dotenv inputs used by the matched EnvCause comparator."""


def write_env(path, values):
    path.write_text("".join(f"{key}={value}\n" for key, value in values.items()))


def read_env(path, allowed):
    values = {}
    for assignment in path.read_text().splitlines():
        if not assignment or assignment.startswith("#"):
            continue
        key, value = assignment.split("=", 1)
        if key in values or key not in allowed:
            raise ValueError("unexpected reproduction input")
        values[key] = value
    return values
