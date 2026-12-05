import ast
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parent


def active_lines(source):
    return sum(bool(line.strip()) and not line.lstrip().startswith("#") for line in source.splitlines())


def function_counts(file, names):
    source = (ROOT / file).read_text(encoding="utf-8")
    nodes = {node.name: node for node in ast.parse(source).body if isinstance(node, ast.FunctionDef)}
    return {name: active_lines(ast.get_source_segment(source, nodes[name])) for name in names}


def main():
    shared_files = ("final_benchmark_fixture.py", "inputs.json")
    shared = {name: active_lines((ROOT / name).read_text(encoding="utf-8")) for name in shared_files}
    native = function_counts("final_benchmark.py", ("native_declarations", "native_command_runner", "native_run"))
    scripted = function_counts("final_benchmark.py", ("comparator_run",))
    scripted.update(function_counts("compare.py", ("write_env", "read_env")))
    policy_functions = ("trace_records", "status", "window", "duration_ns", "permanent", "cell_status", "decision",
                        "script_matrix", "isolation_outcomes", "verify_reduction", "envcause_isolation", "replay")
    scripted.update(function_counts("final_benchmark_comparator.py", policy_functions))
    shared_total = sum(shared.values())
    native_total = shared_total + sum(native.values())
    scripted_total = shared_total + sum(scripted.values())
    report = {"shared": shared, "configverity": native, "scriptedEnvCause": scripted, "configverityTotal": native_total,
              "scriptedEnvCauseTotal": scripted_total, "configverityReductionPercent": 100 * (1 - native_total / scripted_total)}
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
