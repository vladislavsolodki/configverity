import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
import urllib.request
import xml.etree.ElementTree as ET


def observe():
    java = str(Path(os.environ["JAVA_HOME"]) / "bin" / "java")
    jar = os.environ["CONFIGVERITY_ARTIFACT"]
    with (
        tempfile.TemporaryFile() as logs,
        subprocess.Popen([java, "-jar", jar], stdout=logs, stderr=logs) as server,
    ):
        try:
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline and server.poll() is None:
                port = re.search(rb"Tomcat started on port (\d+)", os.pread(logs.fileno(), 262144, 0))
                if port:
                    with urllib.request.urlopen(f"http://127.0.0.1:{int(port.group(1))}/route", timeout=5) as response:
                        return response.read(64).decode("utf-8")
                time.sleep(0.05)
            raise RuntimeError("application did not start")
        finally:
            if server.poll() is None:
                server.terminate()
                try:
                    server.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.wait(timeout=2)


def main():
    route = observe()
    outcomes = {"route.contract": route == "ok", "route.interaction": route != "interaction-failed"}
    suite = ET.Element("testsuite", name="routing")
    for name, result in outcomes.items():
        case = ET.SubElement(suite, "testcase", classname="routing", name=name)
        if not result:
            ET.SubElement(case, "failure")
    ET.ElementTree(suite).write(os.environ["CONFIGVERITY_JUNIT"], encoding="utf-8")
    return int(not all(outcomes.values()))


if __name__ == "__main__":
    sys.exit(main())
