"""Print only fixed evidence lines, test labels and traceback locations."""

import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path.cwd()))
sys.path.append(os.environ["AGENT_TEST_LIB"])
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "m3_joint"))
MODE = os.environ["M4_MODE"]
passed = set()
selected = {}
required = {
    (m, a)
    for m in ("central", "direct")
    if MODE in ("all", m)
    for a in ("manual", "auto")
}


def pytest_collection_modifyitems(items):
    for item in list(items):
        params = item.callspec.params
        if (params["work"], params["approval"]) not in required:
            items.remove(item)
        else:
            selected[item.nodeid] = (params["work"], params["approval"])


def pytest_runtest_logreport(report):
    if report.failed or report.skipped:
        print("FAIL", report.nodeid.split("::")[-1], report.when, flush=True)
        trace = getattr(report.longrepr, "reprtraceback", None)
        for entry in getattr(trace, "reprentries", ()):
            loc = getattr(entry, "reprfileloc", None)
            if loc:
                print(Path(loc.path).name, loc.lineno, flush=True)
    if report.when == "call" and report.passed:
        passed.add(selected[report.nodeid])


def pytest_collectreport(report):
    if report.failed:
        print("FAIL test collection", Path(report.nodeid).name, flush=True)


if __name__ == "__main__":
    os.environ["M4_FD"] = str(os.dup(1))
    result = pytest.main(
        [
            "-c",
            "pyproject.toml",
            "-p",
            "no:terminal",
            "-p",
            "no:cacheprovider",
            "--capture=fd",
            str(HERE / "live.py"),
        ],
        plugins=[sys.modules[__name__]],
    )
    if result or passed != required:
        raise SystemExit(result or 1)
    print(f"PASS M4 {MODE} product runs {len(passed)}/{len(required)}")
