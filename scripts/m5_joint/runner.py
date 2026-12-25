import os
import sys
import secrets
from pathlib import Path
import pytest

here = Path(__file__).resolve().parent
root = here.parents[2]
sys.path[:0] = [
    str(Path.cwd()),
    str(root / "yaji/scripts"),
    str(here.parent),
    str(here.parent / "m3_joint"),
]
sys.path.append(os.environ["AGENT_TEST_LIB"])
os.environ["JWT_SECRET"] = secrets.token_hex(32)
os.environ["M5_FD"] = str(os.dup(1))
mode = os.environ["M5_MODE"]
passed = set()


def pytest_collection_modifyitems(items):
    for item in list(items):
        if mode != "all" and item.callspec.params["work"] != mode:
            items.remove(item)


def pytest_runtest_logreport(report):
    if report.failed or report.skipped:
        print("FAIL", report.nodeid.split("::")[-1], report.when, flush=True)
        for ent in getattr(
            getattr(report.longrepr, "reprtraceback", None), "reprentries", ()
        ):
            loc = getattr(ent, "reprfileloc", None)
            if loc:
                print(
                    Path(loc.path).name,
                    loc.lineno,
                    loc.message.split(":")[0][:45]
                    if loc.message.split(":")[0].isidentifier()
                    else "check",
                    flush=True,
                )
    if report.when == "call" and report.passed:
        passed.add(report.nodeid)


def pytest_collectreport(report):
    if report.failed:
        print("FAIL collection", Path(report.nodeid).name, flush=True)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit(2)
    rc = pytest.main(
        [
            "-c",
            "pyproject.toml",
            "-p",
            "no:terminal",
            "-p",
            "no:cacheprovider",
            str(here / "live.py"),
        ],
        plugins=[sys.modules[__name__]],
    )
    if rc or len(passed) != (2 if mode == "all" else 1):
        raise SystemExit(rc or 1)
    print("PASS M5 live", mode, len(passed))
