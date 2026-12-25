"""Check immutable fixture copies, run a trusted local driver and validate its evidence."""

import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CHECKS = """a_yaji a_knowledge b_yaji b_knowledge_denied shared_member independent_members
knowledge_acl instance_rotation client_revoke instance_disable capability_revoke
write_family_stop global_disable offline_delivery reconciliation restore_denied
upgrade same_head_rollback oauth_consent""".split()
FILES = {
    "ai-cloud": "backend/tests/fixtures/m5.json",
    "yaji": "backend/internal/api/testdata/oiam-m5.json",
}
PRODUCTS = {
    "ai-cloud": "real",
    "yaji": "real",
    "example-assistant": "reference",
    "example-knowledge": "reference",
}


def unique(items):
    if len(dict(items)) != len(items):
        raise ValueError
    return dict(items)


def valid(raw, mode, manifest, heads):
    try:
        report = json.loads(raw, object_pairs_hook=unique)
        expected = CHECKS + (
            ["source_handoff"]
            if mode == "central"
            else [
                "no_platform_process",
                "no_platform_config",
                "no_platform_db",
                "no_platform_traffic",
            ]
        )
        products = dict(PRODUCTS, oiam="real" if mode == "central" else "absent")
        migrations = report["migrations"]
        return (
            set(report)
            == {
                "mode",
                "version",
                "products",
                "manifest_sha256",
                "heads",
                "migrations",
                "checks",
            }
            and report["mode"] == mode
            and report["version"] == "m5-read-1"
            and report["manifest_sha256"] == manifest
            and report["heads"] == heads
            and report["products"] == products
            and type(migrations) is dict
            and set(migrations) == set(heads)
            and migrations["oiam"] == ("012" if mode == "central" else "absent")
            and all(
                isinstance(migrations[k], str)
                and migrations[k].isascii()
                and migrations[k].isdigit()
                and len(migrations[k]) <= 8
                and int(migrations[k]) >= n
                for k, n in (("ai-cloud", 46), ("yaji", 44))
            )
            and type(report["checks"]) is dict
            and set(report["checks"]) == set(expected)
            and all(x is True for x in report["checks"].values())
        )
    except (KeyError, ValueError, TypeError, RecursionError):
        return False


def build_paths(driver):
    """Only the bundled offline runner needs local dependency caches."""
    if driver != ROOT / "scripts/m5_joint/driver.py":
        return {}
    go = subprocess.check_output(
        ["go", "env", "GOMODCACHE", "GOCACHE"], text=True
    ).splitlines()
    uv = subprocess.check_output(["uv", "cache", "dir"], text=True).strip()
    paths = dict(GOMODCACHE=go[0], GOCACHE=go[1], UV_CACHE_DIR=uv)
    for key in ("PG_BINDIR", "M5_EVIDENCE_DIR"):
        if os.environ.get(key):
            paths[key] = str(Path(os.environ[key]).resolve())
    return paths


def main():
    mode = os.environ.get("MODE", "all")
    if mode not in ("all", "central", "direct"):
        return 1
    missing = []
    fixture = (ROOT / "contracts/m5/vectors.json").read_bytes()
    for repo, rel in FILES.items():
        copy = ROOT.parent / repo / rel
        if not copy.is_file() or copy.read_bytes() != fixture:
            missing.append(repo + "/" + rel)
    driver = Path(os.environ.get("M5_DRIVER", ""))
    if (
        not driver.is_absolute()
        or not driver.is_file()
        or not os.access(driver, os.X_OK)
    ):
        missing.append("M5_DRIVER")
    if missing:
        print("BLOCKED M5 product prerequisites:", ", ".join(missing))
        return 2
    manifest = hashlib.sha256((ROOT / "contracts/m5.sha256").read_bytes()).hexdigest()
    heads = {
        k: subprocess.check_output(
            ["git", "--no-optional-locks", "-C", ROOT.parent / k, "rev-parse", "HEAD"],
            text=True,
        ).strip()
        for k in ("oiam", *FILES)
    }
    paths = build_paths(driver)
    for scenario in ["direct", "central"] if mode == "all" else [mode]:
        with tempfile.TemporaryDirectory(prefix="m5-joint-") as home:
            proc = subprocess.run(
                [driver, scenario, manifest, str(ROOT.parent)],
                cwd=home,
                env=dict(PATH=os.environ["PATH"], HOME=home, TMPDIR=home, **paths),
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                check=False,
            )
            if (
                proc.returncode
                or len(proc.stdout) > 16384
                or not valid(proc.stdout, scenario, manifest, heads)
            ):
                print("FAIL M5 product run or evidence", scenario)
                return 1
            print(json.dumps(json.loads(proc.stdout), sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
