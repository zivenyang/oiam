#!/usr/bin/env python3
"""Run one M5 product scenario and bind the separate M3.5/M4/047 rehearsals."""

import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.dont_write_bytecode = True
sys.path.insert(0, str(HERE.parent))
import m5_joint as gate  # noqa: E402

DEFAULT_EVIDENCE = ROOT / "oiam/docs/verification/m5-joint-20261225"
REGRESSIONS = {"write_family_stop", "oauth_consent", "upgrade", "same_head_rollback"}


def git(repo, *args):
    return subprocess.check_output(["git", "--no-optional-locks", "-C", repo, *args])


def fingerprint(repo):
    # Match scripts/m3-joint.sh and scripts/m4_joint/run.sh. The temporary HOME
    # lacks the developer's global ignore rules for local settings.
    names = git(
        repo,
        "ls-files",
        "-co",
        "-z",
        "--exclude-standard",
        "--exclude=**/.claude/settings.local.json",
    )
    digest = hashlib.sha256()
    for name in sorted(names.split(b"\0")):
        path = repo / os.fsdecode(name)
        if (
            not path.is_file()
            or name.startswith(b"docs/")
            or path.name.startswith(".env")
        ):
            continue
        digest.update(name + b"\0" + hashlib.sha256(path.read_bytes()).digest())
    return git(repo, "rev-parse", "HEAD").decode().strip(), digest.hexdigest()


def snapshot():
    return {name: fingerprint(ROOT / name) for name in ("oiam", *gate.FILES)}


def require(ok):
    if not ok:
        raise ValueError("missing or inconsistent evidence")


def evidence(path):
    lines = path.read_text(encoding="utf-8").splitlines()
    require(
        lines
        and not any(
            re.search(r"\b(?:FAIL|FAILED|ERROR|BLOCKED)\b", line) for line in lines
        )
    )
    return lines


def verify_sources(lines, sources):
    for repo, (head, digest) in sources.items():
        matches = [
            i
            for i, line in enumerate(lines)
            if re.fullmatch(rf"{re.escape(repo)} {head}(?: changes=\d+)?", line)
        ]
        require(
            len(matches) == 1
            and lines[matches[0] + 1 : matches[0] + 2]
            == [f"source (excluding docs/ and .env*) {digest}"]
        )


def check_rollback(lines, repo, head):
    # rollback.sh records HEAD, dirty status and the exact test and migration files.
    require(
        lines[0] == "ai-cloud HEAD " + head
        and "Feature source includes local changes" not in lines
    )
    require(
        not git(
            repo,
            "status",
            "--porcelain",
            "--",
            "backend",
            "scripts/export-connectors-compat.sh",
        )
    )
    for name in (
        "backend/tests/verify_connectors_upgrade.py",
        "backend/tests/verify_reviewed_upgrade.py",
        "backend/alembic/versions/047_connectors.py",
        "scripts/export-connectors-compat.sh",
    ):
        require(
            f"{hashlib.sha256((repo / name).read_bytes()).hexdigest()}  {name}" in lines
        )
    for label, rev in (("046 seed", "853a3e54"), ("047 compatibility", "9f0f969b")):
        require(label + " " + git(repo, "rev-parse", rev).decode().strip() in lines)
    require(
        "PASS 046 populated seed -> 047 compatibility (DB copy) -> 047 feature -> 047 compatibility -> 047 feature"
        in lines
    )
    for check in (
        "UUID, password field,",
        "existing logins retained,",
        "old read/write policies,",
        "withdrawn search scope generation 2 retained,",
    ):
        require(any(line.startswith("PASS " + check) for line in lines))
    require(any(line.endswith("still revoked on re-upgrade") for line in lines))


def regressions(folder, sources, mode):
    m35 = evidence(folder / "m35.txt")
    verify_sources(m35, sources)
    require(m35[-1] == "PASS M3.5 product scenarios 5/5")
    require(
        "ENTERPRISE35 PASS independent Yaji OAuth consent: denial no code, approval code + PKCE, MCP whoami matches Web"
        in m35
    )
    require(
        "M3 | Chrome PASS independent OAuth remains active after device logout" in m35
    )
    m4 = evidence(folder / "m4-repeat.txt")
    verify_sources(m4, sources)
    require(m4[-1] == "PASS M4 all product runs 4/4")
    for approval in ("manual", "auto"):
        start = m4.index(f"PASS begin isolated {mode} {approval}")
        end = m4.index(
            "PASS M5 registrations, grants and events empty before and after M4", start
        )
        section = m4[start:end]
        require(sum(line.startswith("PASS begin isolated ") for line in section) == 1)
        require(
            "PASS draft disabled, read retained, restore accepted fresh preview only"
            in section
        )
        require(
            "PASS total revoke blocked read and write, restore accepted fresh preview only"
            in section
        )
    check_rollback(
        evidence(folder / "rollback.txt"), ROOT / "ai-cloud", sources["ai-cloud"][0]
    )
    return REGRESSIONS


def parse_live(output, mode):
    lines = output.splitlines()
    require(
        lines and lines[0] == f"BEGIN {mode}" and lines[-1] == f"PASS M5 live {mode} 1"
    )
    checks = set()
    migrations = None
    for line in lines[1:-1]:
        if line.startswith("CHECK "):
            names = line.split()[1:]
            require(
                names
                and len(set(names)) == len(names)
                and checks.isdisjoint(names)
                and REGRESSIONS.isdisjoint(names)
            )
            checks.update(names)
        elif line.startswith("MIGRATIONS "):
            require(migrations is None)
            _, cloud, yaji, issuer = line.split()
            require(
                (cloud, yaji, issuer)
                == ("047", "0045", "012" if mode == "central" else "absent")
            )
            migrations = {"ai-cloud": cloud, "yaji": yaji, "oiam": issuer}
        else:
            require(line.startswith("PASS ") and not line.startswith("PASS M5 live "))
    require(migrations and checks)
    return checks, migrations


def run(mode, manifest, root):
    require(mode in ("direct", "central") and Path(root).resolve() == ROOT)
    require(
        manifest
        == hashlib.sha256((ROOT / "oiam/contracts/m5.sha256").read_bytes()).hexdigest()
    )
    folder = Path(os.environ.get("M5_EVIDENCE_DIR", DEFAULT_EVIDENCE))
    sources = snapshot()
    heads = {name: pair[0] for name, pair in sources.items()}
    prior = regressions(folder, sources, mode)
    result = subprocess.check_output(
        [HERE / "run.sh", mode], text=True, stderr=subprocess.DEVNULL
    )
    checks, migrations = parse_live(result, mode)
    require(sources == snapshot())
    raw = json.dumps(
        dict(
            mode=mode,
            version="m5-read-1",
            manifest_sha256=manifest,
            products=dict(
                gate.PRODUCTS, oiam="real" if mode == "central" else "absent"
            ),
            heads=heads,
            migrations=migrations,
            checks=dict.fromkeys(checks | prior, True),
        ),
        sort_keys=True,
    )
    require(gate.valid(raw, mode, manifest, heads))
    print(raw)


if __name__ == "__main__":
    try:
        require(len(sys.argv) == 4)
        run(*sys.argv[1:])
    except (ValueError, OSError, subprocess.SubprocessError):
        sys.exit(
            "M5 live run failed or regression evidence missing, stale or inconsistent"
        )
