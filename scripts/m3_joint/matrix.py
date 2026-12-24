"""Known compatible migration lines only. Never infer rollback support from max(version)."""

import hashlib
import subprocess
from pathlib import Path


def history(root, repository, folder, baseline, suffix, additions):
    repo = root / repository
    names = subprocess.check_output(
        ["git", "-C", repo, "ls-tree", "-r", "--name-only", baseline, folder], text=True
    ).splitlines()
    tracked = {s for s in names if s.endswith(suffix)}
    actual = {p.relative_to(repo).as_posix() for p in (repo / folder).glob("*" + suffix)}
    allowed = tracked.union(folder + "/" + name for name in additions)
    if allowed != actual or not tracked:
        raise SystemExit(f"BLOCKED {repository}: unreviewed migration set, check compatibility")
    for name in additions:
        if hashlib.sha256((repo / folder / name).read_bytes()).hexdigest() != additions[name]:
            raise SystemExit(f"BLOCKED {repository}: reviewed migration changed: {name}")
    # Also compare uncommitted edits, without refreshing the sibling's Git index.
    if subprocess.run(
        [
            "git",
            "--no-optional-locks",
            "-C",
            repo,
            "diff",
            "--quiet",
            baseline,
            "--",
            *sorted(tracked),
        ]
    ).returncode:
        raise SystemExit(f"BLOCKED {repository}: baseline migration changed")


def check_cloud(root):
    history(
        root,
        "ai-cloud",
        "backend/alembic/versions",
        "5a417f33",
        ".py",
        {
            "045_connector_identity.py": "a21aead9c63ef8542aa0395e253ea2230a1fe6500555ef895ff7241637529ef7",
            "046_reviewed_writes.py": "6681ac8ed10eea1655d2211466d136ec37c51d66152dfa8e1122f1721800ffad",
        },
    )


async def verify_read_only(cloud, rp):
    assert await cloud.fetchval("select version_num from alembic_version") == "046"
    assert await cloud.fetchval("select count(*) from alembic_version") == 1
    assert await rp.fetchval("select max(version) from schema_migrations") == 44
    assert not await cloud.fetchval(
        "select exists(select from yaji_write_decisions) or exists(select from yaji_write_streams)"
        " or exists(select from yaji_write_events) or exists(select from yaji_write_families)"
    )
    assert not await rp.fetchval(
        "select exists(select from write_registrations) or exists(select from write_tokens)"
        " or exists(select from reviewed_steps)"
    )


async def verify_sql(connection, folder):
    expected = [
        (p.name, hashlib.sha256(p.read_bytes()).hexdigest()) for p in sorted(folder.glob("*.sql"))
    ]
    actual = await connection.fetch("select name, checksum from schema_migrations order by name")
    assert expected and [tuple(row) for row in actual] == expected


if __name__ == "__main__":
    root = Path(__file__).resolve().parents[3]
    check_cloud(root)
    history(
        root,
        "oiam",
        "migrations",
        "6100fe13",
        ".sql",
        {
            "011_reviewed_writes.sql": "c26f6218cc748a33df3118924d2eded37107ba8627e51d45c13c37f9ce170fa0",
        },
    )
    history(
        root,
        "yaji",
        "backend/migrations",
        "ff7925b8",
        ".sql",
        {
            "0042_identity.sql": "de78913d926ce43d7d94e13350206f78dd566b9e4a1a8d77798c47eeee6e53d8",
            "0043_identity_transition.sql": "eac8df7454857c9483ac25f4bf9fd3c221a2de6e9959a051265a090124a01ac0",
            "0044_reviewed_write.sql": "6b68bcf26dae96f8c1192cc4b1a3355c425b6ad59e1a5ff70eb3da04db228d18",
        },
    )
    print("M3.5 migration sources intact: 044 + 045 + 046 / 010 + 011 / 0041 + 0042 + 0043 + 0044")
