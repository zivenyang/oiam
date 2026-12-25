"""Direct-mode egress checks limited to this test process and its private children.

The Python application, AgentServer, assistant and test clients run here. The Go
binaries and reference resources run unmodified under per-process macOS network
rules. No privileged packet capture, machine-wide policy or request logging.
"""

import json
import os
import socket
import subprocess
import sys
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urlsplit


def _port(origin):
    url = urlsplit(origin)
    assert url.hostname == "127.0.0.1" and url.port and url.port >= 1024
    return url.port


def _profile(ports, work=None):
    # sandbox-exec uses canonical paths even when the PG socket is under /tmp.
    rules = [f'(remote tcp "localhost:{p}")' for p in sorted(ports)]
    if work:
        rules.append(
            f"(remote unix-socket (subpath {json.dumps(str(work.resolve()))}))"
        )
    return (
        "(version 1)(allow default)(deny network-outbound)(allow network-outbound "
        + " ".join(rules)
        + ")"
    )


class _Audit:
    def __init__(self, work):
        self.work = work
        self.allowed = set()
        self.required = set()
        self.seen = set()
        self.children = set()
        self.issuers = set()
        self.rejected = False

    def record(self, event, args):
        if event == "socket.connect" and args[0].family in (
            socket.AF_INET,
            socket.AF_INET6,
        ):
            host, port, *_ = args[1]
            if host != "127.0.0.1" or port not in self.allowed:
                # Preserve the finding even if a background worker catches this error.
                self.rejected = True
                raise PermissionError("non-fixture network connection in direct mode")
            self.seen.add(port)

    def chat(self, host):
        port = _port("http://" + host)
        self.allowed.add(port)
        self.required.add(port)

    def pair(self, env):
        if env.lab.mode == "direct":
            assert self.issuers == {
                _port(lab.issuer) for lab in (env.lab, env.local, env.offline)
            }
            for cid in ("art", "kb", "east"):
                self.required.update(
                    (_port(env.lab.origins[cid]), _port(env.lab.private[cid]))
                )

    def child(self, argv, env):
        name = Path(argv[0]).name
        if name in ("yajid", "yaji-admin"):
            assert Path(argv[0]).parent == Path(os.environ["M3_BIN_DIR"])
            assert not any(k.startswith("OIAM_") for k in env)
            streams = json.loads(Path(env["YAJI_M5_FILE"]).read_text())["streams"]
            assert streams and all(s["mode"] == "direct" for s in streams)
            self.issuers.update(_port(s["iss"]) for s in streams)
            self.allowed.add(_port("http://" + env["YAJI_ADDR"]))
            self.allowed.add(_port(env["YAJI_PUBLIC_ORIGIN"]))
            self.allowed.update(_port(s["internal"]) for s in streams)
            ports = {_port(s["authority"]) for s in streams}
            ports.add(_port(env["YAJI_S3_ENDPOINT"]))
            self.children.add(name)
            profile = _profile(ports, self.work)
        elif "example-knowledge.py" in argv:
            cfg = json.loads(Path(argv[-1]).read_text())
            regs = cfg["registrations"]
            assert regs and all(r["target"]["mode"] == "direct" for r in regs)
            self.issuers.update(_port(r["target"]["iss"]) for r in regs)
            ports = {_port(r["authority"]) for r in regs}
            self.allowed.update(
                ports | {_port(cfg["internal"]), _port(cfg["resource"])}
            )
            self.children.add(cfg["instance_id"])
            profile = _profile(ports)
        else:
            self.rejected = True
            raise PermissionError("unexpected child in direct mode")
        assert not ports & self.issuers
        return ["/usr/bin/sandbox-exec", "-p", profile, *argv]

    def check(self):
        assert self.children == {"yajid", "yaji-admin", "kb", "east"}
        assert len(self.issuers) == 3 and self.issuers.isdisjoint(self.allowed)
        assert (
            not self.rejected
            and self.required
            and self.required <= self.seen <= self.allowed
        )


@contextmanager
def monitor(work, monkeypatch, *, enabled):
    audit = _Audit(work)
    if not enabled:
        yield audit
        return
    if not os.access("/usr/bin/sandbox-exec", os.X_OK):
        raise RuntimeError("Direct egress verification requires macOS sandbox-exec")

    # Agent dependencies use Popen[bytes] while importing.
    class GuardedProcess(subprocess.Popen):
        def __init__(self, argv, *args, **kwargs):
            super().__init__(audit.child(argv, kwargs.get("env", {})), *args, **kwargs)

    # CPython audit hooks cannot be removed. Release the test reference before
    # central starts, including when fixture startup or teardown fails.
    active = audit

    def hook(event, args):
        if event == "socket.connect" and active is not None:
            active.record(event, args)

    with monkeypatch.context() as patch:
        patch.setattr(subprocess, "Popen", GuardedProcess)
        sys.addaudithook(hook)
        try:
            yield audit
        finally:
            active = None
        audit.check()
