"""Executed in a clean ai-cloud snapshot with SQLite and test-owned loopback peers."""
import os
import sys
from weakref import WeakSet

listeners = WeakSet()
violations = []


def audit(event, args):
    if event == "socket.bind":
        sock, addr = args
        if isinstance(addr, tuple) and addr[:2] in (("127.0.0.1", 0), ("::1", 0)):
            listeners.add(sock)
            return
    elif event == "socket.connect":
        _, addr = args
        if any(s.fileno() >= 0 and s.getsockname() == addr for s in listeners):
            return
    elif event == "socket.getaddrinfo":
        if args[0] in ("127.0.0.1", "localhost", "::1", None):
            return
    else:
        return
    violations.append(event)
    raise RuntimeError("external socket blocked")


class Counts:
    passed = failed = skipped = 0

    def pytest_runtest_logreport(self, report):
        if report.failed:
            self.failed += 1
        elif report.skipped:
            self.skipped += 1
        elif report.when == "call":
            self.passed += 1


if __name__ == "__main__":
    sys.addaudithook(audit)
    import pytest
    from app.config import get_settings

    assert not any(k.startswith(("YAJI_", "OIAM_")) for k in os.environ)
    settings = get_settings()
    assert not any((settings.oiam_bridge_enabled, settings.oiam_issuer, settings.yaji_base_url,
                    settings.yaji_web_sso_enabled, settings.yaji_public_origin))
    counts = Counts()
    code = pytest.main(["-q", "--tb=no", "-p", "no:cacheprovider", *sys.argv[1:]], plugins=[counts])
    print("COUNTS", counts.passed, counts.failed, counts.skipped, len(violations))
    sys.exit(int(bool(code or counts.failed or counts.skipped or violations or not counts.passed)))
