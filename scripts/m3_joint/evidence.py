"""Explicit, trusted local product test driver. Never import a product into oiam."""
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

COMMON = "no_platform_process no_platform_config no_platform_db no_platform_keys no_platform_traffic".split()
REQUIRED = {
    "cloud": "password ldap unigate binding workspace chat files other_connector no_yaji",
    "yaji": "install first_admin local_login membership publish oauth_allow oauth_deny no_cloud",
    "direct": """browser_sso chat_ws no_cookie_or_binding web_first mcp_first concurrent_first
                 password ldap unigate member_match private_draft other_member_denied db_counts
                 device_logout revoked_after_restore source_unavailable inbox_before_read no_fallback""",
    "enterprise": """browser_sso pairwise_sub path_issuer no_platform_claims web_only_denied
                     oauth_allow oauth_deny verified_binding trusted_read conflict_denied no_fallback""",
}


def unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError
    return obj


def validate(raw, scenario, digest):
    report = json.loads(raw, object_pairs_hook=unique)
    checks = COMMON + REQUIRED[scenario].split()
    return (isinstance(report, dict) and set(report) == {"scenario", "products", "sha256", "checks"}
            and report["scenario"] == scenario and report["products"] == "real"
            and report["sha256"] == digest and isinstance(report["checks"], dict)
            and set(report["checks"]) == set(checks)
            and all(report["checks"][k] is True for k in checks))


def run(scenario, driver):
    if scenario not in REQUIRED or not driver.is_absolute() or not driver.is_file() or not os.access(driver, os.X_OK):
        print("FAIL expected an absolute executable path for a noncentral scenario")
        return 1
    fixture = Path(__file__).resolve().parents[2] / "contracts/m3.5.json"
    digest = hashlib.sha256(fixture.read_bytes()).hexdigest()
    with tempfile.TemporaryDirectory(prefix="product-live-") as work:
        env = dict(PATH=os.environ["PATH"], HOME=work, TMPDIR=work, LC_ALL="C")
        # Single-product checks do not receive another service's registration.
        proc = subprocess.run([driver, scenario, digest], cwd=work, env=env, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL)
        if proc.returncode == 2:
            print("BLOCKED product driver", scenario)
            return 2
        try:
            if proc.returncode == 0 and len(proc.stdout) <= 16384 and validate(proc.stdout, scenario, digest):
                print("PASS real product driver assertions", scenario)
                return 0
        except (ValueError, RecursionError):
            pass
        print("FAIL product driver or incomplete evidence", scenario)
        return 1


if __name__ == "__main__":
    sys.exit(run(sys.argv[1], Path(sys.argv[2])))
