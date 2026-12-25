import json
import unittest
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from tempfile import TemporaryDirectory

import m5_joint as gate


spec = spec_from_file_location("m5_driver", gate.ROOT / "scripts/m5_joint/driver.py")
driver = module_from_spec(spec)
spec.loader.exec_module(driver)


class Driver(unittest.TestCase):
    def test_markers(self):
        data = "BEGIN direct\nMIGRATIONS 047 0045 absent\nCHECK a_yaji a_knowledge\nCHECK shared_member\nPASS M5 live direct 1"
        checks, migrations = driver.parse_live(data, "direct")
        self.assertEqual(checks, {"a_yaji", "a_knowledge", "shared_member"})
        self.assertEqual(migrations["oiam"], "absent")
        for invalid in (
            data.replace("absent", "012"),
            data.replace("047", "046"),
            data.replace(" a_yaji", " a_yaji a_yaji"),
            data.replace("shared_member", "a_yaji"),
            data.replace("shared_member", "oauth_consent"),
            data.replace("shared_member", "upgrade"),
            data.replace("CHECK", "FAIL"),
            data.replace(" 1", " 2"),
            data.replace("BEGIN direct", "BEGIN central"),
        ):
            with self.assertRaises(ValueError):
                driver.parse_live(invalid, "direct")

    def test_sources(self):
        sources = {"yaji": ("a" * 40, "b" * 64)}
        lines = [
            "yaji " + "a" * 40 + " changes=49",
            "source (excluding docs/ and .env*) " + "b" * 64,
        ]
        driver.verify_sources(lines, sources)
        for stale in (
            lines[1:],
            lines[:1],
            lines * 2,
            [lines[0], lines[1] + "0"],
            [lines[0].replace("a" * 40, "c" * 40), lines[1]],
        ):
            with self.assertRaises(ValueError):
                driver.verify_sources(stale, sources)

    def test_incomplete_or_failed_regression(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / "m35.txt"
            with self.assertRaises(FileNotFoundError):
                driver.evidence(path)
            for invalid in ("", "FAIL test\nPASS M3.5 product scenarios 5/5\n"):
                path.write_text(invalid)
                with self.assertRaises(ValueError):
                    driver.evidence(path)

    def test_external_driver_has_no_build_paths(self):
        self.assertEqual(gate.build_paths(Path("/tmp/other")), {})


class Evidence(unittest.TestCase):
    def test_gate(self):
        heads = {repo: "a" * 40 for repo in ("oiam", "ai-cloud", "yaji")}
        for mode in ("central", "direct"):
            central = mode == "central"
            extra = (
                ["source_handoff"]
                if central
                else "no_platform_process no_platform_config no_platform_db no_platform_traffic".split()
            )
            report = dict(
                version="m5-read-1",
                mode=mode,
                manifest_sha256="c" * 64,
                heads=heads,
                products=dict(gate.PRODUCTS, oiam="real" if central else "absent"),
                migrations={
                    "oiam": "012" if central else "absent",
                    "ai-cloud": "047",
                    "yaji": "0045",
                },
                checks=dict.fromkeys(gate.CHECKS + extra, True),
            )

            def accepts(raw):
                return gate.valid(raw, mode, "c" * 64, heads)

            self.assertTrue(accepts(json.dumps(report)))
            for patch in (
                dict(checks={}),
                dict(checks=dict(report["checks"], a_yaji=1)),
                dict(products=dict(report["products"], yaji="synthetic")),
                dict(manifest_sha256="x"),
                dict(heads={}),
                dict(extra="unexpected"),
            ):
                self.assertFalse(accepts(json.dumps(report | patch)))
            self.assertFalse(accepts('{"mode":"duplicate",' + json.dumps(report)[1:]))


if __name__ == "__main__":
    unittest.main()
