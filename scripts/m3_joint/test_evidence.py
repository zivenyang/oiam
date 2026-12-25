import json
import unittest

from evidence import COMMON, REQUIRED, validate


class Evidence(unittest.TestCase):
    def test_required_evidence(self):
        for scenario, fields in REQUIRED.items():
            checks = dict.fromkeys(COMMON + fields.split(), True)
            report = dict(scenario=scenario, products="real", sha256="example", checks=checks)
            self.assertTrue(validate(json.dumps(report), scenario, "example"))
            for change in (dict(products="synthetic"), dict(scenario="central"), dict(sha256="stale"),
                           dict(checks={}), dict(unexpected=True)):
                self.assertFalse(validate(json.dumps(report | change), scenario, "example"))
            for v in (False, None, 1, "skipped"):
                checks["no_platform_traffic"] = v
                self.assertFalse(validate(json.dumps(report), scenario, "example"))
            with self.assertRaises(ValueError):
                validate('{"checks":{},"checks":{}}', scenario, "example")


if __name__ == "__main__":
    unittest.main()
