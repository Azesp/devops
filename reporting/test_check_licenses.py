import unittest
from check_licenses import check

class LicenseTests(unittest.TestCase):
    def test_policy(self):
        policy = {"allowed": ["MIT", "Apache-2.0"]}
        def component(name, license_id):
            return {"name": name, "licenses": [{"license": {"id": license_id}}]}
        bom = {"bomFormat": "CycloneDX", "components": [
            component("allowed", "MIT"),
            component("denied", "GPL-3.0-only"),
            {"name": "unknown"},
            {**component("parent", "Apache-2.0"), "components": [component("nested", "GPL-3.0-only")]}
        ]}
        self.assertEqual([x["component"] for x in check(bom, policy)], ["denied", "unknown", "nested"])
    def test_expressions(self):
        from spdx_expression import permitted
        allowed = {"MIT", "Apache-2.0"}
        for expression, expected in [
            ("MIT AND Apache-2.0", True),
            ("MIT OR GPL-3.0-only", True),
            ("MIT AND GPL-3.0-only", False),
            ("(MIT OR GPL-3.0-only) AND Apache-2.0", True),
            ("MIT OR GPL-3.0-only AND GPL-2.0-only", True),
            ("MIT OR", False),
            ("MIT WITH LLVM-exception", False),
            ("(MIT", False),
            (None, False),
        ]:
            with self.subTest(expression=expression):
                self.assertEqual(permitted(expression, allowed), expected)
    def test_invalid_bom(self):
        with self.assertRaises(ValueError):
            check({}, {"allowed": []})

if __name__ == "__main__":
    unittest.main()
