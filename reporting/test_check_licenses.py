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
    def test_invalid_bom(self):
        with self.assertRaises(ValueError):
            check({}, {"allowed": []})

if __name__ == "__main__":
    unittest.main()
