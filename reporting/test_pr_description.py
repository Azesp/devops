import unittest
from check_pr_description import validate, HEADINGS, CHECKS

def valid():
    sections = {h: "Evidence pending; see linked issue." for h in HEADINGS}
    sections["Linked issue"] = "Refs owner/repo#73"
    sections["Review checklist"] = "\n".join("- [ ] " + c for c in CHECKS)
    return "\n".join("## " + h + "\n" + sections[h] for h in HEADINGS)

class ComplianceTests(unittest.TestCase):
    def test_valid(self):
        self.assertEqual(validate(valid()), [])
    def test_empty(self):
        self.assertTrue(validate(None))
    def test_missing_heading(self):
        self.assertTrue(validate(valid().replace("## Risks and rollback", "## Risks")))
    def test_comment_only(self):
        self.assertTrue(validate(valid().replace("Evidence pending; see linked issue.", "<!-- placeholder -->", 1)))
    def test_missing_issue(self):
        self.assertTrue(validate(valid().replace("Refs owner/repo#73", "none")))
    def test_missing_check(self):
        self.assertTrue(validate(valid().replace("- [ ] " + CHECKS[0], "")))
    def test_duplicate_heading(self):
        self.assertTrue(validate(valid() + "\n## Validation\nextra"))
if __name__ == "__main__":
    unittest.main()
