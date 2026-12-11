import unittest
from check_pr_description import validate, HEADINGS, AUTHOR_CHECKS, REVIEWER_CHECKS

def valid():
    sections = {h: "Evidence pending; see linked issue." for h in HEADINGS}
    sections["Linked issue"] = "Refs owner/repo#73"
    sections["Author checklist"] = "\n".join("- [ ] " + c for c in AUTHOR_CHECKS)
    sections["Reviewer checklist"] = "\n".join("- [ ] " + c for c in REVIEWER_CHECKS)
    sections["Reviewer decision"] = "Decision: pending"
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
        self.assertTrue(validate(valid().replace("- [ ] " + AUTHOR_CHECKS[0], "")))
    def test_missing_reviewer_check(self):
        self.assertTrue(validate(valid().replace("- [ ] " + REVIEWER_CHECKS[0], "")))
    def test_na_reason(self):
        self.assertEqual(validate(valid().replace("- [ ] " + AUTHOR_CHECKS[0], "- [N/A] " + AUTHOR_CHECKS[0] + " — fixture only")), [])
    def test_na_without_reason(self):
        self.assertTrue(validate(valid().replace("- [ ] " + AUTHOR_CHECKS[0], "- [N/A] " + AUTHOR_CHECKS[0])))
    def test_duplicate_heading(self):
        self.assertTrue(validate(valid() + "\n## Validation\nextra"))
if __name__ == "__main__":
    unittest.main()
