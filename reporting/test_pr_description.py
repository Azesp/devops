import unittest
from check_pr_description import validate, validate_event, HEADINGS, AUTHOR_CHECKS, REVIEWER_CHECKS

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


class EventTests(unittest.TestCase):
    def check(self, branch):
        return validate_event({"pull_request": {"body": valid(), "head": {"ref": branch}}})

    def test_development_branches(self):
        for prefix in ("codex", "chatgpt", "kiro", "opencode", "feature", "fix", "hotfix"):
            with self.subTest(prefix=prefix):
                self.assertTrue(self.check(prefix))
                self.assertEqual(self.check(prefix + "/31-check-template"), [])
                for suffix in ("", "0-zero", "01-leading", "31-Bad", "31-two--parts", "31-x/y", "31-x_"):
                    self.assertTrue(self.check(prefix + "/" + suffix))

    def test_automation_and_legacy(self):
        for branch in ("dependabot/nuget/Some.Package-1.2", "test/72-setup-dotnet-enforcement",
                       "docs/legacy", "codex-tools"):
            self.assertEqual(self.check(branch), [])

    def test_missing_context_and_multiple_errors(self):
        for event in ({}, {"pull_request": {"body": valid()}}):
            self.assertTrue(validate_event(event))
        for branch in (None, "", 123, "codex/1-$(id)"):
            self.assertTrue(self.check(branch))
        errors = validate_event({"pull_request": {"body": "", "head": {"ref": "fix/bad"}}})
        self.assertEqual(len(errors), 2)


if __name__ == "__main__":
    unittest.main()
