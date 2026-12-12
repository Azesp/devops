# Handover
Review workflow and pinned action references. Validate in factory-sandbox before production adoption; private Actions sharing may require owner configuration. Follow canonical governance. No publishing yet.

## R01 fixture continuation

Run the candidate reporting workflow on the scoped fixture PR and verify positive, failed, missing, recovery and stale publication cases. Keep the GitHub API fixture boundary explicit. A live publisher integration belongs in Factory Sandbox #6 after acceptance of this fixture. Candidate action suitability remains tracked by governance #42/#52 and no pin adoption is included here.

## Setup-dotnet enforcement review
For [#72](https://github.com/Azesp/devops/issues/72), independently rerun the [policy fixture](.github/workflows/validate-setup-dotnet-policy.yml), compare the manifest and inventory with the [decision sources](security/setup_dotnet/README.md), and verify expiry, forbidden inputs and output isolation. Stop on evidence drift. Adoption requires separate review and no product exception is granted.

## Review #58
Run `python3 -B -m unittest discover -s reporting -p test_pr_description.py` and inspect the read-only PR event run. Confirm automation and legacy prefix handling. No caller rollout, identity inference or required status changes are included.

For #74 re-review compare the event fixtures with Templates #35, including bare prefixes, trailing slashes and codex-tools. No reusable caller change is needed for this test.
