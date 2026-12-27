# Handover
Review workflow and pinned action references. Validate in factory-sandbox before production adoption; private Actions sharing may require owner configuration. Follow canonical governance. No publishing yet.

## R01 fixture continuation

Run the candidate reporting workflow on the scoped fixture PR and verify positive, failed, missing, recovery and stale publication cases. Keep the GitHub API fixture boundary explicit. A live publisher integration belongs in Factory Sandbox #6 after acceptance of this fixture. Candidate action suitability remains tracked by governance #42/#52 and no pin adoption is included here.

## Setup-dotnet enforcement review
For [#72](https://github.com/Azesp/devops/issues/72), independently rerun the [policy fixture](.github/workflows/validate-setup-dotnet-policy.yml), compare the manifest and inventory with the [decision sources](security/setup_dotnet/README.md), and verify expiry, forbidden inputs and output isolation. Stop on evidence drift. Adoption requires separate review and no product exception is granted.

## Review #58
Run `python3 -B -m unittest discover -s reporting -p test_pr_description.py` and inspect the read-only PR event run. Confirm automation and legacy prefix handling. No caller rollout, identity inference or required status changes are included.

For #74 re-review compare the event fixtures with Templates #35, including bare prefixes, trailing slashes and codex-tools. No reusable caller change is needed for this test.

## Independent review for #20
Run the [producer cases](docs/PRODUCER-FIXTURES.md) and confirm how muted failures, pending rebases, drift, overrides, cancellations and rollback should affect required gates. Verify sentinel exclusion from JSON and HTML. Keep #20 open for actual tool formats, artifacts and adapters. No production wiring or database execution is authorized by this fixture.

## Solution rollout (#76)
Codex interactive, owner-directed via Azesp/azesp-governance#184 and #90 comment 7666668245. Require paired solutions in reusable build and test. Exercise both configurations and preserve dedicated intentional failure probes outside the positive suite. Downstream adoption remains gated on independent validation. Verify exact-head CI, both formats and configuration parity before independent acceptance. IDE verification remains pending. No publication or production pin change.

## Independent review follow-up (SOL-01 and SOL-04)

Inventory every C#, F# and VB project below the solution root, including generated source trees. Only .git, bin and obj directories are ignored. A nested project missing from both files must fail validation. Symlinks are unsupported.

Only Azesp/devops also excludes build-failure/Failure.csproj and test-report-failure/Failure.csproj. Those deliberately failing fixtures have separate negative checks.

The reusable build and build-test workflows default to the existing project, SLN or SLNX contract. To migrate, check in the paired root files, set solution to the explicit root .sln filename and set paired-solutions to true in both callers. This enables the full inventory check and dual-format test matrix. The DevOps positive callers opt in. Legacy CI exercises project build, project test and unpaired SLNX test without that input. Do not change a production reference until independently cleared.

## SOL-06/07/08 review corrections

Codex interactive, issue #76. Reject unsupported SLNX attributes, nested projects, folder nesting and configuration overrides. Retain explicit Debug and Release Any CPU mappings in SLN and SDK defaults in SLNX. The manual workflow defaults to test-report.slnx with paired validation off. CI reads both dispatch defaults and exercises that solution. Standard positive callers explicitly opt in. Canonical sources live in Azesp/azesp-governance under scripts/library-solutions. Run python3 scripts/check-solution-copies.py /path/to/sibling-checkouts from governance to detect drift.

#78 implements the pending provider evidence gate. Follow docs/provider-suitability.md and Governance #194. No consumer adoption or container execution. Dispatch metadata only after independent review on protected main.

#78 follow-up tests the reusable license step, bounded config redirects and canonical snapshot parity. See docs/provider-suitability.md. Both provider decisions remain pending. No metadata dispatch before protected-main merge.

#80 replaces the previous protection prerequisite for public metadata only. See docs/provider-suitability.md. Dispatch after independent merge and successful main checks. Preserve all existing repository rules.

## Provider metadata (#78)
Codex on codex/78-metadata-diagnostics. Reproduce with python3 -B -m unittest discover -s reporting/providers -p test_provider.py. After independent review and authorized merge, use the existing main-only manual workflow to identify the prior ValueError causes. Do not dispatch PR code or change pending decisions.

## #78 next verification
Codex branch codex/78-verify-observations. Recheck the 27 offline tests and redirect restrictions. After authorized merge use the reviewed main-only dispatch. No live provider execution, redirect expansion or pin change.

## Reporting #60

Codex interactive. YAML parse and shared build action parity passed. Native execution requires Actions. Disclosure controls and coverage pending. Verify exact-head CI and downloads before acceptance. Independent review required. Order Governance, DevOps, Sandbox, Templates, then consumer pins.

At ce78ae8, DevOps run 51277000659 showed xunit.v3 4.0.4 and the TRX extension 2.5.3 preserve Description as a property and Category as TestCategory. Five cases across three projects, including a skip. The controlled failure retained a trace. Build run 51277000590 exposed CS0246 and project events. The production assembly is SmokePackage while the package ID is Azesp.DevOps.Smoke. Resolve referenced projects through assets and verify real coverage again. Container validation independently reports BusyBox vulnerabilities on alpine:latest. Keep that gate closed. Run python3 -B -m unittest discover -s reporting and regenerate shared workflow payloads with python3 reporting/embed_details.py. No producer pin is approved here.

## Single active PR checkpoint

Resume DevOps #84 only until accepted and merged or explicitly blocked under central Governance #90. Verify the seven-category archive against Governance #227 and the current run, and inspect the current Trivy archive. The earlier BusyBox finding was addressed in d04e584735e5208f62c3bfe744b0b884e30e41b8. Keep the scanner enabled. Run python3 reporting/embed_details.py after consolidator changes. Request independent exact-head review. Keep all downstream adoption parked.

## #84 reviewer follow-up

Review the exact head, inspect the real bundle mutation job and negative build archive, then follow docs/detailed-reporting.md for DEV-84-06. Confirm the owner and security decision before a trusted bot test. Intercepted publisher writes cannot establish live acceptance. Keep all other implementation PRs parked.

## Review 7997373986

Verify the new head in #84 and compare the seven-category ZIP with strict-rejections and negative build evidence. Recheck the caller policy separately from artifacts. Request independent re-review of DEV-84-03 and 04. Keep DEV-84-06 blocked until written owner and independent security approval identifies the disposable target, PR, reviewed immutable caller and publisher, source, operator, permissions, window and cleanup. No change to parked PRs.

## DevOps #84 review 8002641249

Codex interactive, owner-directed, run ID unavailable. Recheck DEV-84-07 through 09 on the latest head using the strict native evidence procedure in docs/detailed-reporting.md. Inspect negative-test-results as well as the seven-category bundle and rejection manifest. Keep DEV-84-06 blocked until technical acceptance and explicitly scoped owner and independent security authorization. No live publisher writes, merge or queue advancement.

## TestOps #13 prerequisite
Run reporting/test_embedded_contract.py via unittest discovery. Verify a clean wheel-only install and rejection of a modified hash. Before opening the PR, resolve the blocked artifact and SDK actions used by PR validators under Governance #229. Keep consumer pins unchanged pending independent review.

## Issue 60 activation

Keep 10451ef intact. Request independent review of the branch hold before opening the single prerequisite PR. Recheck main, all event triggers and external checks for drift. Do not merge the hold. Replace affected inputs and review the complete graph under Governance #229 before removing guards in a subsequent commit on this same branch. Removal immediately triggers synchronization. Require fresh real checks, exact-head review and authorized merge before consumer adoption. Stop on review or input drift.
