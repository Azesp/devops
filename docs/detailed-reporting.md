# Detailed evidence migration

Keep the v1 envelope and legacy summary and index names. The new .NET producer archive replaces raw TRX with test-details.json. Consumers relying on raw TRX or coverage diagnostic traces must remain on their existing immutable revision until migrated. Raw TRX and binlogs are withheld because these repositories have no approved restricted store. Heuristic redaction cannot establish that arbitrary personal data or secret formats are safe. Evaluate redaction and permissions before rollout. Do not use sensitive data in tests.

1. Validate the exact revision in isolated Sandbox jobs. Run python3 -B -m unittest discover -s reporting in DevOps. After editing reporting/details.py or reporting/ProjectLogger.cs run python3 reporting/embed_details.py. The embedded copies allow reusable jobs to run without a consumer-supplied implementation.
2. Independently review and merge Governance #227 and DevOps #84, complete Sandbox #51 acceptance, then review and update Templates #41. Rehearse clean generation, positive and negative evidence and managed comment replacement. Do not use a PR head as a production pin.
3. Upgrade build, test, coverage and consolidation together. Select the current attempt in artifact-pattern. Set require-details to true for migrated callers. Legacy callers retain v1 validation. Keep existing line and branch policy minimums expressed as percentages. Coverage requires a referenced production project, not solely a test assembly. Projects overriding assembly names via imported or conditional properties require explicit verification before migration.
4. Inspect all-reports.zip offline. Compare the tested SHA (the merge revision for pull_request), run, attempt, project event durations and individual test records against the execution. A project may execute more than once. uniqueProjects counts distinct paths. Missing metadata remains null. Check the managed comment against the PR head. Roll back the complete pin set if checks regress.

## Adoption inventory

On the refreshed 23-repository inventory, migrate the DevOps and Templates validations first. Use Factory Sandbox and factory-library-test for acceptance. CodeGen and Data Access have build-test callers. Attributes and Abstractions have project files and need workflow inventory and adoption. Coordinate TestOps, DbOps and Forge with the owners of their open functional branches before onboarding. Treat factory-acceptance-test, factory-protected-test and factory-private-test as controlled factory fixtures. Preserve protected review fixtures. For chess, cube-puzzle-studio, ludo, magic-snake-designer, snake-and-ladder, sudoku and youtube-ai-studio inspect knowledge and applicable stack workflows at adoption. No .NET projects were present on those default branches. Governance owns knowledge checks. The .github repository owns organization defaults. Recheck repository inventory and open writers before any adoption PR.

## Alpine security fixture

[Run 51282181021](https://github.com/Azesp/devops/actions/runs/51282181021/job/158412568922) verified the Alpine v3.25 SecDB fix for CVE-2026-124747 at 1.38.0-r12. The signed x86_64 repository offered 1.38.0-r13 for busybox, busybox-binsh and ssl_client. The simulated upgrade selected exactly those three packages on the existing 3.25.1 base. Use that digest in disposable validation, retain BusyBox GPL-2.0-only licensing and do not publish the resulting image. No application runtime or SDK changes. The normal scanner continues scanning the caller's exact remote digest. The validation-only job scans the complete upgraded image tar, verifies package inventory, and still fails on every HIGH or CRITICAL vulnerability.

### Restricted diagnostics

No destination is approved here for native TRX or MSBuild binary logs. Keep these on the disposable runner. Publish only the named sidecars and sanitized text through Actions for at most 14 days. Consolidation rejects native diagnostic references. Before any exception, require security approval of a private destination, reader list, encryption, expiration and access audit. Never put native evidence into a PR comment. Redaction is heuristic. Use non-sensitive fixture data and inspect output before sharing.

Resolve referenced projects inside the workspace using evaluated Release MSBuild properties, including per-target assembly names. Record Coverlet include and exclude patterns and their affected assemblies. Partial type filters do not excuse missing assemblies. Require real production coverage after exclusions.

### Knowledge producer compatibility

For seven-category strict consolidation, pair the knowledge job with Governance merge `05ab797f9740a4155999f44cb06e998bdcc165fc` or a reviewed compatible revision. The envelope stays at v1. The linked knowledge-details.json must identify the same repository, event, ref, tested SHA, PR head when applicable, run and attempt. Required rules from Governance #227 must be present once. Extra rules are allowed if counts reconcile. Passing reports require successful measured phases. The extracted dashboard links directly to these details. Older callers retain the default non-strict contract until the coordinated switch. Roll back the workflow set together if validation fails.

### Strict evidence and publisher migration for #84

Use matching reviewed producers, consolidator and publisher. Keep the report.json v1 envelope. Strict mode requires Governance #227's validator checkout fec8303fa77b1083440b300e3a828627bc8f77b2 independently of its workflow merge. A validator upgrade requires a reviewed compatibility change. PR metadata must contain the triggering head, distinct from the tested merge SHA. Push and manual runs have no PR head. The detailed coverage producer declares productionAssemblies and tags each row with its report. Regenerate earlier strict archives from execution. Legacy non-strict readers retain the previous path.

Build totals count project executions separately from distinct paths. A skipped command supplies no project execution. Count diagnostics once and verify per-project counts without summing overlapping durations. For coverage, compute each XML total from class-level assembly, source and line keys. Methods are descriptive. Exact repeated observations count once in a group, conflicting observations fail. Each native report must independently meet configured thresholds. Zero branches have no rate and cannot satisfy a configured branch minimum.

Consolidated summaries add identityVersion 1, runId, attempt and prHead alongside repository and sha. Upgrade consolidation first and rerun before switching the publisher. The revised publisher rejects legacy or mismatched evidence. For an open PR it checks the live test merge, source run head and base, workflow, attempt and artifact ownership, then rechecks before writing. A base change or unavailable merge requires fresh verification. Roll back matched pins together.

### DEV-84-06 release decision

The owner and security reviewer must authorize a trusted default-branch caller in a disposable repository with the independently reviewed immutable publisher revision. If this cannot precede merge, authorize a staged validation release only. Keep production adoption blocked. Never give PR-head code a write token. Use workflow_run after a same-repository pull_request, read-only contents and actions, and pull-requests write only for the publisher. No checkout in the write job.

On a fresh test PR verify one github-actions[bot] marker after the successful source run. Rerun and read back the same comment ID, single marker, exact head, attempt, status and artifact links. Exercise failed and missing evidence, stale head and attempt, fork rejection and recovery. Record run URLs, comment permalink, read-back results and effective permissions in #60. Require independent acceptance before adoption. Stop on an unexpected write or duplicate.
