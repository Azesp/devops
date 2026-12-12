# Isolated setup-dotnet preflight

[Owner decision](https://github.com/Azesp/azesp-governance/issues/90#issuecomment-7644988721) and [expiry confirmation](https://github.com/Azesp/azesp-governance/issues/90#issuecomment-7645017538) apply only to the internal development tool in decision.json. Independent [replay](https://github.com/Azesp/azesp-governance/actions/runs/48933079762/job/150502232324) covered the build. Independent enforcement review remains required.

## Decision and evidence

- A01 binds the exact commit, hosted Ubuntu x64 runner, Node 24, default installation and sole proposed input. The approved subset here is one isolated validation job. It cannot install an SDK, run the candidate, publish artifacts or change a production pin.
- A02 covers the entities source version discrepancy only. A03 covers the 39 missing reported attestations only. See [reviewed build evidence](https://github.com/Azesp/azesp-governance/blob/2d6f4d1e7e6c2a1c8e098de685f0933d17ffdad4/planning/assessments/GOODLOOKS-R01-SETUP-DOTNET.md).
- A04 covers the exact three medium and one low advisory IDs. inventory.tsv projects the [reviewed inventory](https://github.com/Azesp/azesp-governance/blob/2d6f4d1e7e6c2a1c8e098de685f0933d17ffdad4/planning/assessments/R01-emitted-packages.tsv) onto E05 and E06, retaining package versions, integrity, licenses and advisory severities. Reassess on any dependency change, relevant vulnerability or new stable release.
- A05 requires retaining the upstream license, embedded notices, Blue Oak terms and composite Apache/BSD obligations. files.json hashes every tracked upstream file, including notices, installers, lock and both bundles. Keep the full checkout intact. No redistribution or product license exception is granted.
- A06 expires at 2027-03-12 00:00 UTC. check.py anchors the exact decision bytes and verifies the workflow, manifest and inventory before use. Changes require renewed review of the record and its digest. Never refresh hashes merely to clear a failure.

## Verification and limits

Run `python3 -B -m unittest discover -s security/setup_dotnet -v` from the repository root. Rerun the PR fixture for live validation. The read-only job queries GitHub via gh for the release, commit and all 60 advisory sets. Errors and incomplete results block the check. The job token is scoped to the API step and never given to setup-dotnet.

The bound workflow contains no action invocation or product output step. The checker tests the proposed invocation and rejects any declared output. It does not scan arbitrary products or authorize other jobs. A green fixture cannot be reused as a permit. Before adoption independently review the intended workflow, bind its actual inputs and output restrictions to the gate, verify the SDK inventory, and run the check immediately before use in the same trusted job. Never rely on an untrusted PR checkout to authorize execution. Keep existing product checks unchanged. Roll back by reverting the isolated fixture and retaining the hold.
