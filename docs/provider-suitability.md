# Provider gate candidate for DevOps #78

[Governance #194](https://github.com/Azesp/azesp-governance/issues/194)
defines the pending schema. The registry is vendored from
[16113d4](https://github.com/Azesp/azesp-governance/blob/16113d45b5fed392b6958ea1b4860566575e895c/planning/providers/registry.json).
The consumer validates the byte digest before parsing and uses the same
closed schema. No runtime branch lookup, caller override or network dependency.
Review updates to the registry, schema, pinned digest and source SHA together.
No consumer pins change. Adoption awaits both accepted PRs and #174 coordination.

The reusable SBOM workflow retains the existing license report and exit status.
For Azesp/factory-sandbox only, the candidate contract adds a denial check for
the canonical solution, non-packable test declarations, exact restored targets,
NuGet archive bytes, identity, license type and notices. These declarations are
evidence only. Repository code and restored files cannot confer approval.
Even exact matches fail pending review. Unknown components retain the existing
SPDX policy. Never treat this check as an approval path. A future grant needs
independent approval and trusted evaluation of effective build properties,
complete scope and distribution controls in a separate reviewed revision.

Run `python3 -B -m unittest discover -s reporting/providers`. A local replay
against the real Sandbox restore matched both archives and denied both pending
decisions. The fixtures also exercise malformed, expired and mutated inputs.

## Metadata collection

Dispatch Provider manifest evidence only from protected DevOps main after
review. No inputs, PR checkout, repository secrets, registry credentials,
Docker, layers, artifact upload or redirects. An ephemeral GitHub-hosted
runner checks only pinned public metadata. Checkout uses read-only contents
permission without credential persistence. The fixed endpoints and manifest
hash constrain the SQL config request. Success verifies digest correlation
only. Failure must remain visible.

On 2026-12-13 UTC the local probe matched the CU20 MCR manifest. The config
endpoint returned 307, which the probe rejected. Docker Hub metadata and the
vendor security/terms pages returned proxy HTTP 403. No access workaround
was attempted. Neither the historical PostgreSQL digest nor the SQL manifest
proves vendor provenance, current vulnerability status, supported servicing
or permission to run SQL Developer. Require independent vendor verification,
current per-platform SBOM and vulnerability evidence, EULA and runner review
on Governance #194 before any execution. Keep Sandbox #50 gated.
Rollback by reverting the candidate changes without changing consumer pins.
