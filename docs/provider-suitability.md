# Provider gate candidate for DevOps #78

[Governance #194](https://github.com/Azesp/azesp-governance/issues/194)
defines the pending schema. The registry is vendored from
[c3b0db5](https://github.com/Azesp/azesp-governance/blob/c3b0db5d68cc88752981cc7b001a31faa6921e26/planning/providers/registry.json).
The consumer validates the byte digest before parsing and uses the same
closed schema. No runtime branch lookup, caller override or network dependency.
Review updates to the registry, schema, pinned digest and source SHA together.
No consumer pins change. Adoption awaits both accepted PRs and #174 coordination.

The reusable SBOM workflow retains the existing license report and exit status.
For Azesp/factory-sandbox only, the candidate contract adds a denial check for
both Azesp.FactorySandbox.sln and Azesp.FactorySandbox.slnx, non-packable test declarations, exact restored targets,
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

Dispatch Provider manifest evidence only from DevOps main after
review. No inputs, PR checkout, repository secrets, registry credentials,
Docker, layers or artifact upload. An ephemeral GitHub-hosted
runner checks only pinned public metadata. Checkout uses read-only contents
permission without credential persistence. The fixed endpoints and manifest
hash constrain the SQL config request. Success verifies digest correlation
only. Failure must remain visible.

The MCR registry returned HTTP 307 twice on 2026-12-13 UTC for the
pinned SQL config. Only centralus.data.mcr.microsoft.com was observed.
Allow at most two HTTPS 307/308 hops to that exact host and config digest
path. No arbitrary redirects or forwarded credentials. Do not log signed
URLs. Other regions require new evidence and review.

The local metadata probe matched the CU20 manifest. Both the redirected
configuration and Docker Hub tag lookup remained unreachable (URL errors).
Earlier Docker Hub and vendor security/terms requests returned proxy HTTP
403. No current platform binding, CVE inventory, provenance, supported
servicing, Developer edition or EULA clearance. Recheck independently
on Governance #194. Do not dispatch until reviewed main merge.

## Scope and synchronized updates

The workflow binds SOLUTION to inputs.solution. Both root solution formats
enforce the same pending denial. Other Sandbox paths with provider projects
or relevant CycloneDX components also fail closed. Unrelated calls retain
the original SPDX result and report. Missing caller inputs fail. The tests
execute the actual workflow shell block with isolated reports.

Copy schema.py and registry.json from the reviewed Governance SHA without
transformations. Record SHA and both SHA-256 digests in source.json and pin
that file's SHA-256 plus the revision independently in verify.py. Run the
offline sibling comparison from planning/providers/README.md. Request
independent review for both repositories before adoption. For rollback
restore both vendored files and pins together. Expired snapshots still deny
use at or after the UTC deadline. No consumer pin changes.

## #80 dispatch and trust

The #78 run skipped because main was unprotected. Under Governance #198
branch protection is independent of routine CI eligibility. Before manual
dispatch compare the live Azesp/devops main SHA with the independently
reviewed merge and its successful checks. Inspect the resulting run SHA
before relying on evidence. Discard mismatches and repeat review. Checkout
is pinned to that dispatch SHA. No PR code, secrets, layers or image runs.

The reusable workflow audit found no other ref_protected execution predicate.
Do not extend this exception to publishers, privileged operations, approvals
or releases. Those retain trusted revision and configured protection controls.
If dispatch fails or produces unexpected evidence, stop using its results
and revert the workflow change through review. No provider grants.

### Metadata denial diagnostics (#78)
A rejected HTTP response reports only its status. A platform mismatch,
digest mismatch, rejected redirect or size violation reports the local
check that failed. Other parser and transport failures show the exception
class only. Do not paste raw signed redirect URLs, headers or payloads into
logs. Investigate the failed check against current official evidence.
A successful match still grants no execution or redistribution permission.

[Reviewed dispatch 49206108608](https://github.com/Azesp/devops/actions/runs/49206108608/job/151374757130)
matched the MCR manifest but rejected a configuration redirect and detected
PostgreSQL digest drift. Compare the reported linux/amd64 observation to
the reviewed registry and official image history. The output accepts only
a lowercase SHA-256 identifier. A mismatch still fails. Redirect failures
identify the rule without exposing a signed URI or changing the allowlist.
Do not copy an observed digest into a pin without independent provenance,
servicing, vulnerability, terms and platform review.
