# Security reporting

Use dotnet-security.yml for direct and transitive NuGet audit, secret-scan.yml for Gitleaks, and sast.yml for Semgrep.

## Scanner approval

Production callers must supply reviewed registry image digests. Record scanner version, digest, license, vulnerability review and approval in governance before adoption. A digest format check is not an approval mechanism.

## Report handling

Retain JSON and SARIF artifacts for 14 days. Never upload raw credentials. Treat source snippets and security findings as restricted repository data. Do not publish reports to public endpoints.

## Gates

- NuGet high and critical findings block.
- Secret findings block.
- SAST errors block; warnings and notes are reported.
- Scanner failures and missing reports block.

## Acceptance

Verify clean and failing fixtures, actual SARIF severity mapping, redaction of synthetic secrets, artifact retention on failure, and cross-repository execution. Rule fixtures contain intentionally insecure code and must not be included in production builds or production scan targets. Exclusions must be narrowly scoped and reviewed.
