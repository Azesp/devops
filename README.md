# devops
Azesp reusable CI/CD

## Independent review follow-up (SOL-01 and SOL-04)

Inventory every C#, F# and VB project below the solution root, including generated source trees. Only .git, bin and obj directories are ignored. A nested project missing from both files must fail validation. Symlinks are unsupported.

Only Azesp/devops also excludes build-failure/Failure.csproj and test-report-failure/Failure.csproj. Those deliberately failing fixtures have separate negative checks.

The reusable build and build-test workflows default to the existing project, SLN or SLNX contract. To migrate, check in the paired root files, set solution to the explicit root .sln filename and set paired-solutions to true in both callers. This enables the full inventory check and dual-format test matrix. The DevOps positive callers opt in. Legacy CI exercises project build, project test and unpaired SLNX test without that input. Do not change a production reference until independently cleared.

Manual dispatch retains test-report.slnx and paired-solutions=false. To exercise the repository standard explicitly select Azesp.DevOps.sln with paired-solutions=true.
