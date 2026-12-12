# API and database report fixtures

[Issue #20](https://github.com/Azesp/devops/issues/20) tracks the producer contract. These isolated cases propose how required checks could map to [schema 1.0](../reporting/schemas/report-v1.schema.json). No workflow calls the fixture to publish a result. Actual CLI formats, execution and final policy still require independent review.

## Reproduce

From a DevOps checkout with [reporting requirements](../reporting/requirements.txt) installed, run

```sh
python3 -B -m unittest discover -s reporting -p test_producer_fixture.py -v
```

The existing report-contract CI job discovers these tests. They use temporary directories, the actual validator, aggregator and HTML renderer. No server, credentials, database or artifact upload is required.

## Proposed mapping

Each event represents one required check with an allowlisted code and a nonnegative integer duration in milliseconds. The fixture models sequential checks and sums their durations. The run ID and tool version identify a synthetic example. Use independently verified run identity and elapsed time for a future real producer.

| Observed outcome | Report behavior |
| --- | --- |
| Assertion, contract or latency checks pass | API success |
| Clean dry run, successful migration or verified recovery | Database success |
| Muted failure, pending rebase, failed assertion, contract or latency | Fail the API gate even if the process returned zero |
| Drift, breaking change, unreviewed override, migration failure, rollback or pending recovery | Fail the database gate even if rollback succeeded |
| Cancellation or tool error | Mark error and count the incomplete check as failed |
| Required check skipped | Increment skipped and block the gate |
| Missing producer | Leave the report absent so the aggregator names the missing category |
| Empty, unknown, malformed or cross-tool outcomes | Reject before writing a report |

For mixed results, error takes precedence over failed, then skipped, then passed. A later success within the same report cannot erase a failure. Recovery requires a separate clean result. A production workflow must isolate runs and prevent stale reports from satisfying a missing producer.

## Evidence boundaries

The [legacy review](https://github.com/Azesp/azesp-governance/blob/343edf362896e955e7bf3624888a65ae54d6ac90/planning/assessments/RESUME-PREPARATION.md) identified normal zero exits and sensitive raw report fields. The generic validator cannot infer outcome semantics from a finding code. Its JSON summary preserves producer fields.

[The fixture](../reporting/producer_fixture.py) builds new objects from known codes and timings. It discards supplied gates and raw fields, uses fixed messages and emits no artifacts. Tests inject a sentinel into headers, payloads, exceptions, SQL, connection details and artifact references, then check the serialized report and consolidated output. Real adapters still need verified field mappings and separate artifact sanitation before publication.
