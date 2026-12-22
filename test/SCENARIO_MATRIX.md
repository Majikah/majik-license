# MajikLicense test scenario matrix

This matrix separates focused unit tests, provider-contract/integration tests, and full lifecycle end-to-end tests. A scenario is marked covered only where a test exists; that label does not imply the test has passed in every environment. Test execution is tracked separately from coverage and recorded through manual maintainer runs.

## Scenario map

| Scenario ID | Lifecycle area | Positive/negative scenarios | Primary test coverage | Checklist mapping |
|---|---|---|---|---|
| E2E-01 | Draft, issue, acceptance, collect, finalize | Issue an acceptance-required draft, serialize the pending license, accept with a real recipient key, serialize the response, collect it, finalize, and round-trip the finalized bytes and JSON. | `test/e2e/lifecycle.test.ts` — full lifecycle scenario; `test/unit/issuer-lifecycle-v1.test.ts`; `test/unit/recipient-lifecycle-v1.test.ts` | Phase 1 issuance; Phase 3 issuance/acceptance/finalization |
| E2E-02 | Issuer-only issuance | Acceptance mode `none` finalizes immediately; verify resulting JSON/CBOR documents are equivalent. | `test/e2e/lifecycle.test.ts` — issuer-only scenario; `test/unit/issuer-lifecycle-v1.test.ts` | Phase 3 automatic finalization |
| E2E-03 | Pending/runtime gate | Pending documents do not expose entitlements and protected callbacks do not execute. | `test/e2e/lifecycle.test.ts`; `test/unit/verifier-runtime.test.ts` | Phase 4 finalized/verified/usable distinction; Phase 5 runtime gate |
| E2E-04 | Trust, audience, subject, integrity | Reject untrusted issuer keys, wrong audiences, unlicensed subjects, and post-issuance payload tampering. | `test/e2e/lifecycle.test.ts`; `test/unit/verifier-v1.test.ts` | Phase 4 independent trust and contextual verification |
| E2E-05 | Validity and expiration | Verify immediately before expiry and reject at the exact expiry boundary using an injected verification time. | `test/e2e/lifecycle.test.ts`; `test/unit/verifier-v1.test.ts` | Phase 4 validity and expiration |
| E2E-06 | Recipient acceptance integrity | Reject wrong audience/key acceptance, altered responses, and duplicate collection/replay. | `test/e2e/lifecycle.test.ts`; `test/unit/recipient-lifecycle-v1.test.ts`; `test/unit/issuer-lifecycle-v1.test.ts` | Phase 3 recipient acceptance and collection |
| UNIT-01 | Draft and document validation | Valid/invalid schemas, exact fields, secret-bearing input, resource bounds, versions, and immutable documents. | `test/unit/payload-validator.test.ts`; `test/unit/document-validator.test.ts`; `test/unit/factory.test.ts` | Phase 1 validation and resource boundaries |
| UNIT-02 | JSON/CBOR wire format | Deterministic encoding, binary field mapping, parse/serialize equivalence, malformed inputs, and container handling. | `test/unit/document-serialization.test.ts`; `test/unit/v1-wire.test.ts`; `test/unit/cbor-x-codec.test.ts`; `test/unit/cbor-container.test.ts` | Phase 2 encoding/decoding |
| UNIT-03 | Revocation and extension policy | Fresh, stale, revoked, unknown, malformed, unavailable and mismatched revocation results; critical extension evaluation success/failure. | `test/unit/verifier-v1.test.ts` | Phase 4 revocation and critical extension checks |
| INT-01 | Activation receipt verification | Directly trusted authority, exact license/subject/key binding, challenge consumption, replay outcomes, and seat policy. | `test/unit/activation-receipt-verifier-v1.test.ts`; `test/unit/verifier-activation.integration.test.ts` | Phase 4 activation receipt and state-provider contracts |
| INT-02 | Issuer/recipient cryptographic adapters | Real Majik Key and Majik Signature key operations, acceptance statements, signatures, and issuer proof validation. | `test/unit/crypto-adapters.test.ts`; `test/unit/issuer-recipient.test.ts` | Phase 2 cryptographic adapters; Phase 3 proof validation |
| INT-03 | Threshold and parallel response collection | Two of three distinct recipients independently accept from the same pending base; issuer merges both responses without losing prior proofs, refuses finalization below threshold, and finalizes once the threshold is met. | `test/unit/recipient-lifecycle-v1.test.ts` — threshold-mode lifecycle and independent response merge | Phase 3 acceptance, collection, and finalization |
| INT-05 | Signature expiry, envelope seals, and finalization attestation | Verify unbounded/future-expiry licenses and exact expiry boundaries; reject mismatched issuer/recipient `validUntil`, missing/tampered/misattributed seals, changed finalization statement fields, invalid/expired detached signatures, and missing issuer records. | `test/unit/verifier-v1.test.ts` — signature validity, seal, finalization, and issuer-record adversarial cases | Phase 4 validity, finalization integrity, and signature verification |
| INT-04 | Issuer trust-key lifecycle | Reject issuer descriptor mismatch, revoked keys, keys outside their issuance validity period, and unavailable trust providers; continue verifying historical licenses signed while a retired key was valid. | `test/unit/verifier-v1.test.ts` — issuer trust lifecycle cases | Phase 4 independent issuer trust |
| INT-06 | Adversarial issuer acceptance-response collection | Reject wrong subject/purpose/domain/license/payload context, unlisted signer identities, conflicting responses from the same stale pending base, and duplicate collection without mutating prior documents. | `test/unit/issuer-lifecycle-v1.test.ts`; parallel same-base threshold merging in `test/unit/recipient-lifecycle-v1.test.ts` | Phase 3 recipient-response validation and collection |
| CLI-01 | CLI lifecycle and filesystem | Issue/accept/collect/finalize handler delegation, no-overwrite behavior, inspect, verify, and entitlement gating. | `test/cli/lifecycle.test.ts`; `test/cli/verification.test.ts`; `test/cli/program.test.ts`; `test/cli/provider.test.ts` | Phase 3/4 CLI handlers |

## Explicitly unclaimed coverage

The SDK does not currently ship production implementations for the following host responsibilities, so a passing fake-provider test must not be represented as production-system validation:

- Durable multi-process activation storage, transactional seat reservation, and deployment-specific concurrency behavior.
- Authenticated first-time enrollment, account identity proof, ongoing session/device proof-of-possession, or platform hardware attestation.
- Secure generated-recipient-key recovery phrase delivery, publisher notification/claim workflow, and production secret/log/telemetry review.
- Issuer-delegated activation authority chains, transfer/reactivation, and bounded offline leases.
- Independent implementation interoperability vectors, sustained fuzz/property testing, and differential CBOR testing against external implementations.

These remain tracked by `CHECKLIST.md` and `ROADMAP.md`. The matrix will grow as the SDK surface and host adapters are implemented. It is not a claim that every conceivable input can be enumerated or that all current tests have been executed.
