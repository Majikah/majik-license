# Phase 6 Security Review and Residual Risks

**Review type:** Repository-level engineering review of the implemented MajikLicense SDK surface.  
**Status:** Phase 6 test and documentation consolidation; not an independent cryptographic audit, penetration test, or production-host assessment.

## 1. Scope and method

This review cross-checks the Phase 6 adversarial-hardening goals against the current source, tests, protocol documentation, and provider contracts. It records both implemented controls and boundaries that the repository does not own.

The review covers:

- Strict JSON and deterministic-CBOR parsing, canonicalization, document bounds, and container framing.
- Issuer/recipient signature roles, exact algorithm policy, expiry, finalization seals/attestations, and purpose-domain separation.
- Independent issuer/activation-authority trust, revocation results, activation receipt binding, challenge replay, and seat-provider contracts.
- Generated-recipient-key recovery material separation and the limits of application-controlled delivery.
- Device/session identity assumptions, offline/time limitations, and runtime `protect()` enforcement.
- Existing RFC 8949 vectors and JSON/CBOR representation consistency.

The deterministic parser mutation corpus added in this phase is bounded and seeded. It is a reproducible regression corpus, not continuous coverage-guided fuzzing and not evidence of exhaustive parser correctness.

## 2. Evidence and engineering disposition

| Area | Repository evidence | Disposition |
|---|---|---|
| JSON parsing | `test/unit/strict-json-codec.test.ts`; `test/unit/phase6-parser-hardening.test.ts` | Duplicate keys, prototype-sensitive keys, malformed strings/numbers, truncation/trailing input, and resource ceilings have focused tests plus a deterministic mutation corpus. |
| CBOR parsing and containers | `test/unit/cbor-x-codec.test.ts`; `test/unit/cbor-container.test.ts`; `test/unit/phase6-parser-hardening.test.ts` | Deterministic encoding rules, duplicate keys, unsupported items, malformed/truncated container data, single-item framing, and byte/string/depth/node boundaries have focused tests. |
| JSON/CBOR consistency | `test/unit/v1-wire.test.ts`; `test/unit/document-serialization.test.ts`; `test/unit/phase6-parser-hardening.test.ts` | Schema-specific canonical payload equivalence, wire mapping, RFC 8949 examples, and a deterministic shared-value corpus are covered. An independent second MJKLIC implementation is not available in this repository. |
| Signature integrity and roles | `test/unit/verifier-v1.test.ts`; `test/unit/crypto-adapters.test.ts`; `test/unit/issuer-lifecycle-v1.test.ts`; `test/unit/recipient-lifecycle-v1.test.ts` | Issuer/recipient stripping, duplicate and role-confused records, expiry mismatch, finalization tampering, stale/conflicting responses, threshold handling, and cross-purpose domain reuse have regression coverage. |
| Trust and revocation | `test/unit/verifier-v1.test.ts` | Independent issuer trust, key lifecycle, revocation reference binding, freshness, expiry, revoked/unknown outcomes, missing providers, and provider failure are covered at the SDK boundary. Provider authentication and distribution remain host-owned. |
| Activation | `test/unit/activation-receipt-verifier-v1.test.ts`; `test/unit/verifier-activation.integration.test.ts` | Signed-policy gating, exact license/issuer/subject/key binding, receipt tampering, challenge replay, idempotency, seat exhaustion, and unavailable state are covered with test providers. The in-memory provider does not prove distributed database atomicity. |
| Provisioning-secret separation | `test/unit/issuer-recipient.test.ts`; `test/unit/document-serialization.test.ts`; `test/unit/v1-wire.test.ts` | The SDK tests cover one-time reveal/disposal and exclusion of recovery material from license and generic serialization paths. The SDK cannot test a publisher's email, reveal page, logs, analytics, crash reporting, or support tooling. |
| Device, session, and account proof | Activation receipt tests and the documented provider contracts | A receipt cannot self-assert a trusted local device fingerprint. Full subject enrollment, ongoing session proof-of-possession, platform device-key protection, and hardware attestation are not shipped production implementations. |
| Runtime enforcement | `test/unit/verifier-runtime.test.ts`; `test/e2e/lifecycle.test.ts` | Unusable licenses fail runtime entitlement gates and protected callbacks are gated. `protect()` remains bypassable by an attacker who controls or patches the client process. |
| Offline/time policy | `docs/THREAT_MODEL.md`; `docs/ACTIVATION_AND_KEY_PROVISIONING.md` | Offline global replay/seat enforcement, live revocation, and trustworthy wall-clock time are explicitly residual risks; no silent offline guarantee is made. |

## 3. Residual risks and release gates

| Priority | Residual risk | Owner / required next step |
|---|---|---|
| High | `ActivationStateProvider` is a contract, not a shipped durable multi-process database implementation. A test double cannot prove transactional seat reservation, cross-worker challenge consumption, or recovery after process failure. | Publisher/service host: implement shared durable storage with transactions or compare-and-swap, unique challenge/activation IDs, reservation expiry, and concurrency tests against the actual database. |
| High | Authenticated subject enrollment, account-key binding, ongoing session proof, and complete device proof-of-possession are not shipped as production flows. | Phase 5/application integration: authenticate the account, issue fresh context-bound challenges, verify every required algorithm component, and use protected device-key storage where supported. |
| High | The explicit publisher-custodial key-provisioning path exposes a recovery phrase to trusted publisher code. SDK serialization tests cannot guarantee that the application never logs, persists, emails, screenshots, or forwards it. JavaScript strings cannot be reliably zeroized. | Publisher application: use a versioned recovery profile, recipient-authenticated one-time reveal, re-authentication, strict retention controls, and tests that inspect real mail/log/analytics/crash-report adapters. Prefer recipient-side key generation for high-assurance custody. |
| High | Offline clients cannot guarantee global one-time activation, concurrent seat limits, immediate revocation, or trusted current time without a trusted online state/time source. | Publisher policy: define signed bounded offline/grace leases and time rollback behavior, or require online checks for sensitive operations. |
| Medium | The repository has RFC 8949 reference examples and internal JSON/CBOR equivalence tests, but no independent implementation or published MJKLIC conformance corpus. | Interoperability/release work: publish versioned positive/negative vectors and run another implementation against them. |
| High | Repository tests do not replace an independent cryptographic review or deployment penetration test. | Before stable release: commission review of canonicalization, algorithm profiles, trust provisioning, key rotation/revocation, device/session proof, offline use, and application integration. |
| Medium | Local `protect()` enforcement can be removed or bypassed by a hostile user controlling the process. | Publisher application: enforce high-value authorization on a trusted backend; treat the SDK runtime as defense in depth. |

These are deliberately not marked as production features merely because an interface or in-memory test double exists.

## 4. Phase 6 completion boundary

This consolidation completes the repository-owned Phase 6 regression additions and documents the review findings. It does not claim:

- a sustained coverage-guided fuzzing campaign;
- differential validation against an independent MJKLIC implementation;
- production activation/revocation database correctness;
- secure publisher mnemonic delivery or telemetry controls;
- production subject enrollment, session, or device proof; or
- an external cryptographic audit.

The remaining items above stay release gates and are carried into the applicable Phase 5/Phase 7 integration and release work. Test coverage and test execution are tracked separately; maintainers must run the documented commands manually before merge.

## 5. Manual validation for this consolidation

```bash
npm run typecheck
npm run typecheck:test
npx vitest run test/unit/phase6-parser-hardening.test.ts test/unit/strict-json-codec.test.ts test/unit/cbor-x-codec.test.ts test/unit/cbor-container.test.ts
npx vitest run test/unit/verifier-v1.test.ts test/unit/activation-receipt-verifier-v1.test.ts test/unit/verifier-activation.integration.test.ts test/unit/crypto-adapters.test.ts
npx vitest run test/unit/issuer-lifecycle-v1.test.ts test/unit/recipient-lifecycle-v1.test.ts test/unit/issuer-recipient.test.ts test/unit/verifier-runtime.test.ts
npm test
npm run build
```

No CI workflow changes are part of this phase consolidation.
