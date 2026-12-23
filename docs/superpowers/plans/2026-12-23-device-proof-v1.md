# MJKLIC V1 Device Proof-of-Possession Implementation Plan

> For agentic workers: implement in small, test-first batches. This plan is a proposed execution sequence; no implementation task is complete until the maintainer runs the required commands and reports the results.

**Goal:** Enforce `deviceBindingPolicy: { mode: "registered-key", required: true }` using a registered device public key, fresh device-session challenge, detached purpose-specific signature, trusted device registry, and durable replay-state provider.

**Implementation status:** The SDK contracts, canonical statement and signing helper, registry resolution, device challenge issuance/consumption, detached verifier enforcement, combined proof challenge preparation, per-operation runtime evidence provider, and focused real-key tests are implemented in the current feature branch. Publisher registry/enrollment services, durable shared registry/replay storage, platform secure-storage adapters, and attestation validation are intentionally not implemented here. No local typecheck/test/build result is claimed; maintainer validation is required before merge.

**Design:** [MJKLIC V1 Device Proof-of-Possession Design](../specs/2026-12-23-device-proof-v1-design.md)

## Constraints

- Keep device proof separate from subject/account enrollment, recipient acceptance, activation receipts, and subject-session proof.
- Never treat a device fingerprint or OS/hardware metadata as proof.
- Resolve device public keys and status from an independently configured registry scoped to the authenticated subject.
- Respect the issuer-signed `allowedFingerprints` policy; no allowlist means registered active devices only, not arbitrary devices.
- Bind the exact finalized license, canonical payload, issuer, subject, one audience, device ID/fingerprint, trusted registry algorithm set, purpose, challenge, nonce, and timestamps.
- Use a distinct `MJKLIC:DEVICE-SESSION:V1\0` domain and deterministic-CBOR statement.
- Require a 32-byte nonce and maximum five-minute challenge lifetime; allow hosts to choose shorter expiries.
- Verify the detached signature and exact algorithm set before atomic challenge consumption.
- Permit idempotency only for the same proof digest and exact context while still fresh.
- Fail closed for missing, untrusted, revoked, malformed, stale, replayed, or unavailable device state.
- Preserve runtime verification as defense in depth; do not cache `usable` beyond proof freshness.
- No CI workflows or new dependencies.

## Task 1 — Finalize contracts and canonical statement

**Files:** `src/core/types/device.ts`, `src/device/types.ts`, `src/device/index.ts`, `src/core/types/options.ts`, `src/core/types/index.ts`, protocol canonicalization and public exports.

- Replace the raw byte-only proof placeholder with typed `DeviceProofChallengeV1`, `DeviceProofV1`, and `DeviceProofStatementV1`.
- Add typed device registry, challenge issue/consume requests, discriminated state results, and state-provider interfaces.
- Retain a client-side `DeviceProofSigningProvider` whose contract signs canonical statement bytes under the SDK-selected device-session domain through an opaque local-key capability; it must not export device private keys. The legacy opaque-byte provider remains deprecated compatibility scaffolding.
- Define the exact fingerprint/key-descriptor validation path and exact registry algorithm-set semantics.
- Add `MJKLIC:DEVICE-SESSION:V1\0` and deterministic-CBOR statement builder/encoder.
- Define challenge lifetime validation with a 300-second V1 hard ceiling and license-expiry boundary.
- Add type-contract, canonical-statement, and boundary tests.

## Task 2 — Device registration trust boundary

**Files:** `src/device/types.ts`, device provider tests, device documentation.

- Define the trusted registry resolution contract and active/retired/revoked lifecycle.
- Validate subject scoping, device ID, fingerprint-to-key-set binding, required algorithms, registration time, and registry result shape.
- Enforce the signed `allowedFingerprints` list exactly; reject empty lists and non-members.
- Document authenticated registration, one-time enrollment challenge, replacement, revocation, and device-count/slot concurrency as host-owned behavior.
- Keep platform attestation optional and separately trusted; it must never replace key proof.

## Task 3 — Challenge state and proof lifecycle

**Files:** `src/verifier/majik-license-verifier-v1-service.ts`, `src/verifier/majik-license-verifier.ts`, `src/verifier/types.ts`, `src/core/types/options.ts`, device modules.

- Inject and validate the device registry and durable challenge-state providers.
- Add `createDeviceProofChallenge()`; verify every non-device gate before issuing a challenge.
- Add a combined `createRequiredProofChallenges()` path for licenses requiring both subject-session and device-session proofs so the independent challenge APIs do not deadlock.
- Validate exact evidence shape, challenge context, 32-byte nonce, canonical times, maximum lifetime, license validity, proof freshness, subject/audience, device status, and allowlist.
- Reconstruct canonical statement from verifier-derived context and trusted registry data.
- Verify detached signature against the exact registered device signer and registry-required algorithms.
- Consume challenge state only after signature verification; accept only `consumed` or exact-context `already-consumed`.
- Keep registered-key verification fail-closed whenever a required dependency is absent.
- Reject unexpected device proofs when the signed policy is `none`.

## Task 4 — Runtime and application integration

**Files:** `src/runtime/types.ts`, `src/runtime/majik-license-runtime.ts`, documentation/examples.

- Define a per-operation evidence acquisition path or injected provider for current subject/device context and fresh subject/device proofs.
- Preserve the existing `MajikLicenseRuntime` facade and delegate every verification decision to `MajikLicenseVerifier`.
- Ensure `verifyDetailed()`, entitlement checks, and `protect()` cannot reuse expired proof or stale `usable` state.
- Keep server-side authorization and host authentication outside the SDK.
- Add host integration guidance for platform-protected keys, device replacement, revocation, and device-slot enforcement.

## Task 5 — Adversarial tests and documentation

- Add all positive, negative, replay, concurrency, subject-isolation, cross-purpose, partial-hybrid, stale-proof, device-replacement, and combined-proof tests listed in the design.
- Update `MJKLIC_SPEC.md`, `docs/API_SURFACE.md`, `docs/THREAT_MODEL.md`, `docs/ISSUANCE_LIFECYCLE.md`, `ROADMAP.md`, `CHECKLIST.md`, and `test/SCENARIO_MATRIX.md`.
- Clearly label in-memory state implementations as test doubles; production registry/replay durability and atomicity remain host-owned.
- Run locally before merge:

~~~bash
npm run typecheck
npm run typecheck:test
npm test -- test/unit/device-proof.test.ts
npm test -- test/unit/verifier-v1.test.ts
npm test -- test/unit/subject-session-proof.test.ts
npm test -- test/unit/crypto-adapters.test.ts
npm test -- test/unit/verifier-runtime.test.ts
npm test
npm run build
~~~

Do not mark the implementation complete until the maintainer reports all required commands passing and production-provider concurrency tests are tracked separately.
