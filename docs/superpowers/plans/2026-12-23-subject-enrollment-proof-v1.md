# Subject-Key Enrollment Proof-of-Possession V1 Implementation Plan

> For the implementation batch following the approved design. This plan is not itself evidence that enrollment code or production host services exist.

**Goal:** Prevent the issuer from signing a new MJKLIC V1 payload containing a subject public-key binding until the corresponding key has completed a fresh, purpose-specific enrollment proof.

**Design:** `docs/superpowers/specs/2026-12-23-subject-enrollment-proof-v1-design.md`

## Execution status

The SDK implementation is now present on `feat/subject-enrollment-proof-v1`:

- Added public challenge/proof/statement/state-provider and local signing contracts.
- Added the dedicated enrollment domain, deterministic-CBOR statement builder/encoder, and `createSubjectEnrollmentProofV1()`.
- Added issuer challenge preparation and mandatory proof verification for every embedded subject-key binding.
- Verified the detached signature and complete issuer-selected algorithm set before challenge consumption; re-checks freshness immediately before verification and consumption, and supplies a separate `consumedAt` timestamp to the state provider.
- Added issuer-generated `enrolledAt` / `enrollmentProofId` provenance and rejected caller-supplied values.
- Extended generated-recipient-key issuance to sign the same enrollment statement through the generated key handle.
- Added real-key issuer tests, in-memory replay-state test fixtures, and the subject-enrollment domain conformance vector.
- Updated existing subject-session, device-proof, issuer-lifecycle, and activation integration fixtures to enroll subject keys before issuance.

**Maintainer manual validation is pending.** The hosted repository-editing environment has not executed TypeScript, Vitest, or build commands. The in-memory provider is test-only; publishers must still provide authenticated account context and production durable/shared atomic challenge storage.

## Constraints

- Authenticate the subject/account in the host before issuing an enrollment challenge; the SDK does not authenticate people or accounts.
- Apply the proof gate to every `SubjectKeyBinding` in a newly issued V1 payload, including bindings designated for acceptance or session proof.
- Keep enrollment distinct from acceptance, activation, subject-session proof, and device-session proof.
- Bind issuer/key, license ID, exact audience set, subject, fingerprint, full public-key descriptor-set digest, exact algorithm set, challenge ID, 32-byte nonce, and canonical timestamps.
- Use `MJKLIC:SUBJECT-ENROLLMENT:V1\0` and deterministic CBOR.
- Verify all required detached signature components before atomic challenge consumption.
- Populate `enrolledAt` and `enrollmentProofId` only after proof verification.
- Preserve immutable drafts and finalized documents; do not mutate existing licenses or add secret/proof data to the payload.
- The generated-recipient-key convenience path must prove control through its trusted generated-key handle and cannot bypass enrollment.
- Keep runtime input validation at every untrusted boundary. No CI or GitHub Actions workflows are added.

## Task 1 — Public contracts and canonical statement (implemented)

**Planned files:**
- Create `src/core/types/subject-enrollment.ts`.
- Update `src/core/types/index.ts` and `src/index.ts`.
- Update `src/issuer/types.ts` and relevant issue options.
- Update `src/protocol/v1/canonical.ts`.
- Create `src/subject-enrollment/statement.ts` and `src/subject-enrollment/index.ts`.

**Steps:**
- Add typed challenge, proof, canonical statement, issue input, challenge request, state-provider request/result, and signing-provider contracts.
- Add `MJKLIC_V1_SUBJECT_ENROLLMENT_DOMAIN`.
- Build the canonical sorted public-key descriptor set and digest using shared helpers; cross-check the fingerprint through the Majik Key implementation.
- Add deterministic-CBOR statement encode/build helpers and public exports.
- Define bounds for challenge ID, proof age, nonce size, descriptor count/size, and challenge lifetime.
- Add focused type-contract, malformed-input, key-set-digest, and canonical-byte tests.

## Task 2 — Detached local signing and verification (implemented through the enrollment signing provider and V2 adapter)

**Planned files:**
- Update `src/adapters/majik-key/types.ts` and `src/adapters/majik-key/majik-key-provider-adapter.ts`.
- Update `src/adapters/majik-signature/types.ts` and `src/adapters/majik-signature/majik-signature-v2-adapter.ts`.
- Update adapter tests.

**Steps:**
- Add the enrollment purpose to local signing request types or provide a dedicated typed helper without weakening existing purpose restrictions.
- Use the local non-exporting Majik Key handle to sign the SDK-generated statement.
- Verify detached V2 records against the exact proposed descriptor set and algorithm profile.
- Require signature timestamp = `provedAt` and `validUntil` = challenge expiry.
- Test locked key, wrong key, invalid key descriptor, unsupported algorithm, missing component, partial hybrid signature, and purpose-domain substitution.

## Task 3 — Challenge state and issuer enforcement (implemented)

**Planned files:**
- Create `src/core/types/subject-enrollment.ts` provider contracts or place them in a dedicated enrollment module, consistent with the approved design.
- Update `src/issuer/majik-license-issuer.ts`, `src/issuer/types.ts`, and `src/issuer/majik-license-issuer-v1-service.ts`.
- Update issuer service/facade tests.

**Steps:**
- Inject and validate `SubjectEnrollmentStateProvider` in the issuer implementation.
- Add challenge preparation bound to a valid draft, configured issuer identity, exact audience set, selected binding, and the exact issue algorithm set.
- Add one proof per key binding to the issue request; reject missing, duplicate, mismatched, and unexpected proof inputs.
- Reconstruct the statement from issuer-controlled context and the current immutable draft.
- Verify the detached signature and expected signer before atomic state consumption.
- Only after every required proof passes, construct trusted binding snapshots with issuer-generated `enrolledAt` and `enrollmentProofId`.
- Sign the new immutable payload; never mutate the supplied draft.
- Fail closed if challenge state or detached verification is unavailable.
- Test no-key drafts, one-key and multi-key drafts, multi-subject drafts, acceptance binding, session policy, and issuance rollback/failure behavior.

## Task 4 — Generated-key provisioning integration (implemented)

**Planned files:**
- Update `src/provisioning/types.ts` and `src/issuer/majik-license-issuer-v1-service.ts`.
- Update generated-recipient-key issuer and provisioning tests.

**Steps:**
- Define a narrow proof capability that signs the enrollment statement using the just-generated key handle without exporting private material.
- Require the generated provider to prove it generated/controls the exact public descriptor set returned.
- Reuse the same issuer-side verifier and challenge-state rules; do not create a weaker special-case proof.
- Preserve one-time recovery material separation, disposal-on-failure, and existing single-subject/acceptance restrictions.
- If a configured provider cannot supply the proof capability, fail closed rather than treating a fingerprint as proof.

## Task 5 — Adversarial tests and conformance vectors

Cover at least:
- Valid proof for the exact proposed complete key set.
- Wrong issuer, issuer key, license ID, audience set, subject ID, fingerprint, key-set digest, key ID, signer, and required algorithm set.
- Missing, duplicate, unexpected, malformed, expired, future-dated, and over-five-minute challenges/proofs.
- Non-32-byte nonce and non-canonical timestamp inputs.
- Invalid signature, partial hybrid signature, unsupported profile, and algorithm downgrade.
- Reuse of a challenge with a different proof, changed key set, different subject, or another license.
- Exact same-proof idempotency only when the state provider confirms the full original context.
- Missing/failed state provider and concurrent challenge consumption.
- Every subject/key binding in a multi-subject/multi-binding draft must be proven; no partial issuance.
- Caller-supplied `enrolledAt` / `enrollmentProofId` cannot bypass verification.
- Generated-key provisioning cannot bypass enrollment or export private bytes.
- Enrollment proof cannot satisfy recipient acceptance, activation, subject session, or device session policy.
- Enrollment purpose-domain and canonical statement conformance vectors.

## Task 6 — Documentation and manual validation

Update:
- `MJKLIC_SPEC.md`
- `docs/ISSUANCE_LIFECYCLE.md`
- `docs/ACTIVATION_AND_KEY_PROVISIONING.md`
- `docs/API_SURFACE.md`
- `docs/THREAT_MODEL.md`
- `ROADMAP.md`
- `CHECKLIST.md`
- `test/SCENARIO_MATRIX.md`

Maintainer manual validation before merge:

~~~bash
npm run typecheck
npm run typecheck:test
npm test -- test/unit/subject-enrollment.test.ts
npm test -- test/unit/issuer-lifecycle-v1.test.ts
npm test -- test/unit/crypto-adapters.test.ts
npm test -- test/unit/subject-session-proof.test.ts\nnpm test -- test/unit/device-proof.test.ts\nnpm test -- test/unit/verifier-activation.integration.test.ts\nnpm test -- test/unit/issuer-recipient.test.ts
npm test
npm run build
~~~

No result is claimed until the maintainer reports the commands passing. Production account authentication, shared database atomicity, platform key security, and publisher application behavior require separate host integration tests.
