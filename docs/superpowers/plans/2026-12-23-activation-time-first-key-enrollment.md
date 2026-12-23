# MJKLIC V1 Activation-Time First-Key Enrollment Implementation Plan

> Implementation plan for the approved design. The SDK contracts, helpers, verifier path, and focused tests are now present in the draft implementation PR; maintainer-run typecheck, audit, tests, and build remain pending.

**Goal:** Allow an activation-required license with no issuer-pre-enrolled subject key to be activated only after an independently authenticated activation authority verifies fresh recipient key possession and signs the resulting subject/license/key association in the detached activation receipt.

**Design:** [MJKLIC V1 Activation-Time First-Key Enrollment Design](../specs/2026-12-23-activation-time-first-key-enrollment-design.md)

## Constraints

- Keep pre-issuance SubjectEnrollmentProofV1 and its issuer enforcement unchanged.
- Keep pre-enrolled activation receipts compatible and on their existing exact-binding path.
- Allow first-time enrollment only when the selected subject has zero issuer-signed key bindings. Any existing-but-mismatched binding must fail; do not fall back.
- Authenticate the account and resolve the SubjectId in the activation-authority host before issuing a first-time challenge. The SDK does not authenticate people or accounts.
- Use a dedicated activation-enrollment V1 domain, not the activation receipt, subject enrollment, acceptance, session, or device domain.
- Bind the exact finalized .mjklic digest, license, issuer, authority, subject, full candidate key set/fingerprint, exact recipient algorithm set, challenge ID, 32-byte nonce, and canonical timestamps.
- Require proof from a local non-exporting key provider; do not export or serialize private key material.
- Verify the recipient proof and activation authority receipt signature before consuming state.
- Bind first-time/pre-enrolled mode, candidate fingerprint, key-set digest, and exact recipient proof algorithm set into durable atomic activation state.
- Do not mutate LicensePayloadV1, the signature envelope, finalization attestation, or finalized document.
- Do not let activation enrollment satisfy recipient acceptance or subject-session policies that require an issuer-pre-enrolled key.
- Fail closed on missing authentication, malformed proof, wrong context, unsupported/partial algorithms, replay, state failure, or authority trust failure.
- No CI/GitHub Actions workflows or new dependencies.

## Task 1 — Public contracts and protocol domain

**Planned files:**
- src/core/types/activation.ts
- src/activation/types.ts
- src/core/types/index.ts
- src/protocol/v1/canonical.ts
- src/activation/index.ts

**Steps:**
- Add transient ActivationRecipientKeyProofV1 and its reconstructed canonical statement contract. It is request/response evidence between the recipient and activation authority, not part of ActivationReceiptV1.
- Extend ActivationChallengeRequest / ActivationChallengeV1 with an explicit first-time/pre-enrolled mode, optional nonce, key-set digest, and recipient algorithm set. First-time mode requires all first-time fields.
- Extend state consumption with enrollment mode, candidate fingerprint, key-set digest, and exact recipient proof algorithm set while preserving old pre-enrolled defaults.
- Add the activation-enrollment V1 domain constant.
- Export the new types and helper surface from the package root.
- Add type-contract tests for both modes and backward-compatible existing request shapes.

## Task 2 — Canonical activation proof and local signing helper

**Planned files:**
- Create src/activation/enrollment.ts.
- Update src/activation/index.ts.
- Create/update a focused activation-enrollment statement codec; keep the existing activation-receipt statement schema and wire mapper unchanged.
- Add test/unit/activation-enrollment.test.ts.

**Steps:**
- Build a deterministic sorted representation of every public-key descriptor and compute its digest.
- Validate that the challenge key fingerprint, key-set digest, and required algorithms match the proposed SubjectKeyBinding.
- Reconstruct the proof statement from the finalized MajikLicense, activation authority descriptor, subject, candidate binding, and challenge; never accept a caller-supplied statement.
- Encode only schema-defined nonce/public-key binary fields as deterministic-CBOR byte strings; use Base64url in JSON.
- Add a fixed-domain local signing-provider contract, createActivationRecipientKeyProofV1(), and reusable verifyActivationRecipientKeyProofV1() for the activation-authority host before it issues a signed receipt.
- Require exactly 32 nonce bytes, canonical times, a challenge lifetime no longer than 300 seconds, and challenge/proof times within the license validity window.
- Test the statement digest, canonical bytes, domain, timestamp, validUntil, immutability, and malformed challenge/key rejection.

## Task 3 — Activation-enrollment proof codec

**Planned files:**
- src/activation/enrollment.ts
- focused activation-enrollment and activation-receipt verifier tests.

**Steps:**
- Strictly validate and freeze the transient proof/challenge input shape, including a 32-byte nonce, exact candidate fingerprint, key-set digest, proof algorithm set, challenge times, and detached signature.
- Encode only schema-defined nonce and public-key values as CBOR byte strings in the transient proof statement.
- Keep ActivationReceiptV1 and its canonical CBOR mapping unchanged; the authority signature continues to attest the final binding and license context.

## Task 4 — Activation verifier and state-provider enforcement

**Planned files:**
- src/activation/types.ts
- src/activation/activation-receipt-verifier-v1.ts
- src/verifier/majik-license-verifier-v1-service.ts
- activation and integration tests.

**Steps:**
- Make expectedSubjectKeyBinding optional at the activation receipt verification boundary.
- Keep the pre-enrolled branch unchanged: require exact equality between issuer-signed binding and receipt binding; no first-time fallback after a binding mismatch.
- Add the first-time branch: accept only when the outer verifier derived zero subject key bindings from the issuer-signed payload; recompute the complete key-set digest from the receipt binding and require it to match the first-time challenge context.
- Require the trusted activation authority to sign the existing receipt shape only after its host authenticated the subject and verified the transient recipient proof; verify authority trust/status and all existing license/time/device constraints as before.
- The activation receipt verifier verifies the authority signature before consuming state; it does not expect the transient recipient signature to be embedded in the receipt.
- Pass first-time/pre-enrolled mode, candidate fingerprint, key-set digest, and recipient proof algorithm set to the state provider.
- Map provider results to the existing stable activation reason codes; any missing/malformed/unavailable/replayed state fails closed.
- Keep activationStatus and usable derived only from successful receipt verification and state consumption.
- Reject a first-time receipt when a pre-enrolled binding exists, and reject a pre-enrolled receipt when the selected subject has no binding.

## Task 5 — Adversarial and lifecycle tests

Cover at least:
- Existing pre-enrolled receipt schema and path remain unchanged.
- Valid first-time key enrollment/activation for a keyless subject.
- Multi-subject isolation and separate activation per subject.
- Key fingerprint/key-set digest mismatch and key substitution.
- Missing, malformed, duplicate, changed, expired, future-dated, over-five-minute, or reused challenges/proofs.
- Non-32-byte nonce and malformed Base64url.
- Invalid recipient proof signature, partial hybrid signature, unsupported algorithm, wrong signer/domain/timestamp/validUntil.
- Tampered receipt binding or fingerprint is rejected by the authority signature and exact context/key-set checks.
- Challenge mode mismatch, key-set digest substitution, or recipient algorithm-set substitution.
- State-provider not-found, expiry, binding mismatch, enrollment-mode mismatch, key-set/algorithm substitution, replay, activation-ID conflict, seat exhaustion, malformed output, unavailable state, exact retry, and concurrency.
- First-time flow never bypasses acceptance-enabled or session-proof policies.
- Changing an existing subject binding never falls back to first-time enrollment.
- Challenge state is consumed only after the trusted authority receipt signature and SDK-verifiable binding checks pass; the authority must verify the transient recipient proof before signing.
- No mutation of license payload, exact finalized license bytes, envelope seal, finalization attestation, or payload digest.
- No private-key bytes, mnemonic, seed, or recovery material enters the transient proof, receipt, or license serialization.

## Task 6 — Documentation

Update docs/ACTIVATION_AND_KEY_PROVISIONING.md, docs/ACTIVATION_STATE_AND_SEATS.md, docs/THREAT_MODEL.md, docs/API_SURFACE.md, MJKLIC_SPEC.md, ROADMAP.md, and test/SCENARIO_MATRIX.md.

Clearly separate the activation authority's account-authentication responsibility from SDK cryptographic verification. Document the pre-enrolled path and first-time path side by side. State that the activation receipt remains separate from the immutable .mjklic document and that activation-time enrollment does not satisfy other signed key-binding policies.

## Manual validation gate

The maintainer runs validation locally. Keep the implementation PR in draft until all relevant checks pass:

~~~bash
npm run typecheck
npm run typecheck:test
npm run audit:types -- --write
npm run audit:types:check
npm test -- test/unit/activation-enrollment.test.ts
npm test -- test/unit/activation-receipt-verifier-v1.test.ts
npm test -- test/unit/verifier-activation.integration.test.ts
npm test -- test/unit/verifier-v1.test.ts
npm test
npm run build
~~~

Do not add CI/GitHub Actions workflows. No test, typecheck, build, production database, or authority-host authentication result is claimed by this design/plan change.

## Completion criteria

- A keyless subject on an activation-required finalized license can be enrolled only through an authenticated activation authority and fresh proof of possession.
- The signed receipt binds the exact finalized license, issuer, subject, complete public-key set/fingerprint, proof, and activation authority.
- Pre-enrolled activation receipts remain compatible and never fall back to first-time mode after a binding mismatch.
- Challenge/state storage enforces enrollment mode, candidate fingerprint, key-set, algorithm-set, replay, and seat invariants atomically.
- The license document, signed payload, issuer signature, seal, and finalization attestation remain unchanged.
- Activation cannot be used to bypass recipient acceptance, subject-session, or device-proof policies.
- Maintainer-run validation and provider concurrency evidence are recorded before implementation merge.