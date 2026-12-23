# Subject Session Proof-of-Possession V1 Implementation Plan

> For agentic workers: execute this plan in small test-first steps. Each completed source change must have focused positive and negative tests.

**Goal:** Enforce the signed MJKLIC V1 `subjectProofPolicy: { mode: "session", maxAgeSeconds }` using a purpose-specific detached Majik Signature V2 proof and durable challenge-state provider.

**Design:** `docs/superpowers/specs/2026-12-23-subject-session-proof-v1-design.md`

## Execution status

The implementation batch is prepared on `feat/subject-session-proof-v1`:

- Typed challenge/proof/state-provider contracts and deterministic-CBOR statement helpers added.
- A purpose-specific detached signing operation added to the Majik Signature V2 adapter.
- Session-proof verification and challenge preparation integrated with the V1 verifier.
- Session proof age capped at 24 hours; the proof is checked against the unique issuer-authenticated subject binding and exact algorithm set.
- Challenge consumption occurs only after detached signature verification; exact-proof idempotency and replay outcomes are represented by the provider contract.
- Focused integration tests, a session-domain conformance vector, and documentation updates added.

**Manual validation is pending.** No local Node/npm runtime is available in this hosted repository-editing session. Do not mark this plan complete or merge the implementation until the maintainer runs the commands in Task 5 and reports the results. The in-memory test provider verifies the SDK contract; it is not production replay protection. Publishers must supply durable shared storage.


**Constraints:**
- Preserve recipient acceptance, activation, and device proof as separate purposes.
- Select the subject key only from the unique issuer-authenticated `SubjectKeyBinding`.
- Bind the exact finalized license, canonical payload, issuer, subject, one requested audience, key fingerprint, and exact required algorithm set.
- Require 32-byte challenge nonces and canonical challenge/proof timestamps.
- Enforce `maxAgeSeconds` within a 24-hour V1 hard ceiling.
- Verify the detached signature before atomic challenge consumption.
- Permit exact-proof idempotent verification only while the original challenge/proof is fresh; reject any changed proof that reuses the challenge.
- Challenge preparation may defer only the subject-session proof gate and must not expose a usable verification result.
- Do not add CI or dependencies.

## Task 1 — Contracts and canonical statement

**Files:**
- Create `src/core/types/subject-proof.ts`
- Modify `src/core/types/options.ts`
- Modify `src/core/types/index.ts`
- Modify `src/core/limits.ts`
- Modify `src/core/validation/payload-validator.ts`
- Modify `src/protocol/v1/canonical.ts`
- Create `src/subject-proof/statement.ts` and `src/subject-proof/index.ts`
- Modify `src/index.ts`

Steps:
- Add typed challenge, ephemeral proof, proof statement, state-provider request/result contracts.
- Add the `subjectSessionProof` verification option.
- Add a 24-hour protocol hard ceiling for session proof age and test boundary/invalid values.
- Add `MJKLIC_V1_SUBJECT_SESSION_DOMAIN` and deterministic-CBOR statement builder/encoder.
- Export types and helpers from the root API.
- Add type-contract and canonical-statement tests.

## Task 2 — Detached signing support

**Files:**
- Modify `src/adapters/majik-signature/types.ts`
- Modify `src/adapters/majik-signature/majik-signature-v2-adapter.ts`
- Modify adapter tests

Steps:
- Add a general detached V2 signing request and optional `signDetached()` capability to `MajikSignatureAdapter`.
- Implement it with the local Majik Key handle, exact required algorithm set, required purpose domain, timestamp, and optional `validUntil`.
- Refactor finalization signing to reuse the detached signing implementation without changing its bytes or error semantics.
- Test valid detached signing, locked/missing key failures, algorithm completeness, domain framing, and timestamp/expiry behavior.

## Task 3 — Challenge lifecycle and verifier enforcement

**Files:**
- Modify `src/verifier/majik-license-verifier-v1-service.ts`
- Modify `src/verifier/majik-license-verifier.ts`
- Modify `src/verifier/types.ts`
- Modify verifier tests

Steps:
- Inject `SubjectSessionProofStateProvider` with constructor validation.
- Add a challenge-preparation API that verifies the finalized license and every non-session check before requesting a challenge; it must never return a usable verification result.
- Reconstruct the subject-session statement from verifier-derived context and the ephemeral proof input.
- Verify the detached record against the unique issuer-signed subject binding and exact issuer algorithm set.
- Enforce challenge nonce length, canonical timestamps, issue/expiry order, license validity bounds, proof age, exact signature timestamp, and exact `validUntil`.
- Consume challenge state only after signature verification; accept `consumed` and exact-proof `already-consumed` only.
- Map missing, malformed, stale, mismatch, replay, and unavailable-provider cases to stable subject-check issue codes.
- Reject unexpected session proof when the signed policy does not require it.
- Preserve registered-device fail-closed behavior.

## Task 4 — Adversarial and lifecycle tests

Cover at least:
- Valid full-algorithm proof from the exact subject key.
- Missing proof/provider, subject ID, or audience.
- Incorrect signature, wrong key, wrong license digest, issuer, subject, audience, or signer fingerprint.
- Missing/ambiguous subject key binding.
- 31-byte nonce, malformed/future timestamps, expired challenge, challenge beyond license expiry, and stale proof beyond `maxAgeSeconds`.
- Partial hybrid signature or substituted algorithm set.
- Unknown, expired, binding-mismatched, and replayed challenge results.
- Exact same proof re-verification is idempotent; a changed proof with the same challenge is rejected.
- Unexpected proof under `none` or `enrollment`.
- A registered-device policy is never satisfied by a subject-session proof.
- Challenge preparation does not succeed when any non-session verification gate fails.

## Task 5 — Documentation and manual validation

Update `MJKLIC_SPEC.md`, `docs/ISSUANCE_LIFECYCLE.md`, `docs/THREAT_MODEL.md`, `docs/CLI.md` where needed, `ROADMAP.md`, `CHECKLIST.md`, and the scenario matrix.

Run locally before merge:

~~~bash
npm run typecheck
npm run typecheck:test
npm test -- test/unit/subject-session-proof.test.ts
npm test -- test/unit/verifier-v1.test.ts
npm test -- test/unit/crypto-adapters.test.ts
npm test
npm run build
~~~

Do not mark this workstream complete until the maintainer reports every required command passing.
