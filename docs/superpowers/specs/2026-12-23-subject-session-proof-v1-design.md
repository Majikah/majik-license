# MJKLIC V1 Subject Session Proof-of-Possession Design

> Status: proposed design for the next SDK implementation batch. This document does not claim that session proof is currently implemented.

## 1. Purpose and current gap

MJKLIC V1 already defines `subjectProofPolicy` with `none`, `enrollment`, and `session` modes. The payload validator requires exactly one issuer-authenticated subject key binding per subject when the policy is `enrollment` or `session`. However, the V1 verifier currently does not validate an ongoing subject session proof. It also has no subject-session challenge state contract.

This batch makes `subjectProofPolicy: { mode: "session", maxAgeSeconds }` an enforced verifier policy. It remains separate from recipient acceptance, detached activation receipts, and device binding.

## 2. Security invariants

1. **The subject key comes from the signed license.** The verifier selects the subject's unique issuer-authenticated `SubjectKeyBinding`. A caller-provided fingerprint, metadata field, or public key is never accepted as the source of signing authority.
2. **Proof is purpose- and context-bound.** The signature authenticates a deterministic statement containing the exact finalized-license digest, canonical payload digest, issuer, selected subject, one requested audience, key fingerprint, exact issuer-required algorithm set, challenge ID, nonce, challenge timestamps, and proof timestamp.
3. **Every required algorithm is mandatory.** Session proofs use the issuer's exact algorithm set. Partial hybrid proofs and algorithm substitution fail.
4. **Freshness is bounded.** A challenge has a 32-byte unpredictable nonce, canonical issue/expiry timestamps, and a short lifetime. The signed proof timestamp must be current and no older than the signed `maxAgeSeconds` policy. The initial V1 maximum is 86,400 seconds (24 hours).
5. **Challenge consumption is durable and atomic.** The provider stores the challenge and all context bindings. It atomically consumes the challenge after signature verification, rejecting an unknown challenge, expiry, mismatch, or a different proof that reuses the challenge.
6. **Re-verification is safely idempotent.** Runtime verification may repeat for the same active session. The provider may return `already-consumed` only when the exact same proof digest and all original bindings are presented again while the challenge/proof remains fresh. A different proof for the same challenge is replay and fails. This makes a copied proof a short-lived bearer artifact for that exact subject/license/audience context; hosts must protect session-proof material accordingly.
7. **Challenge creation is not authorization.** The SDK exposes a challenge-preparation operation that verifies the finalized license and every applicable non-session gate before asking the state provider to issue a challenge. It must not return a `valid` or `usable` verification result merely because a challenge was issued.
8. **Fail closed.** Missing proof, missing challenge state, missing detached-signature support, malformed evidence, and provider errors cannot make the license usable.

## 3. Separation of proof purposes

- **Recipient acceptance** proves agreement to the exact grant. It is governed by `acceptancePolicy` and the recipient acceptance domain.
- **Enrollment proof** establishes the subject-to-key association before issuance. This batch does not introduce first-time enrollment; the issuer must continue to authenticate the enrollment process and sign the resulting binding into the payload.
- **Session proof** proves current control of that already issuer-authenticated subject key. It is checked on verification when the signed policy is `session`.
- **Activation** proves the separately required activation condition through a detached activation receipt and activation state.
- **Device proof** proves control of a distinct device key. It is not interchangeable with subject session proof. A license that requires registered-device proof continues to fail closed until the separate device-proof implementation is available.

No subject-session proof may be reused as an activation receipt, recipient acceptance, or device proof.

## 4. Proposed evidence and canonical statement

The verification input carries an ephemeral `SubjectSessionProofV1` alongside the finalized license:

~~~ts
interface SubjectSessionChallengeV1 {
  readonly challengeId: string;
  readonly nonce: Uint8Array; // exactly 32 bytes
  readonly issuedAt: IsoDateTime;
  readonly expiresAt: IsoDateTime;
}

interface SubjectSessionProofV1 {
  readonly challenge: SubjectSessionChallengeV1;
  readonly provedAt: IsoDateTime;
  /** One detached Majik Signature V2 signature record, not a license envelope. */
  readonly signature: JsonObject;
}
~~~

The verifier reconstructs the following statement from the verified license, trusted verification options, challenge, and proof timestamp. It does not accept a caller-supplied statement:

~~~ts
interface SubjectSessionProofStatementV1 {
  readonly protocolVersion: 1;
  readonly payloadSchemaVersion: 1;
  readonly containerVersion: 1;
  readonly purpose: "prove-license-session";
  readonly licenseId: LicenseId;
  readonly issuerId: IssuerId;
  readonly issuerKeyId: KeyId;
  readonly finalizedLicenseDigest: LicenseDigest;
  readonly payloadDigest: LicenseDigest;
  readonly audience: AudienceId;
  readonly subjectId: SubjectId;
  readonly subjectKeyFingerprint: KeyFingerprint;
  readonly requiredAlgorithms: readonly AlgorithmId[];
  readonly challengeId: string;
  readonly nonce: Uint8Array;
  readonly challengeIssuedAt: IsoDateTime;
  readonly challengeExpiresAt: IsoDateTime;
  readonly provedAt: IsoDateTime;
}
~~~

The signature input is:

~~~text
UTF8("MJKLIC:SUBJECT-SESSION:V1\0")
  || coreDeterministicCBOR(SubjectSessionProofStatementV1)
~~~

The signature record timestamp must equal `provedAt`, and its `validUntil` must equal `challenge.expiresAt`. It is verified as a detached V2 record against the complete public-key descriptor in the single issuer-signed binding and the exact issuer-required algorithm set. The challenge expiry may not exceed the license expiry. The requested audience must be present in the signed license and is bound as one exact value, not as an arbitrary caller-supplied audience list.

The public SDK helper will construct/encode the canonical statement so client applications do not independently implement field ordering or CBOR mapping. The Majik Signature adapter will expose a general detached-record signing operation, allowing a locally held `MajikKey` to sign this purpose-specific statement without exporting private-key bytes.

## 5. Challenge-state provider

The SDK will define a `SubjectSessionProofStateProvider` boundary with two operations:

- `issueChallenge(request)` creates and persists a fresh challenge after the caller has authenticated the subject and the SDK challenge-preparation operation has validated the license.
- `consumeChallenge(request)` atomically validates and consumes the exact stored challenge after the signature has been verified.

Both requests bind the exact finalized-license digest, issuer, subject, requested audience, subject-key fingerprint, required algorithms, and maximum age. The consumption request also binds the complete challenge, `provedAt`, and a deterministic digest of the complete signed proof.

The provider result is a discriminated union covering `consumed`, `already-consumed`, `challenge-not-found`, `challenge-expired`, `challenge-binding-mismatch`, and `replay-detected`. Infrastructure failures throw and are translated by the verifier to a stable fail-closed issue.

Production providers must use durable shared storage, unique challenge IDs/nonces, an atomic consume transition, and exact-proof idempotency. A process-local set or in-memory map is only a test double, not production replay protection.

## 6. Verification and challenge lifecycle

1. The host authenticates the subject independently and selects the intended audience.
2. The host asks `MajikLicenseVerifier.createSubjectSessionChallenge()` to prepare a challenge. The verifier validates the finalized document, independent issuer trust, signatures, policy, validity, audience, subject, activation and revocation gates, and refuses challenge creation if any non-session gate fails. Only the missing session proof is deferred.
3. The configured state provider creates and persists a fresh challenge bound to the verifier-derived context. The challenge operation returns only challenge data; it does not grant entitlements or report the license as usable.
4. The client creates the statement with the public helper and signs it using the subject's local Majik Key and detached Majik Signature V2 signing operation.
5. The host supplies `{ challenge, provedAt, signature }` as `subjectSessionProof` in `VerificationOptions`.
6. The verifier reconstructs the statement, checks challenge/proof time bounds, verifies the detached signature against the issuer-authenticated subject binding, and asks the state provider to atomically consume the challenge.
7. Only a valid proof plus successful `consumed` or exact-proof `already-consumed` result allows the `subject` check to pass.

A challenge is issued only for a finalized license with all applicable non-session verification gates passing. The public API must not offer a generic `skipProof` option that can accidentally be used to authorize a session-protected license.

## 7. Failure and compatibility behavior

- `subjectProofPolicy: { mode: "session" }` requires a subject ID, one exact audience, a complete proof, and a configured state provider.
- Missing, malformed, expired, future-dated, stale, wrong-license, wrong-issuer, wrong-subject, wrong-audience, wrong-key, wrong-algorithm, partial-hybrid, unknown, or replayed proof fails verification.
- Supplying a subject-session proof when the signed policy is `none` or `enrollment` is rejected as unexpected.
- `enrollment` retains its issuance-time semantics; this batch does not invent an enrollment proof or infer identity from a key fingerprint.
- `deviceBindingPolicy: { mode: "registered-key" }` remains an independent fail-closed check. It is not weakened or silently satisfied by subject proof.
- No changes are made to recipient acceptance, activation receipt format, V1 license payload bytes other than the explicit session-age ceiling, or signature domain constants already in use.

## 8. Out of scope

This batch does not ship a database implementation, account identity provider, first-time enrollment service, platform secure-storage adapter, hardware attestation integration, device-key trust resolver, delegated activation-authority chains, offline leases, or a production publisher application. Those remain host integration or later roadmap work.

No new runtime dependencies or CI workflows are introduced. All provider behavior is manually testable with deterministic test doubles; production correctness still requires deployment-specific concurrency and security tests.
