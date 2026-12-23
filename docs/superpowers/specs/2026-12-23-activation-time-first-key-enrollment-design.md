# MJKLIC V1 Activation-Time First-Key Enrollment Design

> Status: proposed Phase 4 design. This document defines how an activation authority may authenticate a subject and bind a first recipient key when the finalized license contains no subject key binding. It does not claim that this flow is implemented.

## 1. Purpose and current gap

MJKLIC V1 supports two existing key-binding paths:

- **Pre-issuance enrollment:** the issuer verifies proof of possession for every SubjectKeyBinding before signing a payload that contains it.
- **Pre-enrolled activation:** an activation authority authenticates the subject, verifies the issuer-authenticated key binding, and returns a signed activation receipt for the exact finalized license, issuer, subject, and key.

The activation receipt already carries a complete public recipientKeyBinding and its fingerprint. However, the current implementation does not implement first-time enrollment: the license verifier insists that the receipt key match a binding already present in the issuer-signed subject, and the receipt verifier unconditionally requires expectedSubjectKeyBinding. The current activation challenge contract also has no recipient-proof nonce or key-set commitment.

This design closes that gap without rewriting or reopening the finalized license. When the selected subject has no key binding, the activation authority may authenticate the account/subject, verify a fresh detached proof from a newly supplied recipient key, and attest the resulting subject-to-key association in the signed activation receipt. The receipt becomes the activation-time evidence for that binding.

## 2. Goals and non-goals

### Goals

- Support activation-required V1 licenses whose selected subject has no pre-enrolled SubjectKeyBinding.
- Require the activation authority's host to authenticate the account and resolve the authoritative SubjectId before issuing a first-key challenge.
- Require a fresh detached proof of possession from the proposed recipient key, using every algorithm selected by the activation authority's trusted enrollment policy.
- Bind the proof to the exact finalized license digest, license ID, issuer, activation authority/key, subject, complete public-key descriptor set and fingerprint, challenge ID, nonce, required recipient algorithms, and proof timestamps.
- Have the authority sign the complete public binding and proof evidence in the detached activation receipt.
- Independently verify the recipient proof and authority signature before consuming activation state.
- Atomically consume the challenge and activate the seat using the exact first-time enrollment mode, candidate fingerprint, key-set digest, and recipient proof algorithm set.
- Preserve the existing pre-enrolled-key activation path and existing receipt shape when no first-time proof is needed.
- Keep the license payload, issuer signature, envelope seal, finalization attestation, and .mjklic document unchanged.

### Non-goals

- The SDK does not authenticate people, passwords, passkeys, organizations, or application accounts. The activation authority host must do so.
- This is not pre-issuance issuer enrollment and does not add the new key to LicensePayloadV1.
- This does not make a first-time activation proof satisfy recipient acceptance, pre-issuance enrollment, subject-session proof, or registered-device proof.
- This does not add a production activation service, database, identity provider, key-management UI, device registry, or secure-storage adapter.
- This does not implement issuer-delegated activation-authority trust chains, license transfer/reactivation, offline leases, or seat policy beyond the current provider contract.
- This does not allow an activation receipt to repair a missing key binding for a license whose signed policy already requires recipient acceptance or subject-session proof.

## 3. Trust boundaries and roles

There are three independent assertions:

1. **Issuer authorization:** the issuer-signed payload grants the license to the selected SubjectId, audience, and validity period. It remains authoritative for the license claims.
2. **Recipient key possession:** a local, non-exporting key handle signs a canonical activation-enrollment statement. This proves that the proposed public key was controlled during the fresh challenge window.
3. **Activation authority identity-to-key attestation:** the separately trusted activation authority authenticates the account/subject through its own host-controlled identity system, verifies the proof, and signs an activation receipt binding that subject and key to the exact license.

The SDK can verify assertions 1 and 2 and the trusted signature for assertion 3. It cannot reproduce the authority's account authentication; the authority signature is the trust assertion that the host performed that step. An activation authority must not sign a first-time binding merely because a client supplied a SubjectId, fingerprint, public key, or display metadata.

The activation authority must be independently trusted through ActivationAuthorityTrustProvider (or a future explicitly verified issuer delegation). A receipt cannot trust its own authority ID or public key.

## 4. Security invariants

1. **Authenticate first.** The activation host authenticates the account and maps it to the exact issuer-authorized SubjectId before issuing a first-key challenge.
2. **No key from metadata.** The proposed key and its proof come from a local key provider. LicenseMetadata, subject display fields, device metadata, and caller-supplied fingerprints are never proof.
3. **No fallback for a mismatched existing key.** First-time enrollment is allowed only when the selected subject has zero issuer-signed key bindings. If one or more bindings exist, the receipt must match an eligible existing binding exactly. A mismatched receipt key must not be reclassified as first-time.
4. **Complete key set.** The recipient proof covers the canonical sorted descriptor set and its digest. The authority chooses the exact required recipient-key algorithm set from trusted activation-service policy; the proof must contain every selected algorithm and no partial/hybrid downgrade. The fingerprint is not a substitute for the complete descriptor-set digest.
5. **Exact license and subject context.** The proof binds the exact finalized .mjklic digest, license ID, issuer, activation authority/key, subject, candidate fingerprint, complete key-set digest, challenge ID, nonce, and canonical times.
6. **Separate purpose domain.** The proof uses MJKLIC:ACTIVATION-ENROLLMENT:V1 followed by a NUL byte. It is not a license payload signature, subject enrollment proof, recipient acceptance, activation receipt signature, subject-session proof, or device-session proof.
7. **Fresh challenge.** First-time challenge includes a 32-byte unpredictable nonce, canonical timestamps, and a maximum V1 lifetime of 300 seconds. Its expiry cannot exceed the license expiry.
8. **Verify before state consumption.** The activation authority host verifies the recipient proof before signing the receipt. The SDK verifies the activation authority signature and exact receipt context before calling ActivationStateProvider.consumeChallenge().
9. **State binds first-time mode.** The challenge and consumption records bind the first-time/pre-enrolled mode, key fingerprint, key-set digest, and recipient proof algorithms. A challenge issued for one mode cannot be consumed through the other.
10. **Atomic replay and seat state.** Challenge consumption, exact activation-tuple idempotency, activation-ID uniqueness, and seat reservation/commit remain one atomic provider transition. The provider must be durable and shared in production.
11. **Authority receipt binds the result.** The activation authority's signed receipt contains the complete public key binding, fingerprint, challenge ID, and recipient proof data. It must not accept a binding substitution after proof verification.
12. **No license mutation.** The new key is not inserted into the original payload or proof bundle. The finalized license bytes and digest remain unchanged.
13. **No implicit policy upgrade.** A receipt key cannot retroactively make an issuer-signed acceptance or session-proof policy valid when that policy required a pre-enrolled key.
14. **Fail closed.** Missing account authentication, key proof, nonce, challenge state, authority trust, exact context, required algorithms, or durable state prevents activation.

## 5. Eligibility and compatibility

First-time activation enrollment is allowed only when all of the following hold:

- The document is a finalized, issuer-verified MJKLIC V1 license.
- activationPolicy.mode is required.
- The selected SubjectId exists in the issuer-signed payload.
- The selected subject has no keyBindings (an empty or omitted array).
- The signed acceptance policy does not require that subject to possess a pre-enrolled acceptance key. In practice, all / threshold policies continue to require their issuer-designated acceptance bindings.
- subjectProofPolicy is omitted or none; the V1 session-proof policy continues to require an issuer-authenticated subject binding.
- The authority host has authenticated the subject and determined that first-key enrollment is allowed by publisher account policy.

When the selected subject has an issuer-signed binding, only the existing pre-enrolled path applies. If a receipt key does not match an existing binding, verification fails; the verifier must never fall back to first-time enrollment.

A multi-subject license may enroll a key independently for each subject, with a separate challenge and receipt per activation. Challenge/seat state remains subject-scoped.

Existing activation receipts for pre-enrolled subjects remain valid and do not need to carry recipient proof evidence. The new receipt proof property is optional at the receipt-schema boundary, but it is mandatory whenever the finalized license subject has no pre-enrolled key binding. Older strict receipt parsers may reject receipts that contain the new property; they must fail closed. No LicensePayloadV1, .mjklic document, or canonical-payload version change is required.

## 6. End-to-end flow

1. **Verify and authenticate.** The activation host parses and verifies the finalized license, confirms activationPolicy.required, checks the subject and audience, authenticates the account, and resolves the authoritative SubjectId. It confirms the subject has no issuer-signed key binding and that the signed license policies permit a keyless activation path.
2. **Obtain the local key.** The recipient application uses its local Majik Key provider to obtain a complete public SubjectKeyBinding. Private keys remain in the local key handle.
3. **Choose activation proof policy.** The trusted activation service chooses the exact recipient proof algorithm set. It validates that the binding supplies exactly the required descriptors and computes the canonical key-set digest.
4. **Issue a first-time challenge.** The activation state provider persists a challenge bound to the activation authority/key, license ID and exact finalized digest, issuer, authenticated subject, candidate fingerprint, key-set digest, exact recipient algorithms, and first-time enrollment mode. It generates a 32-byte nonce and short validity window, and reserves a seat if configured.
5. **Create recipient proof.** The client SDK helper reconstructs the canonical activation-enrollment statement from the license, authority descriptor, subject, candidate binding, and provider challenge, then requests a local detached signature under the activation-enrollment domain.
6. **Verify on the authority.** The host activation authority verifies the recipient signature against the complete candidate public descriptors, checks challenge freshness and all context, and confirms that its account authentication still maps to the same subject. It must not issue a receipt if any check fails.
7. **Issue receipt.** After successful account authentication and recipient-proof verification, the authority creates the existing ActivationReceiptV1 with the complete recipientKeyBinding and recipientKeyFingerprint, along with the exact license digest, issuer, subject, authority, activation ID, and challenge ID. The authority signs this existing statement under the existing activation-receipt domain. The detached recipient proof is transient and is not embedded in the receipt; the trusted authority signature attests that its required checks succeeded.
8. **Verify and consume.** The SDK verifier derives from the issuer-signed payload that the subject has no pre-enrolled key, validates the receipt's complete public binding, verifies the activation authority signature and exact finalized-license context, then calls consumeChallenge() with first-time mode and the recomputed key-set digest. The SDK does not independently re-verify the transient recipient proof; that is the activation authority's required responsibility before issuing its signed receipt.
9. **Grant activation status.** Only consumed or exact-context already-active permits activationStatus activated. Any other state outcome fails closed. The original finalized license remains byte-for-byte unchanged; the receipt stays a separate artifact.

## 7. Proposed public contracts

The current ActivationChallengeV1 is a challenge identifier plus times and optional seat/scope. For first-time mode it must also expose the nonce, key-set digest, and required recipient algorithms to the client helper:

~~~ts
interface ActivationChallengeV1 {
  readonly challengeId: string;
  readonly issuedAt: IsoDateTime;
  readonly expiresAt: IsoDateTime;
  readonly seatReference?: string;
  readonly activationScope?: string;
  /** Required for first-time enrollment; exactly 32 cryptographically random bytes. */
  readonly nonce?: Uint8Array;
  readonly recipientKeyEnrollment?: "pre-enrolled" | "first-time";
  readonly recipientKeyFingerprint?: KeyFingerprint;
  readonly recipientKeyBindingDigest?: LicenseDigest;
  readonly recipientKeyAlgorithms?: readonly AlgorithmId[];
}
~~~

The challenge issue request adds the same enrollment mode and, for first-time mode, the candidate key fingerprint, key-set digest, and exact recipient algorithms. The challenge response echoes those values so the local proof helper can confirm that it is signing for the exact key and profile reserved by the authority. These are trusted activation-service decisions and must be persisted with the challenge. Existing callers that omit the mode retain the pre-enrolled behavior.

The TypeScript contracts should preserve existing pre-enrolled callers while making first-time fields required through a discriminated union:

~~~ts
type ActivationChallengeRequest = ActivationChallengeRequestBase & (
  | { readonly recipientKeyEnrollment?: "pre-enrolled" }
  | {
      readonly recipientKeyEnrollment: "first-time";
      readonly recipientKeyBindingDigest: LicenseDigest;
      readonly recipientKeyAlgorithms: readonly AlgorithmId[];
    }
);

type ActivationChallengeV1 = ActivationChallengeV1Base & (
  | { readonly recipientKeyEnrollment?: "pre-enrolled" }
  | {
      readonly recipientKeyEnrollment: "first-time";
      readonly nonce: Uint8Array;
      readonly recipientKeyFingerprint: KeyFingerprint;
      readonly recipientKeyBindingDigest: LicenseDigest;
      readonly recipientKeyAlgorithms: readonly AlgorithmId[];
    }
);
~~~

For first-time mode, the provider MUST generate and persist the 32-byte nonce and all request bindings. A pre-enrolled challenge retains its existing shape and behavior.

The ActivationReceiptV1 statement shape does not change. It already signs the exact finalized-license digest, license ID, issuer ID, subject ID, complete recipientKeyBinding, recipientKeyFingerprint, activation authority, challenge ID, activation ID, and activation time. In first-time mode, the activation authority signs that same existing statement only after verifying the transient recipient proof. The authority's trusted signature is the attestation that it authenticated the subject and accepted the key for that exact license. The recipient proof is not stored in or serialized with the receipt.

The canonical recipient proof statement is reconstructed; it is not accepted as an arbitrary caller-supplied object:

~~~ts
interface ActivationRecipientKeyProofStatementV1 {
  readonly protocolVersion: 1;
  readonly payloadSchemaVersion: 1;
  readonly containerVersion: 1;
  readonly purpose: "enroll-recipient-key-at-activation";
  readonly licenseId: LicenseId;
  readonly finalizedLicenseDigest: LicenseDigest;
  readonly issuerId: IssuerId;
  readonly activationAuthority: ActivationAuthorityDescriptor;
  readonly subjectId: SubjectId;
  readonly recipientKeyFingerprint: KeyFingerprint;
  readonly recipientKeyBindingDigest: LicenseDigest;
  readonly requiredAlgorithms: readonly AlgorithmId[];
  readonly challengeId: string;
  readonly nonce: Uint8Array;
  readonly challengeIssuedAt: IsoDateTime;
  readonly challengeExpiresAt: IsoDateTime;
  readonly provedAt: IsoDateTime;
}
~~~

The transient proof response is:

~~~ts
interface ActivationRecipientKeyProofV1 {
  readonly challenge: ActivationChallengeV1;
  readonly provedAt: IsoDateTime;
  readonly signature: JsonObject;
}
~~~

The client-side SDK helper should expose a named signing-provider contract restricted to the activation-enrollment domain and a createActivationRecipientKeyProofV1() operation. A matching verifyActivationRecipientKeyProofV1() helper must be available to activation-authority hosts so they can verify the client proof before signing a receipt. The licensing verifier does not re-verify this transient proof; it trusts the signed activation-authority attestation after independently verifying the authority signature and exact license/subject/key bindings. The helper accepts a parsed MajikLicense, candidate SubjectKeyBinding, provider-issued challenge, authenticated subject selector, activation-authority descriptor, and local signing provider (or public verification adapter). It computes the exact finalized-license digest and canonical sorted key-set digest itself, compares them and the candidate fingerprint with challenge context, and never exports key material. The key-set digest is the cryptographic commitment to the complete public descriptors; a fingerprint remains a selector/identifier and must not replace that descriptor-set check.

The activation state request/consumption contracts add the enrollment mode, candidate fingerprint, key-set digest, and exact recipient proof algorithm set. First-time mode must match the mode persisted when the challenge was issued. Existing pre-enrolled state-provider behavior remains the default when the new mode is omitted.

## 8. Canonical proof and signature rules

- Add the activation-enrollment V1 domain constant.
- Canonicalize the complete public descriptors by sorting on algorithmId, then encode with the existing deterministic-CBOR V1 profile before computing recipientKeyBindingDigest.
- The proof statement includes the exact finalized document digest, license ID, issuer ID, authority/key, subject, candidate fingerprint, key-set digest, recipient algorithms, challenge ID, nonce, and all challenge/proof timestamps.
- requiredAlgorithms is the activation service's trusted recipient-key proof policy, not the activation authority's own receipt-signature algorithm list. The receipt retains its existing top-level requiredAlgorithms for the authority signature.
- The local signing provider must produce a detached Majik Signature V2 record with timestamp equal to provedAt and validUntil equal to challengeExpiresAt.
- The activation authority host checks every required component against the complete recipientKeyBinding descriptor set, rejects duplicate/unsupported algorithms and partial signatures, and verifies the fixed activation-enrollment domain before signing the activation receipt. The SDK later verifies that trusted authority receipt; it does not need the transient proof signature to be serialized again.
- The challenge lifetime is at most 300 seconds. challengeIssuedAt <= provedAt <= activatedAt < challengeExpiresAt; the proof and activation times must also fall within the finalized license validity window.
- The receipt authority signature continues to use the existing activation-receipt V1 domain and covers the complete binding and exact license/subject context. No activation receipt schema or CBOR mapping change is required.
- The transient proof uses its own deterministic-CBOR statement and the dedicated activation-enrollment domain. Its nonce is 32 raw bytes in the canonical proof statement; no proof or nonce is added to the receipt or license document.

The first-time receipt binding must not claim issuer-generated enrolledAt / enrollmentProofId provenance. The activation proof and authority signature are the distinct activation-time provenance; the existing fields retain their pre-issuance issuer-enrollment meaning.

## 9. Verifier and state-provider behavior

ActivationReceiptVerificationContext becomes a discriminated enrollment context:

~~~ts
type ActivationReceiptVerificationContext = ActivationReceiptVerificationContextBase & (
  | {
      readonly recipientKeyEnrollment?: "pre-enrolled";
      readonly expectedSubjectKeyBinding: SubjectKeyBinding;
    }
  | {
      readonly recipientKeyEnrollment: "first-time";
      readonly expectedSubjectKeyBinding?: never;
    }
);
~~~

- **Pre-enrolled:** the caller supplies the exact issuer-signed binding. The receipt must repeat that binding exactly. First-time mode is not accepted as a substitute for an existing binding.
- **First-time:** the outer verifier supplies no expected binding and explicitly marks first-time mode only after deriving that the selected issuer-signed subject has zero bindings. The receipt's fingerprint must equal the embedded binding fingerprint; the challenge key-set digest must equal the canonical digest of the complete embedded descriptors. The receipt binding must not claim issuer-generated enrolledAt or enrollmentProofId provenance.

The outer MajikLicenseVerifierV1Service decides which mode applies from the finalized license payload. It must not infer first-time mode from receipt data. If any issuer-signed binding exists but the receipt fails to match one, the receipt is invalid.

After receipt signature verification, the activation receipt verifier calls consumeChallenge() with the existing authority, challenge, activation, license, issuer, subject, key fingerprint, authority algorithm, time, seat, and scope bindings, plus the enrollment mode. First-time mode additionally passes the recomputed key-set digest and recipient proof algorithm set.

The state-consumption type preserves existing callers and requires the first-time bindings:

~~~ts
type ActivationStateConsumptionRequest = ActivationStateConsumptionRequestBase & (
  | { readonly recipientKeyEnrollment?: "pre-enrolled" }
  | {
      readonly recipientKeyEnrollment: "first-time";
      readonly recipientKeyBindingDigest: LicenseDigest;
      readonly recipientKeyAlgorithms: readonly AlgorithmId[];
    }
);
~~~

The provider must store the mode, candidate fingerprint, key-set digest, recipient proof algorithm set, and all other challenge bindings at issuance. It must reject a first-time activation against a pre-enrolled challenge, a pre-enrolled activation against a first-time challenge, changed key-set digests, algorithm substitution, challenge replay, and activation-ID conflicts. For exact retries, already-active is valid only when the complete stored activation tuple matches.

## 10. Compatibility and policy constraints

- Existing documents and LicensePayloadV1 wire bytes do not change.
- The ActivationReceiptV1 schema and deterministic-CBOR mapping do not change. Existing pre-enrolled receipts continue through the existing exact-binding path.
- A first-time receipt uses the same signed fields, but newer verifier logic permits a new key only when the selected subject has zero issuer-signed bindings and the activation authority's signed statement attests the full binding. Older verifiers remain pre-enrolled-only and reject the first-time context; they must fail closed.
- The activation authority must authenticate the account independently for every first-time enrollment; a previously valid receipt for another subject/license is not a substitute.
- acceptancePolicy all / threshold still requires issuer-designated recipient bindings for acceptance. Activation-time enrollment cannot satisfy or retroactively create recipient acceptance.
- subjectProofPolicy session still requires an issuer-authenticated subject key binding in the signed payload. First-time activation enrollment does not retroactively satisfy it.
- Activation-time enrollment is per subject and per exact finalized document digest. A changed metadata field changes the exact file digest; the receipt cannot be reused for the modified document.
- This design keeps direct activation-authority trust as the current baseline. Issuer-delegated authority chains are a separate roadmap item.

## 11. Threats and mitigations

| Threat | Required mitigation |
|---|---|
| Attacker supplies a victim SubjectId with their own key | Host authenticates account-to-subject mapping; authority receipt attests the exact subject; proof demonstrates control of the candidate key. |
| Attacker substitutes a different key after challenge issuance | Challenge, recipient proof, receipt, and state consumption all bind the fingerprint and canonical complete-key-set digest. |
| Attacker replays a proof from another license or subject | Proof binds exact finalized document digest, license, issuer, subject, authority, and one-time challenge. |
| Attacker downgrades a hybrid recipient proof | Activation-service policy selects an exact algorithm set; every component must verify. |
| Attacker reuses a pre-enrolled challenge for first-time mode or vice versa | Enrollment mode is stored at issuance and atomically compared at consumption. |
| Attacker substitutes or edits the receipt binding | The authority signs the complete binding and exact license/subject context only after verifying the candidate-key proof; the SDK recomputes the key-set digest and compares it with the consumed challenge. |
| Untrusted caller self-asserts that no key was pre-enrolled | The licensing verifier derives key-binding mode from the issuer-signed payload, never the receipt/caller. |
| Activation state is lost or unavailable | The verifier fails closed; production state must be durable and shared. |
| Trusted authority authenticates the wrong account | This is an activation-authority compromise/host identity failure; independent authority trust, account audit, and operational controls remain required. |

## 12. Conformance requirements

Positive and negative vectors must cover:

- Pre-enrolled receipts without recipient proof continuing to verify.
- First-time activation with authority-verified recipient proof, exact binding digest, fresh nonce, and trusted activation authority.
- Different subjects on a multi-subject license enrolling independently.
- Missing proof at the authority before receipt issuance, or an attempted first-time activation when a pre-enrolled binding exists.
- Empty subject bindings vs any existing binding; mismatches never fall back.
- Changed license ID, exact finalized digest, issuer, authority, subject, fingerprint, public-key descriptor, key-set digest, challenge ID, nonce, algorithm list, and timestamps.
- Invalid, expired, future-dated, too-long, reused, or non-32-byte nonce/challenge.
- Invalid recipient detached signature, partial hybrid signature, unsupported algorithm, wrong signer, wrong domain, changed timestamp, and wrong validUntil.
- Invalid/missing activation authority signature or a receipt whose key binding differs from the challenged key set.
- First-time vs pre-enrolled challenge mode mismatch, changed key-set digest, or changed recipient algorithm set on replay.
- Challenge consumption only after the trusted activation authority signature and all SDK-verifiable receipt bindings pass; the authority must verify the transient recipient proof before signing.
- State-provider throws, malformed results, unknown challenge, expiry, key mismatch, replay, activation-ID conflict, seat exhaustion, exact retry, and concurrency.
- Acceptance-enabled and session-proof licenses cannot use activation enrollment to bypass their existing issuer-key requirements.
- Activation enrollment cannot change an existing subject binding or fall back after a mismatch.
- No mutation of license payload, exact finalized license bytes, envelope seal, finalization attestation, or payload digest.
- No private-key bytes, mnemonic, seed, or recovery material enters proof, receipt, or license serialization.

## 13. Implementation boundary

The SDK will provide the canonical statement, local signing contract/helper, reusable authority-side proof-verification helper, optional expected-binding branch, and state-provider contract extensions. The activation receipt parser and CBOR schema remain unchanged. The publisher/activation authority host remains responsible for account authentication, authority-side proof verification before receipt issuance, receipt signing, key selection policy, durable challenge/seat database, and production concurrency tests.

No production identity provider, activation web service, database, key-storage adapter, or attestation service is included.