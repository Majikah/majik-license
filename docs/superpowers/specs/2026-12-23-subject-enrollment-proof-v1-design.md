# MJKLIC V1 Subject-Key Enrollment Proof-of-Possession Design

> Status: proposed Phase 3 design. This document specifies the SDK and host boundary for proving control of a subject signing key before issuer binding. It does not claim that authenticated enrollment is implemented.

## 1. Purpose and current gap

MJKLIC V1 embeds complete public-key descriptors in each `SubjectKeyBinding`. The issuer signature authenticates the resulting subject/key association, but a public key and fingerprint supplied in a draft do not prove that the intended subject controls the corresponding private key.

The existing `subjectProofPolicy` distinguishes `none`, `enrollment`, and `session`. The current SDK validates the structure of a key binding and enforces session proof after issuance, but it does not provide a complete pre-issuance enrollment challenge, detached proof, trusted challenge-state contract, or issuer-side enforcement that every key binding has been proven.

This design adds a purpose-specific, one-time key-possession protocol before the issuer signs a payload containing a subject key binding. It is an issuance-time identity-to-key binding check, not a recipient acceptance signature or an ongoing session check.

## 2. Goals and non-goals

### Goals

- Require the publisher/issuer host to authenticate the account or subject before starting enrollment.
- Prove possession of the private signing key corresponding to the complete proposed public-key set.
- Bind that proof to the configured issuer, license ID, exact subject, audience set, proposed key fingerprint, complete public-key descriptor set, and exact required algorithm set.
- Use a fresh 32-byte nonce, a short challenge lifetime, a dedicated signature domain, and durable atomic challenge consumption.
- Make the issuer refuse to sign any key-bound V1 payload unless every included binding has a matching valid enrollment proof.
- Record issuer-verified enrollment provenance in the signed `SubjectKeyBinding` fields `enrolledAt` and `enrollmentProofId`.
- Preserve the distinction between key enrollment, recipient acceptance, activation, subject-session proof, and device proof.

### Non-goals

- The SDK does not authenticate human identity, validate passwords/passkeys, establish account ownership, or decide which application account maps to a `SubjectId`. Those are host identity-provider responsibilities.
- Enrollment does not express agreement to license terms and is not recipient acceptance.
- Enrollment is not a runtime session, activation, registered-device proof, hardware attestation, legal-identity check, or proof of exclusive key custody.
- This design does not ship a production database, identity provider, web UI, platform keystore, recovery service, or attestation root store.
- This design does not change the V1 payload wire schema, signature envelope format, or existing signed policy variants.

## 3. Security invariants

1. **Authenticate the subject first.** The host authenticates the account and resolves its authoritative `SubjectId` before requesting a challenge. The SDK accepts this context from its configured host boundary; it cannot independently prove that a caller authenticated correctly.
2. **A fingerprint is not proof.** A caller-supplied `SubjectId`, fingerprint, key ID, public key, or metadata value cannot establish possession. The detached signature must verify against the exact proposed public descriptors.
3. **The complete key set is bound.** The statement commits to the canonical sorted descriptor set and its fingerprint. Every algorithm required by the issuer's selected signing profile must be present and valid. Partial hybrid signatures and algorithm substitution fail.
4. **Issuer and license scope are fixed.** A challenge is tied to the configured issuer ID/key ID, license ID, exact subject, exact audience set, key fingerprint, key-set digest, and required algorithms. A challenge for one issuer, license, subject, or key set cannot enroll another.
5. **Use an independent purpose domain.** Enrollment signs under `MJKLIC:SUBJECT-ENROLLMENT:V1\0`. Acceptance, subject session, device session, activation, and license payload signatures remain separate.
6. **Challenges are fresh and single-use.** A challenge has a cryptographically random 32-byte nonce, canonical UTC timestamps, and a V1 lifetime no longer than 300 seconds. Expired, future-dated, malformed, or context-mismatched challenges fail closed.
7. **Consume only after signature verification.** The issuer verifies the complete detached signature before asking the state provider to atomically consume the exact challenge and proof digest.
8. **State must be durable and shared in production.** A process-local map is only a test double. Production providers need durable shared storage and transactional or compare-and-consume semantics across workers.
9. **Issuer provenance is generated, not asserted.** The issuer writes `enrolledAt` and `enrollmentProofId` only after successful proof verification and challenge consumption. Values supplied by the original draft are not accepted as evidence.
10. **No partial issuance.** A multi-subject draft containing several key bindings is issued only after every required binding has its own valid enrollment proof. A failure cannot produce a partially bound license.
11. **Enrollment is not consent.** The proof means the signing key was usable at enrollment time. It does not accept the grant, activate it, prove current possession later, or prove the account's real-world identity.
12. **Fail closed.** Missing proof/state, provider errors, unsupported algorithms, key mismatch, replay, and malformed evidence prevent issuance of the key-bound license.

## 4. Key-binding coverage and compatibility

The enrollment gate applies to **every `SubjectKeyBinding` placed in the issuer-signed V1 payload**, not only when `subjectProofPolicy.mode === "enrollment"`. This includes bindings used for recipient acceptance or session proof. A public key must not become issuer-authenticated for a subject merely because the draft validator accepts its structure.

- A draft with no subject key bindings does not need a subject-key enrollment proof.
- Each proposed binding requires one proof scoped to its subject, fingerprint, and complete descriptor set.
- If a subject has multiple independent bindings, each binding is proven independently. Existing V1 policy restrictions still apply: `enrollment` and `session` modes require exactly one binding per subject.
- If `acceptancePolicy` designates an acceptance fingerprint, that exact binding must have been proven before the issuer signs it.
- `subjectProofPolicy: { mode: "none" }` means no ongoing subject proof is required; it does not waive the pre-issuance enrollment gate for an embedded public key.
- `subjectProofPolicy: { mode: "enrollment" }` records the issuance-time requirement in the signed policy. The proof is verified before issuance and is not required to be re-presented during ordinary verification.
- `subjectProofPolicy: { mode: "session", maxAgeSeconds }` requires both successful issuance-time enrollment and the separate ongoing subject-session proof after issuance.
- Existing already-issued V1 documents are not retroactively modified. The new issuer enforcement applies to new issuance after the SDK implementation is released. A legacy/migration policy must be explicit; do not treat a legacy fingerprint as proof.

The exact V1 compatibility behavior for historical documents that contain public-key bindings but no `enrolledAt` / `enrollmentProofId` is a release-policy decision. The verifier must not infer successful enrollment from missing metadata, and the issuer must not backfill metadata without a fresh proof.

## 5. Challenge and proof model

The challenge is returned to the authenticated host/client and the proof is supplied only to the issuer's issuance operation. These are transient protocol evidence and are not inserted into the license document.

Conceptual normalized types:

~~~ts
interface SubjectEnrollmentChallengeV1 {
  readonly challengeId: string;
  readonly nonce: Uint8Array; // exactly 32 bytes
  readonly issuedAt: IsoDateTime;
  readonly expiresAt: IsoDateTime;
}

interface SubjectEnrollmentProofV1 {
  readonly challenge: SubjectEnrollmentChallengeV1;
  readonly provedAt: IsoDateTime;
  /** One detached Majik Signature V2 record, not a license envelope. */
  readonly signature: JsonObject;
}
~~~

The SDK must reconstruct the statement from the draft and configured issuer context. It must not accept a caller-supplied statement or signer descriptor.

~~~ts
interface SubjectEnrollmentStatementV1 {
  readonly protocolVersion: 1;
  readonly payloadSchemaVersion: 1;
  readonly containerVersion: 1;
  readonly purpose: "enroll-license-subject-key";
  readonly licenseId: LicenseId;
  readonly issuerId: IssuerId;
  readonly issuerKeyId: KeyId;
  /** Exact canonical audience set from the draft, sorted deterministically. */
  readonly audiences: readonly AudienceId[];
  readonly subjectId: SubjectId;
  readonly subjectKeyFingerprint: KeyFingerprint;
  /** Digest of the complete canonical sorted public-key descriptor set. */
  readonly subjectKeySetDigest: LicenseDigest;
  readonly requiredAlgorithms: readonly AlgorithmId[];
  readonly challengeId: string;
  readonly nonce: Uint8Array;
  readonly challengeIssuedAt: IsoDateTime;
  readonly challengeExpiresAt: IsoDateTime;
  readonly provedAt: IsoDateTime;
}
~~~

The detached signature input is:

~~~text
UTF8("MJKLIC:SUBJECT-ENROLLMENT:V1\0")
  || coreDeterministicCBOR(SubjectEnrollmentStatementV1)
~~~

The statement's descriptor-set digest is calculated from the complete `PublicKeyDescriptor` values after strict validation and canonical sorting. The fingerprint must be independently checked against the same descriptor set through the installed Majik Key identity/fingerprint implementation; do not duplicate a fingerprint algorithm inside MajikLicense or trust the draft's string alone.

The signature record timestamp MUST equal `provedAt`; its `validUntil` MUST equal the challenge expiry. The verifier uses the exact issuer-selected required algorithm set and the complete proposed public descriptor set as the expected signer. No algorithm subset, silent fallback, experimental algorithm, or partial hybrid record may be accepted unless the issuer's explicit policy permits the selected profile.

The proof binds the exact license ID and audience set, but it does not sign the license's entitlement terms or represent acceptance. Recipient acceptance, when required, remains a second and independent signature over the issuer-authenticated grant.

## 6. Trusted challenge-state provider

The SDK defines a `SubjectEnrollmentStateProvider` for issuance-time enrollment challenges:

- `issueChallenge(request)` persists a fresh, unique challenge with the exact issuer/license/subject/audience/key-set/algorithm bindings.
- `consumeChallenge(request)` atomically matches the stored challenge and complete proof context, then consumes it after the detached signature has verified.

The state request binds at least issuer ID/key ID, license ID, canonical audience set, subject ID, fingerprint, key-set digest, required algorithms, challenge ID, nonce, issue/expiry times, proof timestamp, the issuer-supplied `consumedAt` time, and a digest of the complete detached signature record. Production providers must compare freshness using their authoritative storage clock as well; `consumedAt` is an audit/context value, not a substitute for a database-time expiry check.

The result is a discriminated union with `consumed`, `already-consumed`, `challenge-not-found`, `challenge-expired`, `challenge-binding-mismatch`, and `replay-detected` outcomes. `consumed` and `already-consumed` return the authoritative persisted `consumedAt`; an exact retry MUST return the original time so issuer-generated enrollment provenance is stable. An `already-consumed` outcome is acceptable only for the exact same proof digest and full context, while the challenge remains within its defined freshness/retention policy. A different proof, key set, license, or subject reusing a challenge is replay.

Infrastructure errors throw and fail issuance. Production providers require shared durable storage, unique challenge/nonce constraints, atomic conditional updates or equivalent transactions, expiry cleanup, bounded request rates, and concurrency tests against the actual host database. Test-only in-memory providers do not demonstrate production atomicity.

Challenge issuance is not proof verification, license issuance, recipient acceptance, activation, or authorization. It returns challenge data only.

## 7. Issuance lifecycle

1. **Authenticate account.** The publisher authenticates the user through its identity system, performs any required re-authentication/risk checks, and maps that authenticated account to one authoritative subject ID.
2. **Prepare the draft.** The issuer creates a draft containing the proposed complete public key binding(s), a unique license ID, issuer, audience set, and claims. Private keys, seeds, recovery phrases, and unlocked account exports never enter the draft.
3. **Resolve the issuer profile.** The issuer fixes the exact allowed/required signing algorithm set before challenge issuance. The key set must provide every component in that profile.
4. **Issue enrollment challenge(s).** For every proposed subject/key binding, the SDK requests a challenge from the independently configured enrollment state provider. Each challenge is scoped to one license, subject, fingerprint, descriptor-set digest, audience set, and algorithm set.
5. **Sign locally.** The client constructs the canonical statement with the SDK helper and signs it through the local Majik Key handle. Private-key material never leaves the key handle.
6. **Submit proof.** The authenticated client returns `{ challenge, provedAt, signature }` to the issuer through an authenticated issuance request. The host must preserve the account-to-subject binding throughout the request.
7. **Verify before consume.** The issuer re-derives the statement from the current draft and trusted context, validates all fields and bounds, verifies every required signature component, then atomically consumes the challenge.
8. **Attach provenance.** After successful proof and state consumption, the issuer constructs the trusted `SubjectKeyBinding` with `enrolledAt` set from the issuer's trusted verification time and `enrollmentProofId` set to the challenge ID. The original draft is not mutated.
9. **Sign and issue.** Only after every binding is proven does the issuer canonicalize and sign the resulting payload. Existing acceptance/finalization behavior proceeds unchanged.
10. **Verify downstream.** The verifier continues to authenticate the issuer signature and signed binding. An enrollment proof is not re-run on every verification; ongoing control is governed by the independent session, activation, or device policies.

If issuer signing fails after a challenge has been consumed, the issuer must not silently reuse that challenge. The host obtains a fresh challenge or uses an exact same-operation retry only when the provider can prove idempotency for the same license/draft/proof context. No partially issued license is returned.

## 8. Issuer API and policy enforcement

The implementation should extend the issuer facade with an explicit challenge-preparation operation and a required proof input on key-bound issuance. Proposed API shape (names may be adjusted to match established naming conventions):

~~~ts
interface CreateSubjectEnrollmentChallengeOptions extends IssueOptions {
  readonly subjectId: SubjectId;
  readonly keyFingerprint: KeyFingerprint;
}

interface IssueOptions {
  readonly subjectEnrollmentProofs?: readonly SubjectEnrollmentProofInputV1[];
}
~~~

`createSubjectEnrollmentChallenge(draft, options)` resolves the selected binding from the draft, uses the already selected issue algorithm profile, and returns challenge data only. For multi-subject or multi-binding drafts, callers request a challenge per binding.

`issue(draft, options)` must reject when any embedded key binding lacks exactly one matching proof. It independently validates the draft binding, resolves the expected signer from the proposed public key descriptors, reconstructs and verifies the statement, consumes the challenge, and only then signs. A caller-supplied boolean, `enrolled: true`, fingerprint, `enrollmentProofId`, or pre-populated `enrolledAt` is never accepted as proof.

The challenge and proof objects remain transient. The finalized license carries public key descriptors and issuer-authenticated enrollment provenance only; it never carries the challenge nonce, detached proof signature, private key, or reusable secret.

### Issuer-generated recipient keys

The explicit `issueWithGeneratedRecipientKey()` path must not become an enrollment bypass. The trusted provisioning provider generated the key, but that alone does not prove that a recipient has received or controls it. Before signing a key-bound payload, the generated-key provider must support an SDK-defined proof operation using the same generated key handle and the same enrollment statement/domain, without exporting private bytes. If the provider cannot prove control of the generated key, this issuance path must fail closed or use a separately documented issuer-owned binding mode that does not claim recipient enrollment. Any later recipient claim/reveal still needs its own authenticated flow and, when required, activation proof.

## 9. Failure behavior and adversarial requirements

Enrollment fails closed for:

- Missing, duplicate, unexpected, malformed, expired, future-dated, or overlong challenge/proof data.
- Non-32-byte nonce, non-canonical timestamps, challenge expiry after its permitted window, or timestamps outside host/license policy.
- Wrong issuer ID/key ID, license ID, audience set, subject ID, fingerprint, descriptor-set digest, key ID, or algorithm set.
- Fingerprint/descriptor mismatch, malformed public descriptors, duplicate keys, or incomplete hybrid key material.
- Wrong signer, invalid signature, partial hybrid signature, unsupported algorithm, or algorithm downgrade.
- Unknown/expired/mismatched challenge, replayed or changed proof, unavailable provider, provider exception, or concurrent consumption race.
- Any key-bound draft with one or more missing enrollment proofs.
- Any draft that attempts to pre-populate enrollment provenance without a matching verified challenge.

Positive and negative test coverage must include single- and multi-subject drafts, multiple bindings where allowed, acceptance-key selection, exact proof idempotency, changed-proof replay, challenge/draft substitution, issuer/audience substitution, malformed key descriptors, all required algorithm components, and failure after challenge consumption.

## 10. Compatibility, migration, and release gates

- No V1 payload fields or CBOR wire mappings are added. Existing `enrolledAt` and `enrollmentProofId` fields record issuer-verified provenance.
- The dedicated enrollment domain is a new protocol-purpose value; conformance vectors must cover its exact domain bytes and canonical statement.
- Existing licenses remain immutable. Re-enrollment or key replacement requires a new issuance/amendment or a separately specified transfer/rotation flow.
- Verifiers must not treat a populated fingerprint or enrollment metadata by itself as current key possession.
- The release must explicitly decide how legacy key-bound licenses with no enrollment provenance are handled. The default secure policy is to require an explicit legacy trust/migration policy rather than silently accepting missing provenance as verified enrollment.
- Host account authentication, challenge storage durability, transaction isolation, request authorization, platform key custody, and generated-key-provider security remain deployment-specific tests.
- No new dependency or CI workflow is required.

## 11. Separation from neighboring proof purposes

| Purpose | What it proves | Trusted key source | When checked |
|---|---|---|---|
| Subject enrollment | The proposed signing key was usable for the authenticated subject at enrollment time | Proposed full public-key set, then issuer-signed binding | Before issuance |
| Recipient acceptance | The subject accepted the exact issuer-authorized grant | Issuer-signed acceptance binding | During pending acceptance/finalization |
| Activation | The activation policy was satisfied for the exact license and subject | Pre-enrolled key or independently authorized activation-time key | Before use when required |
| Subject session | Current control of the enrolled subject key | Unique issuer-signed subject binding | On protected verification operations |
| Device session | Current control of a separately registered device key | Trusted subject-scoped device registry | On protected verification operations |

No proof may be substituted across rows.
