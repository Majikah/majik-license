# Activation and Recipient Key Provisioning

**Status:** The SDK implements the signed V1 activation policy, canonical detached receipt encoding, direct-trust activation-authority signature verification, exact finalized-license/issuer/subject/key binding, runtime activation gating, pre-enrolled and first-time key enrollment, and state-provider challenge consumption/replay outcomes. It defines transactional challenge issuance and seat reservation/commit through `ActivationStateProvider`; publishers must supply the durable shared database and trusted seat policy. The issuer-side `issueWithGeneratedRecipientKey()` orchestration is implemented. The SDK now forwards an optional opaque recovery-profile request and validates the non-secret descriptor returned by the provider, including language, entropy, word-count consistency, and request/output equality. This is structural contract validation only: Majik Key 1.4.0 does not yet export a registered recovery-profile identifier/descriptor, so the SDK does not claim that any profile ID is registered or that a provider conforms to the proposed V1 semantics. A concrete conforming provider and authenticated mnemonic delivery remain host/provider work. See [the recovery-profile design](superpowers/specs/2026-12-23-majik-key-recovery-profile-design.md) and its [implementation plan](superpowers/plans/2026-12-23-majik-key-recovery-profile.md). Pre-issuance subject-key enrollment is implemented by the SDK issuer flow and requires a `SubjectEnrollmentStateProvider`; publishers still own account authentication and production durable shared challenge storage. Activation-time first-key enrollment was implemented in PR #48: the authority host authenticates the subject and verifies the transient recipient proof before signing the unchanged receipt. Issuer-delegated authorities, transfer/reactivation, revocation databases, and offline leases remain separate open workstreams.

This document supplements the [MJKLIC specification](../MJKLIC_SPEC.md), [issuance lifecycle](ISSUANCE_LIFECYCLE.md), and [threat model](THREAT_MODEL.md).

## 1. Decisions

MajikLicense must keep four concerns independent:

1. **Issuer authorization** — the issuer signs and authorizes the license grant. This is mandatory.
2. **Recipient acceptance** — the subject may or may not be required to co-sign the grant. The existing acceptancePolicy controls this.
3. **Recipient key binding and proof of possession** — the license may be associated with a recipient-controlled public key, and the recipient may be required to prove control of its corresponding private key.
4. **Activation** — the issuer may require the license to be activated before it can be used. This is a separate, explicit policy.

The issuer must be able to select either no activation requirement or mandatory activation. MJKLIC V1 therefore adds a signed activationPolicy with exactly two initial modes:

- { mode: "none" } — no activation receipt is required. A successfully finalized and otherwise valid license may be used without contacting an activation service.
- { mode: "required" } — activation is mandatory. A finalized license must not grant usable entitlements until a valid activation receipt has been obtained and verified.

The issuer must explicitly choose a mode when creating a V1 draft. There is no implicit activation default. This avoids a missing field accidentally weakening an issuer's intended policy.

Activation policy is independent of recipient acceptance. For example, acceptancePolicy: { mode: "none" } and activationPolicy: { mode: "required" } means the issuer may finalize immediately without a recipient co-signature, but the recipient must still complete activation before use.

## 2. Activation is not acceptance or finalization

The following statements must remain distinct:

- **Finalized** means the issuer has completed the signature-envelope seal and finalization attestation.
- **Verified** means issuer trust, signatures, policy, validity, audience, subject, and document integrity checks pass.
- **Activated** means the required activation protocol has completed and a trusted activation receipt is valid for this exact license and subject.
- **Usable** means all applicable verification, activation, revocation, entitlement, device, and runtime requirements pass.

A finalized license with activationPolicy.mode === "required" is not usable until activation succeeds. A license with activationPolicy.mode === "none" does not need an activation receipt, but it may still have separate key-binding, session-proof, device, validity, or revocation requirements. If the publisher also omits subject-key/session/device proof requirements, the license is effectively a bearer license: anyone who obtains the file may be able to use or copy it. A public-key field by itself does not prevent transfer unless possession is actually checked.

Recipient acceptance never substitutes for activation. Activation never represents acceptance of license terms. Proof of possession during activation demonstrates control of a key at that time; it does not, by itself, prove legal identity or exclusive ownership.

## 3. Signed activation policy

The normalized V1 payload includes a required field:

~~~typescript
type LicenseActivationPolicyV1 =
  | { mode: "none" }
  | { mode: "required" };

interface MajikLicensePayloadV1 {
  // Other V1 fields omitted.
  acceptancePolicy: RecipientAcceptancePolicyV1;
  activationPolicy: LicenseActivationPolicyV1;
  subjectProofPolicy?: SubjectProofPolicyV1;
}
~~~

The policy is inside the canonical issuer-signed payload. Verifiers must fail closed when the field is missing, malformed, or unsupported.

The activation policy is a license-level gate evaluated for the currently authenticated subject. For multi-subject licenses, each subject must satisfy activation for their own use; one subject's receipt must not activate another subject. Limits on devices or concurrent activations are separate issuer/service policy and must be enforced by the trusted activation authority.

The activation requirement is not represented by a mutable boolean or status field in the license. The signed policy is immutable; activation state is established by a separate authenticated artifact.

## 4. Activation receipt

When activation is required, the activation authority issues a separate, signed activation receipt after authenticating the subject and verifying the required proof of possession.

The receipt is not embedded in the .mjklic document and does not modify or reopen the finalized license. It carries the complete public SubjectKeyBinding attested by the activation authority. If the license already contains an issuer-authenticated key binding, the receipt binding must match it exactly. If no key was bound at issuance, the signed receipt carries the newly enrolled public key bytes so verifiers can use that authenticated binding without changing the finalized document. Its canonical statement should bind at least:

- MJKLIC activation-receipt format/version and a domain-separated purpose.
- License ID and digest of the exact finalized license document.
- Issuer ID and the activation authority ID/key ID.
- Subject ID.
- Complete recipient public SubjectKeyBinding (key IDs, algorithms, encodings, and public-key bytes), plus its fingerprint.
- Optional device public-key fingerprint when device activation is required.
- Unique activation ID and challenge ID.
- Activation timestamp and optional receipt/lease expiry.
- Any issuer-authorized activation scope or seat/activation reference.

The activation authority must authenticate its receipt. The verifier must resolve that authority from independently configured trust or a verified delegation from the issuer; an authority name or key embedded only in the receipt is not sufficient.

If the license already contains one or more issuer-authenticated subject key bindings, the activation authority must verify proof against an eligible existing binding and the receipt must repeat that exact binding. A mismatched existing binding never falls back to first-time enrollment. If the selected subject has zero issuer-signed key bindings, the SDK now supports an activation-time first-key path: the authority host authenticates the publisher account and resolves the authoritative subject, obtains the recipient's complete public binding, and verifies a fresh proof of possession before signing the existing receipt statement. The receipt's trusted authority signature attests the complete binding for the exact license and subject; the transient recipient proof is not embedded in or serialized with the receipt. This does not rewrite the finalized license. See the [first-key enrollment design](superpowers/specs/2026-12-23-activation-time-first-key-enrollment-design.md).

For first-time enrollment, the provider-issued challenge must additionally contain a 32-byte nonce, the canonical candidate key-set digest, the exact recipient proof algorithm set selected by trusted activation-service policy, and the first-time enrollment mode. The activation authority verifies the transient recipient proof before signing the existing receipt statement, which already binds the complete public key binding to the exact subject/license. The proof itself is not stored in the receipt. The SDK's detailed proof and state rules are specified in the [activation-time first-key enrollment design](superpowers/specs/2026-12-23-activation-time-first-key-enrollment-design.md).

The activation service must enforce any global single-use, seat, device-count, transfer, and reactivation limits using trusted server-side state. Challenges must be random, short-lived, purpose- and context-bound, and single-use. Replayed, expired, mismatched, or revoked activation receipts fail closed.

A receipt may be stored beside the .mjklic file or in application-managed local state. It remains a separate artifact and is evaluated only when the signed policy requires activation.

### V1 receipt shape and verification

The normalized detached receipt shape is represented by these public types:

~~~typescript
interface ActivationReceiptStatementV1 {
  readonly protocolVersion: 1;
  readonly payloadSchemaVersion: 1;
  readonly containerVersion: 1;
  readonly purpose: "activate-license";
  readonly licenseId: LicenseId;
  readonly finalizedLicenseDigest: LicenseDigest;
  readonly issuerId: IssuerId;
  readonly activationAuthority: {
    readonly authorityId: string;
    readonly keyId: string;
  };
  readonly subjectId: SubjectId;
  readonly recipientKeyBinding: SubjectKeyBinding;
  readonly recipientKeyFingerprint: KeyFingerprint;
  /** Exact activation-authority receipt-signature algorithm set. */
  readonly requiredAlgorithms: readonly AlgorithmId[];
  readonly deviceKeyFingerprint?: KeyFingerprint;
  readonly activationId: string;
  readonly challengeId: string;
  readonly activatedAt: IsoDateTime;
  readonly expiresAt?: IsoDateTime;
  readonly seatReference?: string;
  readonly activationScope?: string;
}

interface ActivationReceiptV1 {
  readonly format: "MJKLIC-ACTIVATION-RECEIPT";
  readonly version: 1;
  readonly statement: ActivationReceiptStatementV1;
  readonly authoritySignature: JsonObject;
}
~~~

The verifier boundary is a separate provider port. Its verification context is reconstructed from the exact finalized license, selected subject, issuer-signed key-binding state, optional device context, and trusted current time. When one or more issuer-signed bindings exist, the receipt must match an eligible binding exactly. When the selected issuer-signed subject has zero bindings, the verifier may accept a first-time binding only under the first-time rules in the outer verifier and the approved design. The activation authority must authenticate the subject and verify the transient recipient proof against the persisted first-time challenge before signing the unchanged receipt shape; the SDK verifies the authority signature and complete binding but does not receive or re-verify that transient proof. It returns a minimal `{ valid, reasonCode? }` result; the licensing verifier derives the overall `ActivationStatus`. Its implementation must use independently configured activation-authority trust or a verified issuer delegation; the receipt cannot establish its own trust.

The detailed result contract exposes four lifecycle concepts without collapsing them into one boolean:

~~~typescript
type ActivationStatus =
  | "not-required"
  | "required"
  | "activated"
  | "invalid";

interface VerificationResult {
  readonly valid: boolean;
  readonly finalized: boolean;
  readonly activationStatus: ActivationStatus;
  readonly usable: boolean;
  // Per-check results also include an activation check.
}
~~~

- `valid` means the finalized document passed its cryptographic/trust/claim verification; it does not imply activation.
- `finalized` reports the structural finalization state after verification.
- `activationStatus` is `not-required` for activation mode none, `required` when a valid activation receipt is still outstanding, `activated` after receipt verification, or `invalid` when supplied activation evidence fails.
- `usable` is true only when document verification and all applicable gates—including required activation, subject/device/runtime, validity and revocation policy—pass.

The runtime's `hasEntitlement()`, `assertEntitlement()`, and `protect()` operations must require `usable === true`. A cryptographically valid but unactivated required license can therefore report `valid: true`, `activationStatus: "required"`, and `usable: false`, and must not grant a feature. The synchronous meaning of `MajikLicense.hasEntitlement()` remains claim-presence only; it is not an authorization decision.

## 5. Key provisioning modes

### 5.1 Recipient-generated key — recommended default

The preferred custody model is that the end-user application provisions a Majik Key locally. The recipient application sends only the public-key descriptor/fingerprint to the publisher's authenticated enrollment or issuance service. The publisher binds the public key into the issuer-signed license after the required enrollment checks.

The mnemonic/recovery phrase remains under recipient control and never passes through the publisher's issuance service. This is the strongest separation between publisher authority and recipient key custody.

### 5.2 Issuer-generated recipient key — explicit convenience mode

For publishers that need a zero-setup issuance experience, MajikLicense may provide a dedicated operation such as:

~~~typescript
const result = await issuer.issueWithGeneratedRecipientKey(draft, {
  subjectId: "account_123",
  recipientKeyProvisioner,
});

const licenseBytes = result.license.toBytes();

// Sensitive one-time disclosure. Deliver it separately from licenseBytes.
const mnemonic = result.recipientProvisioning.takeMnemonic();
~~~

The implemented method accepts a separate `RecipientKeyProvisioningProvider`, not the ordinary `MajikKeyProvider`. This provider is a deliberately narrow, security-sensitive capability that performs recipient key generation. The recovery-profile design proposes `urn:majikah:majik-key:recovery:1` as a V1 identifier, but it remains a proposal until Majik Key registers and exports the canonical profile descriptor. The SDK treats `recoveryProfileId` as an opaque provider-declared value and validates only its non-empty canonical form plus the returned language/entropy/word-count metadata; that validation does not certify that a profile is registered or that its derivation semantics are supported. The SDK forwards an optional requested identifier, language, and entropy size and rejects a provider result that differs from the requested values. Profile semantics and key derivation remain owned by Majik Key. The provider must not be silently added to every issuer instance or exposed through generic key-resolution/signing operations.

The proposed response is a dedicated sensitive result, not the ordinary issue() result:

~~~typescript
import type { SubjectEnrollmentSigningProvider } from "../src/subject-enrollment/types.js";

interface RecipientKeyProvisioningRequest {
  readonly licenseId: string;
  readonly subjectId: string;
  readonly requiredAlgorithms: readonly string[];
  readonly recoveryProfile?: {
    readonly recoveryProfileId: string;
    readonly mnemonicLanguage?: string;
    readonly entropyBits?: 128 | 256;
  };
}

interface RecipientKeyProvisioningOutput {
  readonly publicKeyBinding: SubjectKeyBinding;
  /** Signs the SDK-built enrollment statement with this exact generated key handle. */
  readonly signingProvider: SubjectEnrollmentSigningProvider;
  readonly recoveryMaterial: OneTimeRecipientProvisioningMaterial;
}

interface RecipientKeyProvisioningProvider {
  generateRecipientKey(
    request: RecipientKeyProvisioningRequest,
  ): Promise<RecipientKeyProvisioningOutput>;
}

interface GeneratedRecipientKeyIssueResult {
  readonly license: MajikLicense;
  readonly publicKeyBinding: SubjectKeyBinding;
  readonly recipientProvisioning: OneTimeRecipientProvisioningMaterial;
}

interface OneTimeRecipientProvisioningMaterial {
  readonly keyFingerprint: string;
  readonly recoveryProfileId: string; // Opaque provider-declared identifier; not registry-verified by MJKLIC.
  readonly mnemonicLanguage: string;
  readonly entropyBits: 128 | 256;
  readonly wordCount: 12 | 24;
  takeMnemonic(): string; // Must succeed at most once.
  dispose(): void; // Invalidates unrevealed recovery material.
}
~~~

The response contains the finalized .mjklic model, the exact public key binding included in the selected subject, and the recipient's separate recovery-material handle. The mnemonic is **not part of the license document, its payload, proofs, metadata, extensions, or serialized bytes**. The public key/fingerprint may be included in the issuer-signed license; the private key and mnemonic may not.

The implemented issuer orchestration requires a single-subject draft, `acceptancePolicy: { mode: "none" }`, and `subjectProofPolicy` omitted or `{ mode: "none" }` so it can return a finalized license in one issuance operation. The provisioning provider must return a `signingProvider` bound to the exact generated key handle. The issuer uses that capability to sign its SDK-generated pre-issuance enrollment statement and verifies the proof before binding the generated public key into the license. This proves that the trusted provisioning provider controlled the generated key during issuance; it does not prove that the recipient has received or controls it. When `activationPolicy` is required, the separate activation challenge can prove recipient possession after delivery. The facade returns the issuer-enrolled public binding and validates the finalized result. The host still supplies the secure key-generation provider, recovery profile, custody boundary, and authenticated delivery channel. It must not silently treat key provisioning as recipient acceptance or bypass an all/threshold acceptance requirement. Acceptance-enabled workflows continue through the normal pending/accept/collect/finalize lifecycle.

This is a **publisher-custodial provisioning mode**: the publisher's trusted provisioning process temporarily has access to the recipient's recovery secret. It is not equivalent to recipient-side generation and does not prove exclusive recipient custody. It must be opt-in, clearly documented, and never the default for high-assurance deployments. The provisioning provider must use cryptographically secure randomness and a versioned Majik Key-compatible recovery profile. It must return only the public-key binding, a `SubjectEnrollmentSigningProvider` bound to the same generated key handle, and a dedicated recovery-material handle; it must not return an ordinary unlocked private-key export. Any transient private-key handle created during generation should be disposed as soon as the license has been signed and the recovery material prepared. If generation fails before a handle is returned, the provider must clean up its own temporary state. If signing, finalization, validation, or result construction fails after the handle is returned, the issuer port must dispose that handle before propagating the error. This disposal does not erase the publisher's custody risk: anyone retaining the mnemonic can reconstruct the key.

The ordinary issue() method, MajikLicense model, codecs, standard MajikKeyProvider, adapters, and generic service results must never expose mnemonic material. The dedicated RecipientKeyProvisioningProvider is a separate, explicitly secret-bearing capability used only by issueWithGeneratedRecipientKey(); it must return a typed public-key binding plus a one-time recovery-material handle, not a generic unlocked key export. The dedicated result type is the sole, explicit API exception. The issuer facade wraps the provider handle so takeMnemonic() succeeds at most once, dispose() is idempotent, and disposal prevents later reveal attempts. The handle does not provide a generic toJSON() or serialize the sensitive material with the license. JavaScript strings cannot be reliably zeroized; callers must still treat the process memory as sensitive.

## 6. Secure delivery requirements

The publisher is responsible for delivering the mnemonic separately from the license file:

- Deliver the .mjklic through the normal license delivery channel.
- Deliver the recovery phrase through a separate, authenticated, recipient-specific channel with re-authentication or an equivalent strong identity check.
- Prefer a short-lived, single-use authenticated reveal page in the publisher's account portal. Email may notify the user or carry a one-time claim link, but must not contain the plaintext mnemonic.
- An in-app banner may initiate the reveal only inside an authenticated recipient session; it must not expose the phrase to an unauthenticated browser, shared device, telemetry, analytics, or third-party scripts.
- Do not place the mnemonic in URLs, query strings, shell arguments, logs, crash reports, analytics events, support tickets, ordinary email bodies, or persistent application telemetry.
- Do not retain the phrase in publisher databases or ordinary logs. Restrict access to the provisioning response, use short-lived handling, and define incident/reissue procedures.
- Tell the recipient to store the recovery phrase securely and never share it. Do not dismiss the only reveal opportunity before the recipient has had a clear chance to save it.

Email and banner delivery are transport/UI choices, not core SDK behavior. MajikLicense should return a typed result; the publisher implements delivery using its own authenticated account and messaging systems.

## 7. Issuance and activation lifecycle

For a no-co-signature, issuer-generated-key issuance:

1. The publisher creates a draft with acceptancePolicy: { mode: "none" } and an explicit activationPolicy.
2. The dedicated issuance method asks the configured Majik Key provisioning provider to generate a recipient keypair and recovery material.
3. The issuer includes only the recipient's public-key descriptor/fingerprint in the payload, signs the license, and finalizes it immediately.
4. The method returns GeneratedRecipientKeyIssueResult: a finalized MajikLicense plus separate sensitive provisioning material.
5. The publisher delivers the final license and recovery phrase through separate channels.
6. When activation is required, the recipient imports/unlocks the key locally and completes a fresh proof-of-possession challenge. The activation authority returns a signed activation receipt.
7. The application verifies the finalized license and receipt before granting entitlements.

For activationPolicy.mode === "none", step 6 is skipped. This does not waive any independently configured session proof, device binding, revocation, validity, or entitlement rules.

For recipient-generated keys, the flow starts with local key creation and public-key enrollment; no mnemonic is returned to the publisher.

## 8. Offline activation and enforcement limits

A strict activation requirement needs a trusted activation authority or a pre-issued, authority-signed activation artifact. A purely local client-side flag or self-signed recipient statement is not sufficient, because a modified client could create or replay it.

Offline activation can use a pre-issued signed activation token/receipt, but global one-time use, seat counting, revocation freshness, and concurrent activation limits cannot be guaranteed without trusted online state. The protocol and publisher must state this residual risk rather than claiming strict global enforcement in a fully offline environment.

A license with no activation requirement should not be forced to contact an activation service. A license with required activation must fail closed when no valid activation receipt is available, except where the issuer has explicitly designed and signed a bounded offline activation/grace policy.

## 9. Implementation and test gates

Phase 1 scaffolds the signed activation policy and validator, the detached activation-receipt data/verification contracts, the activation lifecycle result fields and runtime gating, plus the generated-key issuer/provider/result contracts. The remaining implementation work is:

- Implement canonical activation-receipt signing bytes and signature verification using Majik Signature, including authority trust/delegation.
- Integrate the `ActivationReceiptVerifier` port with the concrete verifier so `activationStatus` and `usable` derive only from authenticated receipt/policy results.
- Implement the `issueWithGeneratedRecipientKey()` port orchestration: request the exact required algorithms from the dedicated provisioning provider, sign the immutable draft plus public key binding, finalize, and return the sensitive one-time handle; dispose the handle on every failed post-generation path.
- Select and implement the versioned Majik Key recovery profile/provider before producing a mnemonic; verify its key fingerprint and public binding match.
- Complete positive/negative tests for activation receipts, publisher key-provisioning custody, secure delivery boundaries, and offline limitations.
- Add tests proving secrets never enter `.mjklic`, generic API results, logs, CLI arguments, JSON/CBOR, telemetry, or activation receipts.

Email/banner delivery remains publisher application responsibility; the SDK returns the typed sensitive result and does not send or display the mnemonic.

Related implementation work belongs across issuance, verification, and activation phases in [ROADMAP.md](../ROADMAP.md).
