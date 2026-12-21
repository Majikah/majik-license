# Activation and Recipient Key Provisioning

**Status:** Architecture decision for the MJKLIC V1 design draft. Policy semantics are agreed; public types, activation receipts, provider operations, and runtime enforcement remain implementation work.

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

The receipt is not embedded in the .mjklic document and does not modify or reopen the finalized license. Its canonical statement should bind at least:

- MJKLIC activation-receipt format/version and a domain-separated purpose.
- License ID and digest of the exact finalized license document.
- Issuer ID and the activation authority ID/key ID.
- Subject ID.
- Recipient public-key fingerprint used for activation.
- Optional device public-key fingerprint when device activation is required.
- Unique activation ID and challenge ID.
- Activation timestamp and optional receipt/lease expiry.
- Any issuer-authorized activation scope or seat/activation reference.

The activation authority must authenticate its receipt. The verifier must resolve that authority from independently configured trust or a verified delegation from the issuer; an authority name or key embedded only in the receipt is not sufficient.

If the license already contains an issuer-authenticated subject key binding, the activation authority verifies proof against that binding. If no recipient key was supplied when the draft was created, the activation authority may perform first-time key enrollment during activation: authenticate the publisher account/subject, receive the recipient's newly generated public-key descriptor, verify a fresh proof of possession, and bind that key fingerprint into the signed activation receipt. This does not rewrite the finalized license. The receipt becomes the trusted activation-time evidence associating that key with the license subject.

The activation service must enforce any global single-use, seat, device-count, transfer, and reactivation limits using trusted server-side state. Challenges must be random, short-lived, purpose- and context-bound, and single-use. Replayed, expired, mismatched, or revoked activation receipts fail closed.

A receipt may be stored beside the .mjklic file or in application-managed local state. It remains a separate artifact and is evaluated only when the signed policy requires activation.

## 5. Key provisioning modes

### 5.1 Recipient-generated key — recommended default

The preferred custody model is that the end-user application provisions a Majik Key locally. The recipient application sends only the public-key descriptor/fingerprint to the publisher's authenticated enrollment or issuance service. The publisher binds the public key into the issuer-signed license after the required enrollment checks.

The mnemonic/recovery phrase remains under recipient control and never passes through the publisher's issuance service. This is the strongest separation between publisher authority and recipient key custody.

### 5.2 Issuer-generated recipient key — explicit convenience mode

For publishers that need a zero-setup issuance experience, MajikLicense may provide a dedicated operation such as:

~~~typescript
const result = await issuer.issueWithGeneratedRecipientKey(draft, {
  recipientKeyProvisioner: recipientKeyProvisioner,
});

const licenseBytes = result.license.toBytes();

// Sensitive one-time disclosure. Deliver it separately from licenseBytes.
const mnemonic = result.recipientProvisioning.takeMnemonic();
~~~

The proposed method accepts a separate RecipientKeyProvisioningProvider, not the ordinary MajikKeyProvider. This provider is a deliberately narrow, security-sensitive capability that performs recipient key generation using the versioned Majik Key recovery profile. It must not be silently added to every issuer instance or exposed through generic key-resolution/signing operations.

The proposed response is a dedicated sensitive result, not the ordinary issue() result:

~~~typescript
interface RecipientKeyProvisioningProvider {
  generateRecipientKey(options: RecipientKeyProvisioningOptions): Promise<{
    publicKeyBinding: SubjectPublicKeyBindingV1;
    recoveryMaterial: OneTimeRecipientProvisioningMaterial;
  }>;
}

interface GeneratedRecipientKeyIssueResult {
  readonly license: MajikLicense;
  readonly recipientProvisioning: OneTimeRecipientProvisioningMaterial;
}

interface OneTimeRecipientProvisioningMaterial {
  readonly keyFingerprint: string;
  readonly recoveryProfileId: string;
  takeMnemonic(): string;
}
~~~

The response contains both the finalized .mjklic model and the recipient's recovery material, but the mnemonic is **not part of the license document, its payload, proofs, metadata, extensions, or serialized bytes**. The public key/fingerprint may be included in the issuer-signed license; the private key and mnemonic may not.

For the initial API contract, this convenience operation should require acceptancePolicy: { mode: "none" } so it can return a finalized license in one issuance operation. It must not silently treat key provisioning as recipient acceptance or bypass an all/threshold acceptance requirement. Acceptance-enabled workflows continue through the normal pending/accept/collect/finalize lifecycle.

This is a **publisher-custodial provisioning mode**: the publisher's trusted provisioning process temporarily has access to the recipient's recovery secret. It is not equivalent to recipient-side generation and does not prove exclusive recipient custody. It must be opt-in, clearly documented, and never the default for high-assurance deployments. The provisioning provider must use cryptographically secure randomness and a versioned Majik Key-compatible recovery profile. It must return only the public-key binding and a dedicated recovery-material handle; it must not return an ordinary unlocked private-key export. Any transient private-key handle created during generation should be disposed as soon as the license has been signed and the recovery material prepared. This disposal does not erase the publisher's custody risk: anyone retaining the mnemonic can reconstruct the key.

The ordinary issue() method, MajikLicense model, codecs, standard MajikKeyProvider, adapters, and generic service results must never expose mnemonic material. The dedicated RecipientKeyProvisioningProvider is a separate, explicitly secret-bearing capability used only by issueWithGeneratedRecipientKey(); it must return a typed public-key binding plus a one-time recovery-material handle, not a generic unlocked key export. The dedicated result type is the sole, explicit API exception. The result should expose the recovery material through an explicit one-time accessor rather than a plain enumerable mnemonic property. It must not provide a generic toJSON() or serialize the sensitive material with the license. A one-time takeMnemonic() accessor can reduce accidental reuse, but JavaScript strings cannot be reliably zeroized; callers must still treat the process memory as sensitive.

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

The documentation decision does not claim these APIs or protocols are implemented. Follow-up work must:

- Add LicenseActivationPolicyV1 to the V1 normalized payload and validators.
- Add activation-receipt types, canonical statement, signing/verification ports, and trust configuration.
- Add an activation-aware verifier/runtime result so finalized-but-unactivated is distinct from invalid and usable.
- Add the dedicated issueWithGeneratedRecipientKey() method and sensitive result interface without weakening the ordinary issue() or adapter boundaries.
- Define the Majik Key recovery profile and provider capability contract before generating mnemonics.
- Add tests proving secrets never enter .mjklic, generic API results, logs, CLI arguments, JSON/CBOR, or activation receipts.
- Test both activation modes, missing/invalid/replayed/expired receipts, wrong license/subject/key binding, multi-subject isolation, activation limits, and offline limitations.

Related implementation work belongs across issuance, verification, and activation phases in [ROADMAP.md](../ROADMAP.md).
