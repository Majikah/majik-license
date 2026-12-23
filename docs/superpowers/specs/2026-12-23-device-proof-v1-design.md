# MJKLIC V1 Device Proof-of-Possession Design

> Status: proposed Phase 5 design. This document defines the intended V1 device-proof boundary; it does not claim that device proof, platform storage, device registration, or attestation verification is implemented.

## 1. Purpose and current gap

MJKLIC V1 already has a signed `deviceBindingPolicy` with `none` and `registered-key` modes. A registered-key policy may contain an issuer-signed `allowedFingerprints` list. The repository also has preliminary `DeviceProofRequest`, `DeviceProofProvider`, and `DeviceProofVerifier` interfaces.

Those interfaces are scaffolding only. The current proof request contains a small set of challenge fields and returns opaque bytes; it does not define a canonical statement, a registered-device trust lookup, complete license/audience binding, signature-algorithm semantics, or durable challenge consumption. The V1 verifier correctly fails closed with `DEVICE_PROOF_REQUIRED` whenever `deviceBindingPolicy.mode === "registered-key"`.

This design completes the protocol contract before implementation. The initial SDK implementation target is a fresh device-session proof that is checked as part of V1 verification. Device registration, device-key custody, durable registries, challenge persistence, and platform attestation remain host/platform responsibilities.

## 2. Security goals and invariants

1. **A fingerprint is a selector, not proof.** `VerificationOptions.deviceKeyFingerprint` must come from an authenticated host context or a trusted local device-key resolver. Copying a fingerprint, device ID, OS identifier, or metadata value into a request is never sufficient to satisfy a registered-key policy.
2. **The key must be registered to the selected subject.** The verifier resolves the complete public-key descriptor and status from an independently configured `DeviceKeyRegistryProvider`. It never trusts a device key or registration record supplied only by the license, proof, receipt, or caller.
3. **Device and subject keys are distinct roles.** Device proof uses a device-specific key registered for the subject. It is not satisfied by the subject/account key, recipient acceptance, a subject enrollment proof, a subject-session proof, or an activation receipt.
4. **Proof is bound to exact context.** The detached signature covers the exact finalized-license digest, canonical payload digest, issuer/key, subject, one requested audience, device ID/fingerprint, device-registry algorithm set, proof purpose, challenge ID, nonce, challenge times, and proof time.
5. **A fresh challenge is mandatory.** Each challenge contains exactly 32 cryptographically random nonce bytes and canonical UTC timestamps. V1 challenge lifetime is at most 300 seconds (five minutes); hosts may choose shorter lifetimes. Challenge expiry must not exceed the license expiry.
6. **All registered-device algorithms are mandatory.** The exact device signature algorithm set comes from the trusted device registry, not from the untrusted proof. Every registered algorithm component must be present and valid; no subset, downgrade, or partial hybrid proof is accepted.
7. **Replay state is durable and atomic.** The state provider binds challenge consumption to the complete context and proof digest. It consumes only after cryptographic verification. Production providers use durable shared storage and atomic compare-and-consume semantics.
8. **Exact retries are narrowly idempotent.** An identical proof may be re-verified only when the provider confirms the same proof digest and every original binding while the challenge/proof remains fresh. A changed proof reusing a challenge is replay.
9. **Challenge preparation is not authorization.** Creating a challenge never returns a valid/usable verification result and cannot be used as a public proof-bypass option.
10. **Fail closed.** Missing proof, missing device registration, revoked/retired keys, invalid key descriptors, stale or malformed challenges, unsupported algorithms, partial signatures, missing state storage, provider failures, and replay never make the license usable.
11. **Private device keys remain platform-owned.** The SDK receives signing operations or detached signature records; it must never request, serialize, log, or return device private-key bytes, seeds, or recovery material.
12. **No tamper-proof claims.** Device proof demonstrates control of a registered private key at a recent time. It does not prove legal identity, physical proximity, exclusive hardware ownership, or resistance to a fully compromised process/operating system.

## 3. Policy semantics

The V1 payload policy remains:

~~~ts
type DeviceBindingPolicyV1 =
  | { readonly mode: "none" }
  | {
      readonly mode: "registered-key";
      readonly required: true;
      readonly allowedFingerprints?: readonly KeyFingerprint[];
    };
~~~

- `none` imposes no device proof requirement. Supplying a device proof while the signed policy is `none` is rejected as unexpected.
- `registered-key` requires a fresh device-session proof for the selected subject and one requested audience on every verification operation that grants usability.
- If `allowedFingerprints` is present, the selected registered device fingerprint must be an exact member of that signed list. An empty list allows no device.
- If `allowedFingerprints` is omitted, the issuer permits any device that the publisher's trusted registry has actively registered to the authenticated subject, subject to publisher registration policy and other license constraints. Omission does not mean arbitrary or unregistered devices are accepted.
- A device registration is scoped to one authenticated subject. A device registered for one subject cannot be reused for a different subject merely because the public key or device ID is the same.
- Device count constraints remain a separate policy. `VerificationOptions.deviceCount` is an authoritative value from the host's device registry; it is not proof of possession. Registration and seat/device-limit enforcement must be atomic in the host registry to prevent concurrent over-registration.

No additional device policy field is required for the initial V1 design. The five-minute challenge lifetime is a protocol ceiling; providers may issue shorter challenges. Existing payloads and the normalized `DeviceBindingPolicy` shape are not changed by this design.

## 4. Trust and provider boundaries

The SDK and host have separate responsibilities.

### 4.1 Trusted device registry

The host owns enrollment, registration, retirement, revocation, and replacement. The SDK consumes a read-only registry contract:

~~~ts
interface RegisteredDeviceKeyV1 {
  readonly deviceId: string; // opaque, registry-assigned identifier
  readonly subjectId: SubjectId;
  readonly fingerprint: KeyFingerprint;
  readonly signerId: string;
  readonly keys: readonly PublicKeyDescriptor[];
  readonly requiredAlgorithms: readonly AlgorithmId[];
  readonly status: "active" | "retired" | "revoked";
  readonly registeredAt: IsoDateTime;
  readonly revokedAt?: IsoDateTime;
}

interface DeviceKeyRegistryProvider {
  resolveRegisteredDevice(request: {
    readonly subjectId: SubjectId;
    readonly deviceKeyFingerprint: KeyFingerprint;
    readonly issuerId: IssuerId;
    readonly licenseId: LicenseId;
    readonly audience: AudienceId;
    readonly now: IsoDateTime;
  }): Promise<RegisteredDeviceKeyV1 | undefined>;
}
~~~

The concrete TypeScript contract may use named request/result interfaces and readonly validation helpers. The provider must return the complete public descriptors and the registry's exact required algorithm set. The SDK validates the shape, uniqueness, canonical fingerprint-to-key-set relationship, registration time, status, and algorithm availability before using it as a signer. Registry results are trusted infrastructure inputs, but malformed results fail closed.

The registry must not source keys or active status from the untrusted license or proof. A device record must be bound to the authenticated subject. If the registry scopes registrations to audiences, issuer, or publisher tenants, those scopes must also be enforced during resolution.

### 4.2 Local device proof provider

The client-side `DeviceProofSigningProvider` performs a signing operation using the registered device key. It may use a platform keystore, Secure Enclave/TPM-backed key, browser-managed non-exportable key, or another explicitly supported key provider. It returns a detached V2 signature record, not private key material. The SDK's `createDeviceProofV1()` helper supplies canonical statement bytes, the fixed `MJKLIC:DEVICE-SESSION:V1` domain, and the registry-resolved algorithm set; the provider must not allow the caller to weaken the requested algorithm set or change the signing domain.

The SDK's public helper constructs the statement and deterministic-CBOR bytes. A provider may internally adapt the signing call to its platform key API. A device's signing key need not be the subject's Majik Key, but the key algorithm set must be one the configured verifier can validate under the registered-device profile. Unsupported platform algorithms fail closed; the verifier must not silently fall back to a weaker key.

### 4.3 Durable challenge-state provider

The host supplies a `DeviceProofStateProvider` with:

- `issueChallenge(request)`: persist a unique, unpredictable challenge bound to the exact license, issuer, subject, audience, device, fingerprint, and algorithm set.
- `consumeChallenge(request)`: atomically compare the complete stored context and proof digest and transition the challenge to consumed after signature verification.

The consumption result is a discriminated union covering `consumed`, `already-consumed`, `challenge-not-found`, `challenge-expired`, `challenge-binding-mismatch`, and `replay-detected`. Infrastructure failures throw and become a stable fail-closed device verification issue.

Production providers require durable shared storage, a unique challenge ID/nonce, atomic conditional updates or equivalent transaction/unique constraints, expiry cleanup, and bounded request rates. A process-local set or in-memory map is a test double only. Multi-worker races must be tested by the host against its actual database.

### 4.4 Attestation boundary

Hardware/platform attestation is optional and separate from ordinary device-key proof. It may provide supplementary evidence about key protection, device state, application identity, or measured boot only when a platform has a documented attestation format and independently configured trust roots.

An attestation must be nonce-bound to the same device challenge, identify the public key being proved, have a verifiable freshness window, and be evaluated against trusted platform roots and explicit publisher policy. An OS version string, hardware serial, CPU identifier, device model, or self-reported `isHardwareBacked` flag is not attestation. Attestation must never replace signature proof-of-possession, and V1 does not require a specific vendor's attestation technology by default.

## 5. Device registration lifecycle

The publisher/application owns the subject identity system and device registry. The minimum secure lifecycle is:

1. Authenticate the subject through the publisher's account/session system. The subject ID passed to MJKLIC comes from that authenticated context.
2. Create a device-specific signing key within platform-protected storage where available. The private key must remain non-exportable; the application obtains only the public descriptors and the canonical fingerprint.
3. Issue a fresh enrollment challenge bound to subject ID, device ID, public-key fingerprint/key IDs, selected algorithm set, audience/publisher scope, purpose, challenge ID, nonce, and expiry.
4. Require a one-time signature from the new device key over a versioned, purpose-specific enrollment statement defined by the publisher's registration protocol. It MUST use a distinct enrollment purpose and MUST NOT reuse the device-session domain. The enrollment statement and registration proof are outside the V1 runtime verifier's device-session evidence format.
5. Verify every required algorithm component, verify the challenge and account binding, then store the public descriptors, fingerprint, registration status, and audit metadata in the trusted registry.
6. On replacement or compromise, authenticate the subject again, revoke/retire the old registry entry, and enroll a new key. Never mutate a finalized license to replace its signed allowlist. If the new fingerprint is excluded by `allowedFingerprints`, the issuer must issue a replacement license with a new license ID and explicit supersession/revocation relationship.

Enrollment must be single-use and resistant to concurrent registration and device-count races. The publisher may impose re-authentication, risk review, device naming, or user confirmation, but those are application policy and do not alter the cryptographic proof.

## 6. Evidence and canonical statement

The verifier receives an ephemeral device proof through `VerificationOptions.deviceProof`:

~~~ts
interface DeviceProofChallengeV1 {
  readonly challengeId: string;
  readonly nonce: Uint8Array; // exactly 32 bytes
  readonly issuedAt: IsoDateTime;
  readonly expiresAt: IsoDateTime;
}

interface DeviceProofV1 {
  readonly challenge: DeviceProofChallengeV1;
  readonly provedAt: IsoDateTime;
  /** One detached Majik Signature V2 record; never a license-envelope record. */
  readonly signature: JsonObject;
}

interface DeviceProofStatementV1 {
  readonly protocolVersion: 1;
  readonly payloadSchemaVersion: 1;
  readonly containerVersion: 1;
  readonly purpose: "prove-license-device-session";
  readonly licenseId: LicenseId;
  readonly issuerId: IssuerId;
  readonly issuerKeyId: KeyId;
  readonly finalizedLicenseDigest: LicenseDigest;
  readonly payloadDigest: LicenseDigest;
  readonly audience: AudienceId;
  readonly subjectId: SubjectId;
  readonly deviceId: string;
  readonly deviceSignerId: string;
  /** Digest of the exact sorted public-key descriptor set from the trusted registry. */
  readonly deviceKeySetDigest: LicenseDigest;
  readonly deviceKeyFingerprint: KeyFingerprint;
  readonly requiredAlgorithms: readonly AlgorithmId[];
  readonly challengeId: string;
  readonly nonce: Uint8Array;
  readonly challengeIssuedAt: IsoDateTime;
  readonly challengeExpiresAt: IsoDateTime;
  readonly provedAt: IsoDateTime;
}
~~~

The statement is reconstructed by the SDK from the parsed, issuer-authenticated license, trusted registry record, trusted verification context, challenge, and proof timestamp. In addition to device ID and fingerprint, it binds the registry signer ID and a deterministic digest of the complete sorted public-key descriptor set so a registration cannot silently remap a fingerprint to another signer/key set. The caller cannot submit an alternate statement or select a different public key.

The signing input is:

~~~text
UTF8("MJKLIC:DEVICE-SESSION:V1\0")
  || coreDeterministicCBOR(DeviceProofStatementV1)
~~~

The signature record's timestamp MUST equal `provedAt`; its `validUntil` MUST equal the challenge expiry. The verifier requires the exact registered device signer ID and every algorithm component from the resolved registry record. The proof and signature are transient evidence and are never appended to or written into the finalized license.

The public SDK exposes helpers analogous to `buildSubjectSessionProofStatement()` and `encodeSubjectSessionProofStatement()`, with device-specific names and a distinct domain. Device proof bytes must not be reused as subject-session proof, activation evidence, recipient acceptance, or license payload signatures.

## 7. Challenge and verification lifecycle

### 7.1 Challenge preparation

The SDK exposes `MajikLicenseVerifier.createDeviceProofChallenge()`. It requires a finalized license, independent issuer trust, one authenticated subject, one exact signed audience, the trusted current device fingerprint, an active registry record, and `deviceBindingPolicy.mode === "registered-key"`. It verifies every applicable non-device gate before issuing a challenge. It may defer only the device-proof check, and it returns challenge data—not a `VerificationResult`, authorization token, or usable-license result.

If the same license also requires subject-session proof, separate one-at-a-time challenge preparation would deadlock: each challenge helper would require the other proof first. The SDK therefore adds a combined `createRequiredProofChallenges()` preparation operation for licenses that require more than one online proof purpose. It verifies all non-challenge gates, then issues every required subject-session and device challenge for the same selected subject/audience context. The result is only a set of purpose-labelled challenges. If one provider call fails after another challenge was issued, the earlier unused challenge simply expires; it must not be treated as authorization. Single-purpose helpers may delegate to the shared internal preparation logic.

### 7.2 Proof generation and verification

1. The host authenticates the subject and obtains the active local device fingerprint from its trusted device-key provider or authenticated device session.
2. The verifier validates the finalized license, issuer signatures, finalization attestation, audience, subject, validity, activation, revocation, constraints, critical extensions, and all non-device gates.
3. The trusted registry resolves the exact active device key for that subject/fingerprint and validates the signed `allowedFingerprints` policy when present.
4. The device challenge-state provider issues and persists a 32-byte nonce challenge with a lifetime no greater than five minutes and no later than the license expiry.
5. The client builds the canonical device statement and asks the local `DeviceProofProvider` to sign it using the registered key and exact registry algorithm set.
6. The verifier validates the proof's exact shape, challenge, nonce, timestamps, license interval, challenge freshness, device registry status, fingerprint, signer, and full algorithm set.
7. The verifier reconstructs the statement, verifies the detached V2 record under `MJKLIC:DEVICE-SESSION:V1\0`, and only then calls `consumeChallenge()`.
8. Only `consumed` or exact-context/exact-proof `already-consumed` allows the device check to pass. Unknown, expired, changed, mismatched, or replayed proofs fail closed.

Challenge issuance must not be exposed as a generic `skipDeviceProof` or `skipProof` verification option. A preparation path cannot set the public device check to true or produce an entitlement decision.

### 7.3 Multiple proof requirements

When both `subjectProofPolicy.mode === "session"` and `deviceBindingPolicy.mode === "registered-key"` apply, both independent proofs are required. They have distinct keys, signers, domains, state records, and purpose strings. The combined challenge-preparation operation returns both challenges; neither proof is inferred from the other. Verification succeeds only after both checks independently pass.

### 7.4 Activation interaction

Activation remains a separate policy and receipt. The activation authority may require device possession before issuing a receipt and may include the active `deviceKeyFingerprint` in `ActivationReceiptStatementV1`. If the activation authority requires a cryptographic device response, it MUST define/use a separate activation-purpose challenge and proof profile under the activation protocol; it MUST NOT reuse the `MJKLIC:DEVICE-SESSION:V1` transcript or treat a device-session proof as an activation receipt. That activation-purpose proof is outside this device-session design. The verifier compares the receipt's optional device fingerprint with the trusted current device fingerprint as it does today. A receipt's device fingerprint does not satisfy ongoing device-session proof, and a device-session proof does not activate a license or consume an activation seat.

The current V1 activation receipt can bind one device fingerprint, but the host defines whether a device-bound license may be transferred, reactivated, or used on multiple registered devices. Atomic device slots and activation seats belong to the host's durable registry/state service, not a local count or a client assertion.

## 8. Runtime integration and freshness

`MajikLicenseRuntime.create()`, `verify()`, `verifyDetailed()`, `verifyOrThrow()`, entitlement checks, and `protect()` already exist. Phase 5 integration must connect those operations to fresh proof evidence without duplicating verifier logic.

Because a device proof expires quickly, runtime verification must not cache a successful `usable` result past the challenge/proof freshness window. The runtime integration should support per-operation verification evidence or an injected evidence provider that obtains current subject/device context and fresh proof material. Any host callback/provider is a trusted boundary and must not be able to override issuer trust, signed policy, verifier-derived license context, or required algorithm sets.

`protect()` remains defense in depth: it re-verifies the required policy before invoking the wrapped callback, but it cannot stop a hostile process from bypassing or patching local code. High-value APIs and entitlements must also be enforced by the publisher's server.

## 9. Failure behavior and compatibility

The verifier reports stable device-check issue codes for missing proof, missing subject/audience/fingerprint, registry unavailable, registration not found, key revoked/retired, allowlist mismatch, malformed challenge/proof, stale/future challenge, license-boundary mismatch, wrong key/signer, unsupported or incomplete algorithm set, invalid signature, unknown/expired/mismatched challenge, replay, and state-provider failure.

- A registered-key policy continues to fail closed if the registry, verifier, detached-signature capability, or state provider is absent.
- Supplying a device proof under `deviceBindingPolicy.mode === "none"` is rejected.
- Subject-session proof never satisfies device proof, even when both use detached Majik Signature V2 records.
- `deviceKeyFingerprint` alone never satisfies device proof.
- A device registration for one subject never satisfies another subject's policy.
- The device proof remains separate from the signature envelope and does not change finalized license bytes.
- The `allowedFingerprints` list remains issuer-signed; new keys excluded by the list require an issuer-issued replacement license.
- No device attestation provider or platform-specific secure-storage dependency is mandatory for the base V1 proof profile.

## 10. Adversarial test requirements

The implementation plan must cover at least:

- Valid proof from one active registered device key and invalid proof from a different key.
- Missing, revoked, retired, unknown, malformed, duplicate, or subject-mismatched registrations.
- Fingerprint-only claims, altered public descriptors, altered device IDs, and key-set/fingerprint mismatch.
- Allowed fingerprint match, non-member rejection, omitted-list registry behavior, and empty-list rejection.
- Wrong license digest, payload digest, issuer/key, subject, audience, device ID, fingerprint, purpose, challenge ID, nonce, or timestamps.
- Non-32-byte nonce; malformed, future, expired, over-five-minute, or license-expiry-exceeding challenge; stale/future proof time.
- Partial hybrid proof, unsupported algorithm, missing required algorithm component, and algorithm-set substitution/downgrade.
- Unknown, expired, binding-mismatched, replayed, and provider-unavailable challenge outcomes.
- Exact same proof idempotency and changed-proof replay rejection.
- Device proof cannot satisfy subject session, activation, or recipient acceptance; subject proof cannot satisfy device policy.
- Multi-subject isolation and cross-device challenge substitution.
- Concurrent registration/device-slot allocation and concurrent challenge consumption against a production-like shared provider.
- Device replacement/revocation, re-registration, and signed allowlist mismatch.
- Combined subject-session plus device challenge preparation, including provider failure and orphaned challenge expiry.
- Runtime refresh behavior: expired evidence cannot continue authorizing `hasEntitlement()`, `assertEntitlement()`, or `protect()`.

## 11. Out of scope

This design does not ship a production device registry/database, account authentication provider, device-enrollment endpoint, platform secure-storage adapter, vendor attestation integration, device management UI, offline device lease, trusted-time service, or publisher reference application. It does not claim that a non-exportable key or attestation makes a compromised OS trustworthy.

No new dependency or CI workflow is introduced by the design PR. Production registry durability, multi-worker atomicity, platform key behavior, and publisher-side enforcement require deployment-specific tests and independent security review.
