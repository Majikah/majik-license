# First-party cryptographic adapters

**Status:** Concrete Majik Key and Majik Signature V2 adapters, issuer/recipient V1 lifecycle services, the V1 license verifier, and the direct-trust V1 activation-receipt verifier are implemented. The concrete activation verifier requires a host-supplied `ActivationStateProvider` for durable challenge consumption and seat-state enforcement. The SDK defines the provider contract; publishers supply the shared database/transaction implementation and trusted seat configuration. Issuer-delegated activation authority, application key/trust storage, authenticated enrollment, and generated-key delivery remain host/application work.

## MajikKeyProviderAdapter

This adapter implements the `MajikKeyProvider` port. The host application supplies a resolver from an already-authenticated MJKLIC subject ID to a local `MajikKey` handle. It publishes the configured complete public signing-key set, checks that the resolved fingerprint matches the requested subject binding, and returns only raw signature components for detached proof requests.

It never serializes or returns private-key bytes, mnemonic/recovery material, passphrases, or an unlocked Majik Key export. A public key binding is not proof of a subject's legal identity; the host application remains responsible for account/enrollment authentication.

The provider's `sign()` returns raw components for the generic local-proof port. It does **not** create a Majik Signature V2 envelope record. Issuer grants and recipient acceptance records must use `MajikSignatureV2Adapter.sign()` and `appendSignature()`.

## MajikSignatureV2Adapter

The adapter wraps the installed Majik Signature V2 registry, signature-record, policy, and envelope APIs. In addition to the envelope lifecycle, the concrete adapter supports `signDetached()` for one purpose-specific record without mutating a license envelope; the method uses the same configured algorithm registry and local Majik Key handle. A signing instance is bound to one local `MajikKey`; a verification-only instance needs only the strict deterministic-CBOR codec:

```ts
const signer = new MajikSignatureV2Adapter({
  signingKey: localMajikKey,
  cbor: new CborXDeterministicCodec(),
});
const verifier = new MajikSignatureV2Adapter({
  cbor: new CborXDeterministicCodec(),
});
```

When `signingKey` is omitted, public-key verification and seal-integrity checks are available. Signing, appending, sealing, and finalization-attestation methods fail with a configuration error. A verifier therefore does not need an issuer's private key merely to validate a document.

The adapter resolves algorithms from Majik Signature's live registry, defaulting to Hybrid Standard (Ed25519 + ML-DSA-87). Experimental algorithms require explicit opt-in when signing; verification also requires a separate `allowExperimental: true` decision from the verifier. It creates the V2 policy with a complete signer allowlist and `algorithms.mode: "issuer"`; the issuer's first signature commits to the exact algorithm set. Inputs are prefixed with the caller-supplied MJKLIC purpose domain, which must end in a NUL separator. The adapter appends records only for exact issuer-authorized descriptors, rejects sealed envelopes, checks that required algorithms and expiry agree with the issuer record, and supports seal and finalization-attestation operations. `signDetached()` and `verifyDetached()` create and validate detached V2 records—used for finalization attestations, pre-issuance subject enrollment proofs, and subject-session proofs—against the exact domain-separated canonical statement bytes, timestamp, expiry, and expected signer/algorithm set. The enrollment helper supplies the fixed `MJKLIC:SUBJECT-ENROLLMENT:V1` domain through `SubjectEnrollmentSigningProvider`.

## Example: issuer and recipient records

The following is the low-level adapter contract, not a replacement for the lifecycle facades. The issuer/recipient services must still validate drafts, subject eligibility, acceptance statements, trust, and state transitions.

```ts
import {
  CborXDeterministicCodec,
  MajikKeyProviderAdapter,
  MajikSignatureV2Adapter,
  MJKLIC_V1_ACCEPTANCE_DOMAIN,
  MJKLIC_V1_LICENSE_PAYLOAD_DOMAIN,
} from "@majikah/majik-license";

const cbor = new CborXDeterministicCodec();
const localKeys = new MajikKeyProviderAdapter({
  resolveKey: (subjectId) => keyVault.resolveUnlockedKey(subjectId),
});

const [issuerBinding] = await localKeys.getSubjectKeyBindings(publisherSubjectId);
const [recipientBinding] = await localKeys.getSubjectKeyBindings(recipientSubjectId);
if (!issuerBinding || !recipientBinding) throw new Error("Required key binding is missing");

const issuerCrypto = new MajikSignatureV2Adapter({ signingKey: issuerKey, cbor });
const requiredAlgorithms = issuerCrypto.resolveAlgorithms({}).algorithmIds;
const signerAllowlist = [
  { signerId: issuerBinding.fingerprint, keys: issuerBinding.keys },
  { signerId: recipientBinding.fingerprint, keys: recipientBinding.keys },
];

const envelope = await issuerCrypto.sign({
  payload: canonicalLicensePayloadBytes,
  domain: MJKLIC_V1_LICENSE_PAYLOAD_DOMAIN,
  requiredAlgorithms,
  signerAllowlist,
  validUntil: licenseExpiresAt,
});

const recipientCrypto = new MajikSignatureV2Adapter({ signingKey: recipientKey, cbor });
const responseEnvelope = await recipientCrypto.appendSignature(envelope, {
  payload: canonicalAcceptanceStatementBytes,
  domain: MJKLIC_V1_ACCEPTANCE_DOMAIN,
  requiredAlgorithms,
  signerAllowlist,
  timestamp: acceptedAt,
  validUntil: licenseExpiresAt,
});
```

Build signer descriptors from the exact algorithm set selected for the license. The payload and acceptance statement must be the versioned MJKLIC canonical bytes, not arbitrary JSON strings. Both records use the same configured `validUntil` as the license expiry; omit it when the license has no expiry.

## Verification and trust boundaries

A verification-only instance must receive the expected public signer descriptor from independent trust configuration:

```ts
const verifier = new MajikSignatureV2Adapter({ cbor });
const issuerRecordValid = await verifier.verify({
  envelope: responseEnvelope,
  payload: canonicalLicensePayloadBytes,
  domain: MJKLIC_V1_LICENSE_PAYLOAD_DOMAIN,
  requiredAlgorithms,
  expectedSigner: trustedIssuerSignerDescriptor,
  // Set only when local verifier policy explicitly accepts experimental algorithms.
  allowExperimental: false,
});
```

Verify recipient acceptance separately using its exact canonical statement bytes, the acceptance domain, the recipient descriptor authenticated by the issuer-signed payload, and the expected `acceptedAt` timestamp. One V2 envelope may contain records over different role-specific messages; it is incorrect to verify every record against the license payload.

**This adapter is not a complete trust verifier.** It does not decide whether an issuer is trusted, whether a recipient is eligible, whether the payload is valid, whether `notBefore` has elapsed, whether activation is satisfied, or whether revocation permits use. Embedded public keys do not become trusted merely because they appear in an untrusted document. `verifySeal()` checks hash/seal integrity only; a V2 seal is not a new digital signature, does not prove the sealer's identity by itself, and does not make the file physically immutable. Finalization separately binds the exact sealed-envelope digest and license context in the issuer-signed finalization attestation.

## Security properties and limitations

- No adapter returns private key bytes or recovery material.
- The key provider treats `MajikKeypair.private` as a live account-backed view, passes a short-lived copy to the signature primitive, and wipes that temporary copy in `finally` without mutating the owning account.
- The Majik Key provider checks the resolved fingerprint before local signing.
- Signer allowlists contain complete key descriptors; signer IDs alone are insufficient.
- The issuer's first V2 signature commits to the exact algorithm set; a recipient cannot satisfy a hybrid requirement with a subset.
- Sealed envelopes reject later signature appends.
- Verification uses externally expected public keys and fails closed on descriptor mismatch, malformed policy, wrong role/domain, incomplete algorithms, inconsistent expiry, or experimental algorithms not explicitly accepted by verifier policy.
- JavaScript cannot guarantee perfect zeroization; the adapters avoid exporting or persisting secrets and delegate primitive-level key handling to Majik Key and Majik Signature.

## Majik Key dependency and provisioning ownership

`@majikah/majik-key` remains a direct runtime dependency because the first-party `MajikKeyProviderAdapter` and Majik Signature integration use its public account/key APIs. This dependency does not make MajikLicense an account-management SDK.

Applications that need to create, unlock, store, or recover a Majik Key account call Majik Key directly. The host-supplied `RecipientKeyProvisioningProvider` is responsible for generating the key handle and any provider-specific recovery material, then returning the public binding, an enrollment-signing capability for that same handle, and a one-time recovery-material handle. MajikLicense receives only the exact required algorithms and authenticated subject/license identifiers. It does not choose a mnemonic format, recovery-profile identifier, language, entropy size, derivation recipe, local vault passphrase, or storage policy.

The SDK checks that the one-time handle's fingerprint matches the returned public-key binding, prevents additional enumerable handle data, guards `takeRecoveryMaterial()` to one successful attempt, and disposes unrevealed material on failure or explicit caller cleanup. It does not interpret the provider's recovery string. The host must preserve any metadata needed by its key-management library and deliver the material through its own authenticated channel.

## V1 activation receipt verification

An activation receipt is detached from the immutable license document. Its statement is encoded with the V1 deterministic-CBOR profile and signed under the separate `MJKLIC_V1_ACTIVATION_RECEIPT_DOMAIN`. Only the schema-defined `recipientKeyBinding.keys[].publicKey` fields are converted from Base64url text to CBOR byte strings by `encodeActivationReceiptStatementV1()`; the remaining fields and array order are preserved.

A host configures the verifier with independent activation-authority trust and a durable activation-state provider:

```ts
import {
  CborXDeterministicCodec,
  MajikLicenseActivationReceiptVerifierV1,
  MajikSignatureV2Adapter,
  encodeActivationReceiptStatementV1,
} from "@majikah/majik-license";

const cbor = new CborXDeterministicCodec();
const activationReceiptVerifier = new MajikLicenseActivationReceiptVerifierV1({
  cbor,
  signatureAdapter: new MajikSignatureV2Adapter({ cbor }),
  authorityTrustProvider: activationAuthorityTrustStore,
  activationStateProvider: activationStateStore,
});
```

The trust provider returns a `TrustedActivationAuthority` containing `authorityId`, `keyId`, `signerId`, and the public key descriptors for the signed algorithm set. It may restrict a key to `allowedIssuerIds`. Active keys are accepted for signatures created while the key was valid. Retired keys are accepted only when `retiredAt` is present and the receipt's `activatedAt` precedes retirement. Revoked or malformed keys fail closed. Trust entries and public keys must be provisioned independently; the receipt cannot establish its own authority trust.

The verifier checks the exact finalized `.mjklic` digest, issuer, subject, recipient binding, activation timestamp, optional receipt expiry, authority key validity, exact signature algorithm set, detached V2 signature, and domain. If the selected issuer-signed subject has one or more key bindings, the receipt must repeat an eligible binding exactly; a mismatch never falls back to first-time enrollment. If the subject has zero issuer-signed key bindings, the SDK supports activation-time first-key enrollment under PR #48. The activation host must authenticate the subject and verify the transient proof against its persisted first-time challenge before signing the existing receipt shape. The proof is not embedded in the receipt or license.

When a receipt is device-bound, pass `deviceKeyFingerprint` through `VerificationOptions` from the trusted local device-key provider. The verifier never takes that fingerprint from the receipt as its own expectation.

The verifier supports directly trusted authorities, optionally scoped to issuer IDs. After signature verification it requires `ActivationStateProvider.consumeChallenge()` to confirm an unused challenge and atomically commit the reserved seat. A second verification of the exact same still-active activation is idempotent; a changed receipt or reused challenge is rejected. The provider must use durable shared storage, unique constraints for challenge/activation IDs, and a transaction or equivalent atomic compare-and-swap for challenge consumption and seat allocation. A process-local implementation is not safe across workers or restarts.

`issueChallenge()` creates the server-side challenge and reserves a seat under the provider's configured policy. It returns the opaque `challengeId`, validity window, and optional `seatReference` / `activationScope` for the authority-signed receipt. Seat limits are resolved from trusted publisher/service configuration, never from untrusted receipt fields. Pending reservations expire when their challenge expires; an active seat remains allocated until its receipt/license expiry or an authenticated host-side deactivation operation. The V1 signed activation policy remains `none` / `required`; the seat count and seat scope are currently activation-service policy, not new V1 payload fields.

Issuer-delegated authority chains, transfer/reactivation APIs, production revocation/status databases, and bounded offline policy remain future work. See [activation state and seat policy](ACTIVATION_STATE_AND_SEATS.md) for the provider contract and lifecycle.

## Remaining work

The SDK defines `IssuerDescriptor`, `TrustedIssuerKey`, and `IssuerTrustProvider`; the recipient lifecycle service resolves trust independently for each acceptance. The CLI lifecycle handler factory connects issue/accept/collect/finalize to the existing facades and delegates key unlocking and trust-store loading to a trusted host provider module. The dedicated generated-recipient-key issuer orchestration is implemented; the host supplies its `RecipientKeyProvisioningProvider` and authenticated recovery delivery. MajikLicense does not add a concrete account-provisioning workflow or recovery-profile registry. The V1 SDK includes the independent verifier, mandatory state-provider challenge consumption, replay outcomes, seat reservation/commit contracts, and activation-time first-key enrollment. Remaining work includes issuer-delegated activation-authority chains, production account-key binding, production durable activation/revocation providers, transfer/reactivation, authenticated revocation-source distribution, and broader clock/offline policy.
