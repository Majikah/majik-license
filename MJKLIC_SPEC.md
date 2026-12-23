# MJKLIC — MajikLicense Document and Container Specification

**File extension:** `.mjklic`  
**Proposed media type:** `application/vnd.majikah.mjklic` (registration/status to be confirmed)  
**Specification version:** 0.2 (design draft)  
**Proposed current protocol:** MJKLIC V1  
**Proposed payload schema:** 1  
**Proposed container version:** 1  
**Status:** Phase 2 strict JSON/deterministic-CBOR serialization and V1 root/factory/model/container integration are implemented. Phase 3 includes concrete Majik Key/Majik Signature V2 adapters and issuer/recipient-side V1 issuance, acceptance, collection, finalization, and restricted generated-recipient-key orchestration. Phase 4 includes the concrete V1 license verifier, finalization/seal/attestation verification, direct-trust activation-receipt verification, activation-time first-key enrollment, subject-session proof-of-possession verification, freshness-bounded revocation checks, and trusted critical-extension evaluation. Phase 5 includes SDK registered-device session proof contracts, canonical statement/signing helper, verifier challenge preparation and detached-signature enforcement, combined subject/device challenge preparation, and per-operation runtime evidence refresh. Device registration/enrollment, durable registry/replay storage, platform secure storage, attestation validation, and publisher applications remain host/platform responsibilities. MajikLicense keeps key-account lifecycle and recovery-format policy outside the protocol and SDK core. The host supplies any generated-key provider, and provider-defined recovery material remains separate from the signed license; authenticated delivery is a host responsibility. Local validation is required; this specification remains a design draft. The Phase 3 SDK implements pre-issuance subject-key enrollment challenges, detached proof helpers, issuer-side signature verification, challenge-state consumption, and issuer-generated enrollment provenance; production account authentication and durable shared challenge storage remain host responsibilities.

## 1. Purpose and scope

MJKLIC defines a portable, versioned document for software-license grants. The format is designed for use by any software provider. Majikah is not an implicit issuer and no Majikah public key is trusted merely because the SDK is distributed by Majikah.

A license document describes:

- Who issued the grant (issuer).
- Which application/product/service may consume it (audience).
- Which end user(s), account(s), organization(s), or other recipients are subjects.
- What rights and limits are granted (entitlements and constraints).
- When the grant is valid.
- Which signatures and optional recipient acceptances are required.
- Optional account/device binding policy and revocation reference.

The document's authenticity is established by cryptographic proofs over a canonical payload and by verifier-supplied trust policy. Parsing a document is not verification.

## 2. Terminology

- **Issuer:** authority that grants rights and produces the mandatory issuer signature.
- **Subject:** one recipient of the license rights.
- **Audience:** product/application/service identifier for which the grant is intended.
- **Entitlement:** a right, feature, tier, quantity, seat, or capability granted by the issuer.
- **Constraint:** a limit or condition on use, such as time, device count, version, geography, or deployment context.
- **Recipient acceptance:** optional, purpose-specific subject proof that accepts the exact issuer-authorized grant according to the signed policy. It is distinct from enrollment, activation, and ongoing session proof of possession.
- **Trust anchor:** issuer public key or delegation root obtained independently of the untrusted license document.
- **Canonical payload:** deterministic byte representation authenticated by license signatures.

## 3. Document model

The outer document is conceptually:

```typescript
interface MjklicDocumentV1 {
  format: "MJKLIC";
  protocolVersion: 1;
  containerVersion: 1;
  payload: MajikLicensePayloadV1; // schema: MJKLIC-PAYLOAD, schemaVersion: 1
  proofs: LicenseProofBundleV1;
  metadata?: LicenseMetadata; // unsigned, display-only, excluded from authenticated data
}
```

The `payload` contains the immutable licensing claims. `proofs` contain the cryptographic signature envelope and protocol-defined authenticated evidence. MJKLIC V1 uses Majik Signature V2's algorithm-agile multi-signature envelope through the Majik Signature adapter. The version fields are deliberately separate: `protocolVersion` selects MJKLIC V1 processing/security semantics; `payload.schemaVersion` selects the logical payload structure; `containerVersion` selects the outer file framing/encoding; and the embedded Majik Signature protocol/profile version selects the signature-envelope representation and processing rules. V1's normative binary representation is defined in §8; the strict codec, wire mapper, and root/factory/model/container integration are implemented, with full local validation and broader interoperability evidence still required.

### 3.1 Private-key exclusion — mandatory

A `.mjklic` file MUST NOT contain private or secret key material of any kind. This includes issuer or subject private signing keys, private KEM/key-agreement keys, secret seeds, mnemonic/recovery phrases, passphrases, unlocked account exports, symmetric content keys, derived shared secrets, or reusable activation secrets. This prohibition applies to the payload, proof bundle, extension values, metadata, and every serialization form (JSON, CBOR, and binary container).

A file MAY contain public keys, public-key fingerprints, algorithm/key identifiers, issuer signatures, recipient signatures, and other public verification evidence. Public keys are not trusted merely because they are embedded: an issuer signature must authenticate the subject-to-public-key association, and issuer authenticity must still be checked against independently configured issuer trust.

Parsers and serializers MUST use an explicit allowlisted schema, reject unknown or reserved private-key/secret property names at every security-relevant level, and never serialize a Majik Key private-key export. Extension data is public metadata only: an extension MUST NOT carry private keys, seeds, recovery material, passphrases, or reusable secrets. Extensions must use documented, bounded schemas; arbitrary opaque key/account exports are not valid extension values. Because an SDK cannot reliably infer whether arbitrary application-defined text is secret, extension authors and issuers remain responsible for supplying only public data. The SDK should pass a Majik Key handle/provider to cryptographic adapters and request sign/decrypt operations without exporting secret bytes.


### 3.2 Display-only LicenseMetadata

`metadata` is an optional property of the outer document. It is unsigned presentation data and is deliberately outside `LicensePayloadV1` and every authenticated scope. It may describe the software, publisher, application, platform, and application-defined display fields.

When present, `metadata.software`, `metadata.issuer`, and `metadata.application` are required objects with non-empty `name` fields. `metadata.platform` is optional; when present it also requires a non-empty `name`. Other built-in descriptive values are optional. Application-specific custom fields are flattened beside the built-in fields and must be bounded JSON values using safe integer numbers. V1 rejects accessors, inherited/symbol properties, explicit `undefined`, cycles, sparse arrays, prototype-sensitive or secret-bearing names, malformed Unicode, excessive nesting, and oversized metadata. Display URLs must be absolute HTTP(S) URLs without embedded credentials; the SDK never fetches them.

Metadata is independently editable and removable. Changing it MUST NOT change canonical payload bytes or payload digest, issuer signature, envelope seal, finalization attestation, verifier result, or authorization outcome. The SDK exposes immutable `withMetadata(metadata | undefined)` APIs to replace/remove the display data without re-signing. The cryptographically authoritative issuer remains `payload.issuer` and is verified against independent trust configuration; `metadata.issuer.name` is only an unverified display label. Metadata MUST NOT be used for issuer trust, audience matching, entitlement, validity, activation, subject identity, acceptance, enrollment, device proof, revocation, or any other policy decision.

Older strict readers that do not recognize the outer `metadata` field may reject such documents. Readers MUST fail closed rather than silently treating unknown data as authenticated.

### 3.3 Signature envelope and finalization state

The MJKLIC V1 proof bundle MUST carry a Majik Signature V2 multi-signature envelope. The envelope contains one issuer license-signature record and, when recipient acceptance is enabled, one recipient-acceptance record for each accepting subject. These records are purpose-specific: the issuer record signs the canonical license payload, while each recipient record signs a distinct canonical acceptance statement derived from and bound to that payload. MJKLIC MUST NOT treat an arbitrary extra signature over unrelated bytes as recipient acceptance.

The envelope policy MUST be established before the issuer signs. Its signer rule MUST be an explicit allowlist containing the issuer and exactly one designated acceptance signer for each subject eligible to accept. For acceptance mode `none`, the allowlist contains only the issuer. Its algorithm rule MUST be `{ mode: "issuer" }`: the issuer's first signing operation fixes the exact algorithm set required for all subsequent signer records. The envelope may serialize records in canonical signer order; array position is not a role indicator. MJKLIC identifies the issuer and each recipient by the issuer-authenticated signer descriptors and the purpose-specific content each record authenticates.

For `all` and `threshold` acceptance, every subject MUST have exactly one designated acceptance key binding in the issuer-signed payload. The `acceptanceKeyBindingFingerprint` field identifies that binding. The corresponding public-key descriptor MUST provide every algorithm key required by the issuer-selected set. A key binding used for acceptance must have been enrolled and issuer-authenticated; a fingerprint or public key supplied by the recipient after issuance cannot be substituted into the policy.

A license may remain in a pending, unsealed state while acceptance records are collected. A pending license is not finalized and MUST NOT be treated as active. Once its signed acceptance policy is satisfied, the issuer applies the Majik Signature V2 envelope seal and creates a separate issuer-signed finalization attestation over the exact sealed envelope. For acceptance mode `none`, the issuer may finalize immediately after its own license signature. Every finalized MJKLIC V1 document MUST contain a valid envelope seal and a valid issuer-signed finalization attestation.

Conceptual proof-bundle shape:

~~~typescript
interface LicenseProofBundleV1 {
  signatureEnvelope: MajikSignatureEnvelopeV2;
  // Absent while pending; required on every finalized license.
  finalizationAttestation?: FinalizationAttestationV1;
}
~~~

The finalization attestation is stored beside, not inside, the signature envelope it authenticates. The envelope stores the issuer and recipient signature records; the finalization attestation is a separate issuer signature record over the finalization statement.

MJKLIC's `.mjklic` container is its own format, not a native embedded-file format supported by Majik Signature's `sealFile()` helpers. The MJKLIC adapter therefore applies and verifies the V2 envelope-level `withSeal()` / `verifySeal()` contract on the embedded signature envelope before serializing the final container. It then signs a domain-separated finalization statement that binds the exact canonical sealed-envelope digest and relevant license context.

The seal is an integrity commitment over the current signature-envelope state; it is not an additional digital signature or a storage-level write-protection mechanism. Because the seal is an unkeyed hash, MJKLIC MUST add a separate issuer-signed finalization attestation over the canonical digest of the complete sealed envelope and relevant document context. The attestation MUST bind at least the protocol/container/schema versions, license ID, issuer ID, payload digest, sealed-envelope digest (including the seal), seal hash, seal timestamp, `sealedBy`, required algorithm set, and finalization timestamp. It MUST use a MJKLIC-specific domain-separated statement and the same exact issuer-selected algorithm set. The attestation is stored beside, not inside, the envelope it commits to, avoiding recursive hashing. A changed envelope or recomputed seal changes the committed digest and invalidates the attestation. This is cryptographic tamper evidence, not physical write protection. The verifier MUST still independently validate issuer trust, every required signature, envelope policy, acceptance policy, and the finalization attestation. `sealedBy` MUST match the trusted issuer signer.

## 4. Proposed payload schema

The V1 TypeScript model defines the following normalized payload shape. It is the logical data model used by validators and the public API. The wire mapper converts only schema-defined binary fields to CBOR byte strings.

```typescript
interface MajikLicensePayloadV1 {
  schema: "MJKLIC-PAYLOAD";
  schemaVersion: 1;
  licenseId: string;
  issuer: {
    issuerId: string;
    keyId: string;
    signerId: string;
    displayName?: string;
  };
  audience: string[];
  subjects: LicenseSubjectV1[];
  entitlements: EntitlementGrantV1[];
  constraints?: LicenseConstraintV1[];
  validity: { issuedAt: string; notBefore?: string; expiresAt?: string };
  acceptancePolicy: RecipientAcceptancePolicyV1;
  activationPolicy: LicenseActivationPolicyV1;
  subjectProofPolicy?: SubjectProofPolicyV1;
  deviceBindingPolicy?: DeviceBindingPolicyV1;
  revocation?: { revocationId: string; statusUrl?: string };
  relationships?: LicenseRelationshipV1[];
  extensions?: LicenseExtensionV1[];
}

interface LicenseSubjectV1 {
  subjectId: string;
  identity?: { type: string; value: string };
  keyBindings?: Array<{
    fingerprint: string;
    keys: Array<{
      keyId: string;
      algorithmId: string;
      encoding: "base64url";
      publicKey: string;
    }>;
    enrolledAt?: string;
    enrollmentProofId?: string;
  }>;
  acceptanceKeyBindingFingerprint?: string;
  entitlements?: EntitlementGrantV1[];
  metadata?: Record<string, JsonValue>;
}

type EntitlementScopeV1 =
  | { kind: "license" }
  | { kind: "subject"; subjectId: string };

interface EntitlementGrantV1 {
  name: string;
  scope: EntitlementScopeV1;
  value?: JsonValue;
  quantity?: number;
  unit?: string;
}

type LicenseConstraintV1 =
  | { type: "max-devices"; maximum: number; subjectId?: string }
  | { type: "minimum-version"; version: string }
  | { type: "maximum-version"; version: string }
  | { type: "region-allowlist"; regions: string[] }
  | { type: "custom"; namespace: string; value: JsonValue };

type RecipientAcceptancePolicyV1 =
  | { mode: "none" }
  | { mode: "all" }
  | { mode: "threshold"; threshold: number };

type LicenseActivationPolicyV1 =
  | { mode: "none" }
  | { mode: "required" };

type SubjectProofPolicyV1 =
  | { mode: "none" }
  | { mode: "enrollment" }
  | { mode: "session"; maxAgeSeconds: number };

type DeviceBindingPolicyV1 =
  | { mode: "none" }
  | { mode: "registered-key"; required: true; allowedFingerprints?: string[] };

type LicenseRelationshipV1 =
  | { kind: "supersedes"; licenseId: string; reason?: string }
  | { kind: "revokes"; licenseId: string; reason?: string };

interface LicenseExtensionV1 {
  namespace: string;
  critical: boolean;
  value: JsonValue;
}

type JsonPrimitive = string | number | boolean | null;
type JsonValue = JsonPrimitive | JsonValue[] | { [key: string]: JsonValue };
```

The implementation enforces safe-integer-only numeric values in payloads and JSON metadata. Floating-point values are rejected. Public keys use unpadded Base64url in the normalized model; the CBOR wire mapper converts only schema-defined public-key/signature fields to CBOR byte strings. Secret/private key bytes are never valid values.

### 4.1 Issuer

`issuerId` is a stable provider-defined identifier. `keyId` selects an issuer verification key from the verifier's configured trust set. Issuer public keys may be carried as non-authoritative hints, but the verifier must resolve and trust the matching key independently.

### 4.2 Audience

Audience values identify the software product(s) or services that may consume the license. A verifier must check its configured audience. A matching audience does not prove issuer authenticity.

### 4.3 One or many subjects

`subjects` must contain at least one subject and have unique, canonical `subjectId` values. The format supports one subject and multiple subjects without requiring an SDK-specific account system. Identity descriptors are provider-defined and should prefer opaque IDs or public-key fingerprints over unnecessary personal data.

License-scoped entitlements apply to every subject in the license. Subject-scoped entitlements apply only to the subject identified by the grant's scope. A subject's effective entitlement set is the additive union of all license-scoped grants and that subject's own grants. Entitlement grants are atomic values: MJKLIC V1 defines no object merge, last-write-wins, override, intersection, or quantity-combination behavior. An entitlement name MUST be unique within the license-scoped collection and within each subject-scoped collection, and MUST NOT appear in both the license scope and any subject scope. Ambiguous duplicates are rejected during draft validation. A query without a subject context returns only license-scoped grants; a query for a subject returns the license-scoped grants plus that subject's grants.


### 4.4 Recipient acceptance

The issuer signature is mandatory for every issued license. `acceptancePolicy` controls whether additional subject signatures are required:

- `none`: no recipient signature is required; the issuer may finalize immediately.
- `all`: every subject in the payload must provide one valid acceptance proof.
- `threshold`: at least `threshold` distinct subjects from the payload must provide valid acceptance proofs.

For `all` and `threshold`, every subject MUST identify exactly one designated acceptance key binding using `acceptanceKeyBindingFingerprint`. That fingerprint MUST resolve to exactly one key binding in that subject's `keyBindings`. The selected binding MUST contain the complete public-key set for the issuer-selected signature algorithms. The selected acceptance fingerprints MUST be unique across subjects so that one signer cannot satisfy multiple subjects. The threshold MUST be an integer from 1 through the number of subjects. If any required binding is missing, ambiguous, duplicated, or lacks a required algorithm key, draft validation or issuance MUST fail.

Each recipient acceptance proof MUST be a Majik Signature V2 record signing a purpose-specific canonical statement, not merely another signature over the issuer's license-payload bytes. The statement MUST bind at least:

- MJKLIC protocol, payload-schema, and container versions.
- A fixed purpose value of `accept-license` and the `MJKLIC:RECIPIENT-ACCEPTANCE:V1` domain.
- License ID, issuer ID, and issuer key ID.
- The canonical digest of the complete issuer-signed payload.
- The canonical audience list.
- The accepting subject ID and the selected subject key fingerprint.
- The exact issuer-required algorithm set.
- `acceptedAt`, which MUST equal the signature record's timestamp.

The canonical signing input MUST be deterministic and domain-separated, for example:

~~~text
UTF8("MJKLIC:RECIPIENT-ACCEPTANCE:V1\0") || canonicalAcceptanceStatementBytes
~~~

The recipient signs with the private key corresponding to the exact issuer-authorized acceptance binding. The resulting Majik Signature V2 record is appended to the same V2 envelope as the issuer's license-signature record. The MJKLIC verifier reconstructs the acceptance statement from the signed payload and record, then verifies that record against those exact bytes and the expected subject signer. The envelope's signer allowlist and issuer-selected algorithm policy restrict who may append a record and which algorithm set they must use; MJKLIC's purpose-specific validation determines what each record means.

Acceptance proofs MUST bind the license ID, payload digest, subject ID/key binding, audience, issuer context, purpose, and algorithm set. The verifier counts only valid proofs from distinct expected subjects. It MUST NOT count raw envelope signature count, an issuer record, a record with the wrong purpose, a record from an unlisted signer, or multiple records for one subject as acceptance.

Acceptance establishes the subject's cryptographic agreement to the specific issuer-authenticated license grant. It does not create, expand, or authorize entitlements. Subject acceptance is distinct from enrollment proof of possession, activation proof, and ongoing session proof.

### 4.5 Subject key binding and proof of possession

**V1 enrollment protocol clarification:** Every `SubjectKeyBinding` included in a newly issued license MUST be backed by a successful issuance-time proof, regardless of whether `subjectProofPolicy` is `none`, `enrollment`, or `session`. The policy controls ongoing subject proof behavior; it does not turn an unproven public key into an authenticated subject binding. This includes acceptance keys and every additional public binding. A draft with no key bindings has no subject-key enrollment proof to perform.

The SDK exposes `MajikLicenseIssuer.createSubjectEnrollmentChallenge()`, `createSubjectEnrollmentProofV1()`, and the `SubjectEnrollmentStateProvider` / `SubjectEnrollmentSigningProvider` contracts. `MajikLicenseIssuerV1Service.issue()` requires exactly one valid proof per embedded key binding, verifies the detached signature under the dedicated `MJKLIC:SUBJECT-ENROLLMENT:V1\0` domain and the issuer-selected full algorithm set, consumes state only after verification, and writes `enrolledAt` / `enrollmentProofId` itself. The canonical deterministic-CBOR statement binds issuer/key, license ID, exact audience set, subject, fingerprint, complete public-key-set digest, algorithms, 32-byte nonce, challenge ID, and timestamps. Challenge lifetime is at most five minutes. The host must authenticate the account before challenge issuance and supply durable, shared, atomic challenge storage in production; the in-memory test provider is not production replay protection.

The issuer MUST generate `enrolledAt` and `enrollmentProofId` only after it verifies and consumes the corresponding challenge. Caller-supplied values in these metadata fields are not evidence. The challenge and detached proof remain transient and MUST NOT be serialized into the license. The host authenticates the account and maps it to the authoritative subject ID; the signature proves key control, not real-world identity or acceptance of the license terms.


Subject key binding answers a different question from issuer authorization and recipient acceptance:

- The issuer signature proves that an authorized issuer granted the license and authenticated the subject/key-binding claims.
- **Enrollment proof of possession** establishes that the enrolling client could use the private signing key corresponding to the submitted public key before the issuer binds it into the payload.
- **Activation proof of possession** is a fresh challenge response required only when `activationPolicy.mode === "required"`; the trusted activation authority records the accepted public binding in a detached activation receipt.
- **Session proof of possession** is a separate, repeatable challenge response controlled by `subjectProofPolicy.mode === "session"` and its `maxAgeSeconds` freshness window.
- **Device proof of possession** is a separate challenge response from a device-specific key registered to the selected subject. It is governed by `deviceBindingPolicy.mode === "registered-key"`; neither a subject key, subject-session proof, activation receipt, nor device fingerprint alone may satisfy it.
- **Recipient acceptance** establishes agreement/acceptance when that separate `acceptancePolicy` is enabled; it is not a key-enrollment, activation, or session proof.

When a publisher binds a Majik Key to a subject, the issuer MUST verify an enrollment proof before issuing a license containing that binding. The issuer (or its trusted enrollment service) MUST first authenticate the account/subject using the publisher's identity system. It then issues a fresh, cryptographically random, single-use challenge scoped to the subject/account, requested key fingerprint and key IDs, license audience, proof purpose, challenge ID, and expiry. The unlocked Majik Key signs the canonical, domain-separated challenge using the required signing-key profile. The issuer verifies every required signature component against the proposed public keys and checks the claimed Majik Key fingerprint/key-set relationship through the Majik Key adapter. Only then may it sign the subject/key association into the license payload.

A challenge should commit to at least:

- MJKLIC protocol identifier and protocol version.
- The dedicated purpose string `MJKLIC:SUBJECT-ENROLLMENT:V1\0`.
- A fresh challenge ID and at least 32 bytes of cryptographically random nonce material.
- Subject/account ID, audience, and license ID when one has already been allocated.
- The public-key/key-set fingerprint and the required algorithm/key IDs.
- Issued-at and short expiry times; online verifiers also keep one-time consumption state.

When `activationPolicy.mode === "required"`, activation MUST include a fresh, purpose- and license-bound proof of possession from the recipient key being bound to that subject. The activation authority verifies the proof against an existing issuer-authenticated subject key binding or performs authenticated first-time key enrollment only when the selected issuer-signed subject has zero key bindings and publisher policy permits it. First-time challenges bind the activation authority/key, exact finalized-license digest, license ID, issuer, subject, candidate fingerprint, canonical complete-key-set digest, exact recipient proof algorithm set, mode, and a 32-byte nonce. The client signs a reconstructed statement under `MJKLIC:ACTIVATION-ENROLLMENT:V1\0`; the activation host MUST verify the detached proof and authenticate the same subject before signing the existing `ActivationReceiptV1` statement. The trusted authority receipt attests the resulting complete public binding; the transient proof and nonce are not embedded in the receipt or license document. The SDK derives first-time mode only from an issuer-signed subject with zero bindings, rejects first-time provenance fields and policy bypasses, and passes the mode/key-set digest/recipient algorithms to atomic state consumption. Online services MUST reject expired, mismatched, or previously consumed challenge IDs.

For `subjectProofPolicy.mode === "session"`, the verifier MUST require a fresh detached subject-session proof for the selected subject and one requested audience. The proof statement MUST bind the exact finalized-license digest, canonical payload digest, issuer/key, subject, audience, issuer-authenticated key fingerprint, complete issuer-required algorithm set, challenge ID, 32-byte nonce, challenge issue/expiry times, and proof timestamp. The signature input is `UTF8("MJKLIC:SUBJECT-SESSION:V1\0") || coreDeterministicCBOR(statement)`. The signature record timestamp MUST equal `provedAt`, and its `validUntil` MUST equal the challenge expiry.

The SDK exposes `MajikLicenseVerifier.createSubjectSessionChallenge()` and a `SubjectSessionProofStateProvider` contract. Challenge preparation MUST pass every non-session verification gate first; it is not a verification or authorization result. The verifier verifies every required algorithm component against the unique issuer-signed subject binding before consuming the challenge. State providers MUST atomically consume challenges, reject mismatched/replayed proofs, and allow an idempotent repeat only for the exact same proof digest and context while still fresh. Challenge and proof age are bounded by the signed `maxAgeSeconds`, which V1 caps at 24 hours. Publishers supply durable, shared replay-state storage; an in-memory test provider is not production replay protection.

For a multi-subject license, each subject has an independent key binding and proof result; a verifier MUST NOT satisfy one subject's requirement with another subject's signature.

A successful proof establishes control of the corresponding private signing key at the time of proof. It does NOT, by itself, prove a person's legal identity, exclusive ownership, account entitlement, or freedom from key-sharing/relay. The issuer's account-authentication and enrollment process supplies the identity association; the challenge proves key control.

MJKLIC V1 MUST embed the complete public-key byte set for every subject key binding in the issuer-signed payload. A key binding with missing public-key bytes or a partial algorithm set is invalid; a trusted resolver MUST NOT be used as a substitute for omitted public bytes. The public descriptors and their fingerprint are issuer-authenticated together. At signing time the application MAY use a local key-handle/provider or a trusted key resolver to locate the corresponding private signing capability, and MAY cross-check it against the embedded fingerprint, but this external capability does not replace the public material in the document. Public key bytes are not secret and do not establish trust by themselves.

Whenever `subjectProofPolicy.mode` is `enrollment` or `session`, every subject MUST contain exactly one embedded public-key binding. That binding contains the complete hybrid/classical public-key set used for the proof; multiple independent bindings are ambiguous in V1 and MUST be rejected. `none` permits zero or more subject key bindings. The special issuer-generated recipient-key issuance API is restricted to `subjectProofPolicy` omitted or `none`; it cannot imply a prior enrollment/session proof. A required activation challenge may later prove possession of that generated key and record its binding in the detached activation receipt. Acceptance-enabled licenses have the additional, stricter designated acceptance-key requirements in §4.4. When activation is required and a key is first enrolled during activation, the activation receipt may bind that activation-time public-key fingerprint without modifying the finalized license.

**Majik Envelope is not required for the default proof.** A Majik Signature challenge-response is the simplest proof that the subject can access the required signing key. A separate MJKMSG encrypted challenge MAY be added by a future policy if a publisher specifically needs proof that the subject can also access ML-KEM/X25519 decryption private keys. Encrypting a nonce alone does not prove decryption to the issuer; the recipient must return a fresh authenticated response bound to that challenge, and the verifier must enforce single-use/expiry. Such a feature should remain optional and should not make MJKLIC depend on Majik Envelope by default.

### 4.6 Activation requirement and activation receipt

MJKLIC V1 MUST include an explicit, issuer-signed activationPolicy in the payload. Its initial modes are none and required. The issuer MUST choose one explicitly; omission is invalid. None means no activation receipt is required. Required means a finalized license MUST NOT grant usable entitlements until a separate valid activation receipt has been verified for the current subject.

Activation policy is independent of recipient acceptance, subject key binding, session proof, and device binding. In particular, acceptancePolicy: { mode: "none" } permits issuer-only finalization without recipient co-signature, but it does not override activationPolicy: { mode: "required" }. Conversely, disabling activation does not disable a separately configured session proof or device requirement.

An activation receipt MUST be a separate issuer- or delegated-activation-authority-signed artifact. It MUST bind the exact finalized license digest, license ID, issuer, subject, activation authority, the full public SubjectKeyBinding attested during activation, its key fingerprint, exact required signature-algorithm set, unique activation/challenge IDs, and activation time; it MAY additionally bind a device key, explicit receipt expiry, seat reference, and activation scope. If the license already embeds one or more subject bindings, the receipt binding MUST exactly match an eligible issuer-signed binding; a mismatch MUST NOT fall back to first-time enrollment. If the selected subject has zero issuer-signed key bindings, the activation authority MAY perform authenticated first-time enrollment only after authenticating the account-to-subject mapping and verifying a fresh recipient proof over the complete proposed public-key set. The authority then signs the existing receipt shape, which binds the complete public-key binding and fingerprint to the exact license and subject; the transient proof is not stored in the receipt. First-time enrollment MUST NOT be used when an existing binding is present, and MUST NOT satisfy recipient-acceptance or subject-session policies that require a pre-enrolled key. The V1 SDK supports this flow through its activation receipt verification and first-key enrollment contracts. See the [activation and key provisioning guide](docs/ACTIVATION_AND_KEY_PROVISIONING.md) and the [issuance lifecycle](docs/ISSUANCE_LIFECYCLE.md). The activation receipt's existing signed shape is unchanged: the activation authority verifies the transient first-key proof before it signs the full key binding, subject, and exact license digest. The verifier MUST resolve the receipt signer from independent trust or an issuer-authorized delegation. The receipt MUST NOT mutate the finalized license or be inserted into the .mjklic proof bundle.

The normalized V1 detached receipt data model is:

~~~typescript
interface ActivationReceiptV1 {
  format: "MJKLIC-ACTIVATION-RECEIPT";
  version: 1;
  statement: {
    protocolVersion: 1;
    payloadSchemaVersion: 1;
    containerVersion: 1;
    purpose: "activate-license";
    licenseId: string;
    finalizedLicenseDigest: LicenseDigest;
    issuerId: string;
    activationAuthority: { authorityId: string; keyId: string };
    subjectId: string;
    recipientKeyBinding: SubjectKeyBinding;
    recipientKeyFingerprint: string;
    requiredAlgorithms: readonly AlgorithmId[];
    deviceKeyFingerprint?: string;
    activationId: string;
    challengeId: string;
    activatedAt: string;
    expiresAt?: string;
    seatReference?: string;
    activationScope?: string;
  };
  authoritySignature: JsonObject;
}
~~~

The V1 implementation provides canonical deterministic-CBOR statement encoding and domain separation, exact Majik Signature V2 detached-record verification, independent directly trusted activation-authority resolution, exact license/issuer/subject/key binding, and first-time enrollment when the issuer-signed subject has zero key bindings. The activation host must authenticate the subject and verify the transient first-key proof before signing the unchanged receipt statement. The verifier consumes one-time activation challenges through `ActivationStateProvider`; durable shared storage and atomic seat policy remain host responsibilities. Issuer-delegated authorities, transfer/reactivation, and offline leases remain deferred.

A required activation MUST be verified before the runtime grants entitlements. A locally toggled status, an unsigned receipt, or a recipient self-signature without issuer-authorized activation is not sufficient. When activation mode is none and the issuer also configures no subject/session/device proof, the license has bearer semantics: possession of a copy may be sufficient for use. A public-key descriptor alone does not prevent copying or transfer. Online activation authorities MUST enforce replay, seat, device-count, transfer, and reactivation rules with server-side state. Offline activation can use a pre-issued signed artifact, but cannot promise global one-time use or current seat/revocation status without trusted online state.

Key provisioning and recovery-secret custody are separately specified in [docs/ACTIVATION_AND_KEY_PROVISIONING.md](docs/ACTIVATION_AND_KEY_PROVISIONING.md). Recovery format, profile identifiers, mnemonic language, entropy, and derivation metadata are owned by the host/provider and matching key-management library; they are not MajikLicense protocol claims. No mnemonic, seed, private key, or recovery secret is part of the .mjklic document.

## 5. Canonical signed payload

All security-relevant claims must be inside the canonical payload or authenticated by a separately specified proof. The canonical payload must include at least:

- Protocol/schema identifier and version.
- License ID.
- Issuer ID and issuer key ID.
- Audience list.
- Complete subject list and subject-key bindings.
- Entitlements and constraints.
- Validity interval.
- Recipient acceptance policy.
- Activation policy (none or required).
- Device-binding policy.
- Revocation identifier/reference where present.
- Any critical extension fields.

The canonical payload is only `LicensePayloadV1`; outer-document `metadata` MUST NOT be included in the payload map or signing input. Adding, replacing, or removing metadata leaves the canonical payload bytes and digest unchanged.

The signing input must be domain-separated, for example:

```text
UTF8("MJKLIC:LICENSE-PAYLOAD:V1\0") || canonicalPayloadBytes
```

The exact prefix and encoding must be fixed in the final spec and test vectors. Majik Signature should perform the cryptographic signing and verification; MJKLIC must not reimplement signature primitives.

The preferred canonical representation is deterministic CBOR for the normalized payload. Both JSON and CBOR input paths must normalize into the same payload and produce exactly the same canonical bytes. JSON whitespace and object-property order must not affect verification. The canonical signing input is version-specific and includes a MJKLIC protocol V1 domain separator; a future protocol generation may not silently reuse V1 signing semantics.

## 6. Signature and trust model

### 6.1 Mandatory issuer proof

Every issued license must contain a valid issuer signature over the canonical payload. The verifier must:

1. Resolve the issuer using trusted configuration or a verified delegation chain.
2. Confirm that the payload issuer ID and key ID match the trusted descriptor.
3. Enforce the configured algorithm policy.
4. Verify the signature over the exact canonical payload bytes.

A key included in the document cannot establish its own trust.

A proof bundle MAY carry the public-key material needed to perform the signature mathematics, making the signature evidence self-contained in the same practical sense as an MJKSIG envelope. This means a verifier can recompute the cryptographic result from the file; it does not mean the file can establish the signer's identity or authority by itself. The issuer must still match independently configured trust. For a subject key binding, the issuer signature authenticates the association between the subject and the public-key set only after the issuer has validated enrollment proof of possession.


### 6.2 Issuer authorization, recipient acceptance, and signer policy

MJKLIC V1 MUST store the mandatory issuer license-signature record and all recipient-acceptance records in one Majik Signature V2 multi-signature envelope. The envelope is a collection of authenticated signature records; each record is verified against its own MJKLIC-defined signing input:

- The issuer record signs the canonical license payload using the `MJKLIC:LICENSE-PAYLOAD:V1` domain.
- Each recipient record signs the canonical recipient-acceptance statement using the `MJKLIC:RECIPIENT-ACCEPTANCE:V1` domain.

The recipient statement commits to the exact canonical payload digest, so a recipient cannot accept a different payload, audience, issuer, license ID, or acceptance policy. The two proof purposes MUST NOT share an ambiguous or interchangeable domain.

Before the issuer's first signing operation, the V2 envelope policy MUST be established using `signers: { mode: "allowlist", allowedSigners: [...] }` and `algorithms: { mode: "issuer" }`. The allowlist MUST contain the issuer and only the designated acceptance signer descriptor for each subject eligible to accept. For `acceptancePolicy.mode === "none"`, it contains only the issuer. The issuer's first signing operation fixes the exact required algorithm set and carries the V2 envelope-policy commitment in its issuer signature record. Recipient records MUST NOT carry the issuer-only `policyHash` field; they MUST use exactly the issuer-selected algorithm set, with every algorithm-specific component present and valid. A signer missing any required keypair MUST fail without fallback or algorithm reduction.

The issuer must be identified by the envelope policy's issuer signer ID and the issuer-authorized public-key descriptor, not by serialized signature-array position. Majik Signature V2 may use canonical signer ordering when serializing the envelope; order is not a substitute for signer identity or proof purpose.

MJKLIC MUST verify the issuer record against the canonical payload bytes and independently trusted issuer keys. It MUST verify each recipient record against the deterministic acceptance statement reconstructed for that record's expected subject. It MUST also validate envelope-policy integrity, exact signer allowlisting, exact algorithm sets, one designated acceptance signer per subject, uniqueness, and the signed acceptance threshold. Envelope parsing and signature-count inspection alone are never verification.

An envelope containing recipient records is still pending until the issuer verifies that the signed acceptance policy is satisfied and performs finalization. A finalized license MUST NOT permit additional signer records after sealing.

### 6.3 Algorithm agility and issuer-controlled requirements

MajikLicense MUST support every signature-purpose algorithm that the installed Majik Signature release exposes through its registered signature-handler registry and permits through its resolver. The SDK MUST obtain this capability dynamically from Majik Signature; it MUST NOT maintain a second hard-coded algorithm catalogue. Non-signature-purpose algorithms (hashes, KEMs, key agreement, encryption, and similar identifiers) MUST NOT be accepted as signature algorithms. Algorithms marked experimental by the dependency require explicit issuer opt-in and MUST NOT be selected by the default profile.

The default profile is Majik Signature's **Hybrid Standard** profile, Ed25519 plus ML-DSA-87 (the dependency's `DEFAULT_SIGNATURE_ALGORITHMS` / `SIGNATURE_PROFILE_HYBRID_STANDARD_ALGORITHMS`). Unless the issuer explicitly supplies a different non-empty algorithm set, the issuer MUST sign with this profile.

The issuer MAY select any supported combination of one or more registered signature algorithms that are available in the issuer's Majik Key and accepted by the installed Majik Signature registry. The issuer's selected set is authoritative for that license. MJKLIC V1 MUST configure the Majik Signature V2 envelope policy with `algorithms: { mode: "issuer" }`. The issuer's first signature selects the exact algorithm set; the V2 policy commitment binds that set, and all subsequent signer records MUST use exactly the same set. Every listed algorithm is required (logical AND): each algorithm-specific signature must be present and valid. A subset, fallback, OR interpretation, silent substitution, or downgrade is forbidden.

Algorithm profile names are descriptive presets only. The canonical sorted algorithm IDs recorded in the issuer signature and authenticated by the envelope policy are authoritative. If an issuer or recipient Majik Key lacks any required keypair, signing/acceptance MUST fail; the SDK MUST NOT silently reduce the policy to the algorithms available on that key. The verifier MUST compare every required signer record's exact algorithm set to the issuer-selected set and MUST verify every component.

### 6.4 Signature expiration

MJKLIC V1 MUST use Majik Signature V2's signed `validUntil` field for signature expiration. The single source of truth is the MJKLIC payload's optional `validity.expiresAt`: when present, the issuer and every required signer record MUST carry the same canonical timestamp as `validUntil`; when absent, `validUntil` MUST be omitted from every record. An unset expiration therefore means no signature expiration, not an implicit default lifetime.

Majik Signature V2 includes `validUntil` in the canonical signature payload and its verification operation rejects the record after that time. MJKLIC MUST pass the verifier's trusted/current time through the Majik Signature verification options. A mismatch between payload `expiresAt` and any required signature's `validUntil` MUST fail closed. MJKLIC still independently enforces `notBefore`, validity interval consistency, and any other license time policy. Signature expiration does not replace issuer trust, revocation, trusted-time, or offline-lease policy.

### 6.5 Mandatory finalization seal and issuer attestation

Every finalized `.mjklic` document MUST contain a valid Majik Signature V2 envelope seal. The issuer applies the seal only after all required issuer and recipient signatures are present and the signed acceptance policy is satisfied. The V2 seal's `sealedBy` fingerprint MUST equal the trusted issuer signer ID, and the issuer MUST be a signer in the envelope. For an issuer-controlled algorithm policy, only the policy issuer is permitted to seal under the V2 envelope rules.

The MJKLIC adapter MUST use the V2 envelope-level `withSeal()` / `verifySeal()` operations for the `.mjklic` proof envelope. The container is a custom MJKLIC format; implementations MUST NOT assume the generic `MajikSignature.sealFile()` embedded-file helper understands it.

The V2 seal is a hash-based integrity commitment. It is not a new digital signature, does not physically prevent a file from being overwritten, and does not independently authenticate `sealedBy`. To prevent an attacker from changing seal metadata or recomputing a replacement unkeyed seal, every finalized proof bundle MUST also contain a separate issuer-signed finalization attestation over the exact sealed envelope and license context.

Conceptual statement and attestation types:

```typescript
interface MajikLicenseFinalizationStatementV1 {
  protocolVersion: 1;
  payloadSchemaVersion: 1;
  containerVersion: 1;
  licenseId: string;
  issuerId: string;
  payloadDigest: MajikHashJSON;
  sealedEnvelopeDigest: MajikHashJSON; // canonical V2 envelope, including its seal
  sealHash: MajikHashJSON;
  sealTimestamp: string;
  sealedBy: string;
  requiredAlgorithms: string[]; // exact issuer-selected set
  finalizedAt: string;
}

interface FinalizationAttestationV1 {
  statement: MajikLicenseFinalizationStatementV1;
  issuerSignature: MajikSignatureRecordV2; // Majik Signature V2 record, exact required algorithms
}
```

The finalization statement MUST be deterministically encoded and signed with a dedicated domain separator (for example, `MJKLIC:FINALIZATION:V1`). The issuer signature MUST use the exact same required algorithm set and `validUntil` as the issuer's license signature. The attestation MUST be stored beside, not inside, the envelope digest it authenticates, avoiding recursive hashing.

The statement MUST bind at least the protocol/schema/container versions, license ID, issuer ID, canonical payload digest, canonical sealed-envelope digest (including the seal), seal hash, seal timestamp, `sealedBy`, exact required algorithm set, and finalization timestamp. The verifier MUST recompute the payload and sealed-envelope digests, compare every statement field to the parsed document, and verify the attestation against independently trusted issuer keys. A changed envelope or recomputed seal therefore changes the committed digest and invalidates the attestation.

Verification MUST require that a seal is present and `verifySeal()` succeeds, then validate the issuer-signed finalization attestation, and independently verify issuer trust, every required signature, the envelope signer/algorithm policy, recipient acceptance, expiry, and all signed payload claims. A valid seal or `isSealed` value alone is never sufficient.

A finalized license is immutable at the protocol/API level: the V2 envelope refuses further signature appends, and the issuer-signed finalization attestation authenticates the exact sealed-envelope state. These controls provide cryptographic tamper evidence, not physical write protection; no file format can prevent a hostile party from overwriting bytes. Any amendment MUST be issued as a new license with a new license ID and an explicit replacement/supersession or revocation relationship, never by modifying a finalized license.

An unsealed document remains pending and MUST NOT be treated as an active or finalized license.

### 6.6 Key rotation and delegation

Issuer key IDs must support rotation. Trust configuration may accept multiple active keys, time-bounded keys, or a signed delegation chain rooted in a separately trusted authority. Root and delegated-key lifecycle requirements remain an open design item for the first stable release.

### 6.7 Subject proof signatures

Subject proof signatures use the Majik Signature adapter with an explicitly required, algorithm-aware signer descriptor. The exact signature profile and all required algorithm IDs are part of verifier policy and the challenge context. Every selected algorithm component must verify; a partial proof is invalid. A subject public key embedded in the license is usable for this check only after the license's issuer signature and issuer trust have been verified.

## 7. JSON representation

JSON is a secondary human-inspectable interchange representation. It is **not** the normative `.mjklic` binary format and is never embedded as JSON text inside a license file.

It must:

- Include explicit `format`, `protocolVersion`, `containerVersion`, `payload.schema`, and `payload.schemaVersion` markers.
- Preserve optional outer-document `metadata` as display-only JSON; never promote it into the payload or proof bundle.
- Use strict field types and canonical unpadded Base64url for binary values in JSON-facing normalized representations.
- Reject duplicate object keys before normalization.
- Reject accessors, inherited security-relevant properties, sparse/custom arrays, symbol keys, non-finite values, and unexpected live JavaScript object shapes.
- Reject unsupported critical fields and invalid field combinations.
- Normalize to the same typed document and canonical signed payload bytes as CBOR.

Pretty-printing, whitespace, and JSON object property order are not signed. The canonical payload representation selected by the protocol handler is signed, not raw JSON text. The concrete strict JSON codec now rejects duplicate keys before object construction and rejects prototype-sensitive keys; root/factory/model/container integration and focused JSON/CBOR cross-representation tests are implemented; full local test execution remains required.

## 8. CBOR and `.mjklic` representation

### 8.1 Normative binary representation

MJKLIC V1 uses **RFC 8949 core deterministic CBOR** as its normative binary representation. A `.mjklic` file is exactly one top-level CBOR data item representing the `MjklicDocumentV1` map:

```typescript
interface MjklicDocumentV1 {
  format: "MJKLIC";
  protocolVersion: 1;
  containerVersion: 1;
  payload: MajikLicensePayloadV1;
  proofs: LicenseProofBundleV1;
  metadata?: LicenseMetadata; // optional, unsigned display-only metadata
}
```

V1 does not add a ZIP wrapper, JSON-text wrapper, external magic prefix, compression layer, or additional framing bytes. The top-level `format`, `protocolVersion`, and `containerVersion` fields identify the document model. V1 implementations MUST NOT infer or auto-detect alternate wrappers.

### 8.2 Deterministic encoding profile

The encoding MUST follow RFC 8949 Section 4.2.1 core deterministic encoding requirements:

- Preferred serialization MUST be used.
- Indefinite-length byte strings, text strings, arrays, and maps MUST NOT appear.
- Every map MUST use bytewise lexicographic ordering of each key's deterministic CBOR encoding.
- MJKLIC map keys are text strings only. Duplicate map keys MUST be rejected.
- CBOR tags are not used by MJKLIC V1 and MUST be rejected.
- The document MUST contain exactly one complete CBOR data item. Trailing bytes or concatenated data items MUST be rejected.
- The MJKLIC claim model uses finite safe integers for numeric claims and metadata; floating-point values are not permitted in V1.
- Byte strings are permitted only for protocol fields explicitly defined as public binary material, such as public-key and signature bytes in the Majik Signature V2 wire mapping. They MUST NOT contain secret/private key material.

This profile selects RFC 8949 **core deterministic** ordering, not the older length-first ordering. The concrete encoder/decoder implementation is not itself normative; it must prove conformance to this profile.

Normative reference: [RFC 8949, Sections 4.2.1 and 5.6](https://www.rfc-editor.org/rfc/rfc8949.html#section-4.2.1).

### 8.3 Document and signature mapping

The normalized TypeScript model uses canonical unpadded Base64url strings for public-key and signature bytes when exposed through JSON-oriented APIs. The Phase 2 CBOR wire mapper converts only schema-defined binary fields to CBOR byte strings and restores canonical normalized values when decoding. It MUST NOT recursively convert arbitrary application metadata strings to byte strings.

The V1 implementation delegates Majik Signature V2 envelope, signature-record, and hash byte-field mapping to the versioned Majik Signature V2 types. The MJKLIC output remains ordinary untagged deterministic CBOR maps; the adapter's temporary dependency-native CBOR representation is internal only. The mapping MUST preserve signer roles, algorithm policy, signature components, expiry, seal, and finalization-attestation semantics. No field may be dropped or inferred from array position. The V1 wire mapper is integrated across root/factory/model/container paths and focused serialization vectors are included; broader interoperability testing remains required.

### 8.4 Parsing and version dispatch

`parseCBOR(bytes)` parses the normative CBOR document. `parse(bytes, { format: "mjklic" })` reads the same V1 byte sequence and applies the container-version dispatcher. `parse(bytes, { format: "cbor" })` is an explicit alias for the same V1 CBOR representation. `toCBOR()` and `toBytes()` return identical bytes for MJKLIC V1.

All decoders MUST enforce input-size/depth/count limits before expensive cryptographic work. Unknown protocol, payload-schema, or container versions fail closed. A selected-version parser failure is final; it MUST NOT retry under another protocol or container version.

The package uses `cbor-x` behind `CborXDeterministicCodec`. Its defaults alone are not normative: a strict RFC 8949 preflight scanner runs before decode and validates duplicate-map-key rejection, deterministic map ordering, UTF-8, preferred encodings, forbidden tags/indefinite forms, and trailing-data rejection. Independent RFC 8949 vectors and end-to-end `.mjklic` integration remain to be completed.

## 9. Factory, parsing, and serialization contract

The public model distinguishes an unsigned issuance draft from an issued license document. A MajikLicenseDraft contains validated claims but is not signed or authorized. MajikLicenseIssuer.issue(draft) returns a MajikLicense carrying the issuer proof. A parsed MajikLicense is not considered authentic or active until a configured verifier completes verification.

Proposed API direction:

    const draft = MajikLicenseFactory.createDraft(input);
    const license = await issuer.issue(draft);

    // Object form, JSON text, CBOR bytes, and full .mjklic container:
    const jsonObject = license.toJSON();
    const jsonText = license.stringifyJSON();
    const cborBytes = license.toCBOR();
    const mjklicBytes = license.toBytes();

    const fromObject = MajikLicenseFactory.fromJSON(jsonObject);
    const fromText = MajikLicenseFactory.parseJSON(jsonText);
    const fromCbor = MajikLicenseFactory.parseCBOR(cborBytes);
    const fromContainer = MajikLicenseFactory.parse(mjklicBytes, {
      format: "mjklic",
    });

Method semantics:

- createDraft(input) validates issuance claims but does not create a signed license.
- fromJSON(input) accepts an already-decoded JSON-compatible object; parseJSON(text) accepts JSON text.
- parseCBOR(bytes) accepts a deterministic CBOR document representation.
- parse(bytes, { format }) parses binary input using an explicit "cbor" or "mjklic" format when detection is not unambiguous.
- toJSON() returns a JSON-compatible object; stringifyJSON() returns JSON text.
- toCBOR() and toBytes() emit identical bytes for MJKLIC V1 because V1 is exactly one top-level deterministic CBOR item with no additional framing.

The factory owns the shared validation and codec path. Any convenience entry points added to other classes must delegate to it rather than implementing separate parsers or serializers. Parsing guarantees structural validity only; it must not report a license as authentic or active until verification has completed.

## 10. Verification contract

Verification should produce a structured result with separate outcomes for:

- Container and schema validity.
- Finalization attestation validity and exact sealed-envelope/payload digest matching.
- Protocol and signature-profile version support.
- Issuer trust and issuer signature.
- Exact issuer-selected algorithm set and all required algorithm-specific signatures.
- Mandatory envelope seal presence and seal integrity.
- Recipient acceptance policy and expected signer-role/count rules.
- Signature expiration (including signed `validUntil`) and licence `notBefore` / `expiresAt` policy.
- Audience match.
- Subject/account binding.
- Entitlement and constraint evaluation.
- Time validity.
- Device proof, when required.
- Activation policy and detached activation receipt verification, including state-provider challenge consumption and replay/seat outcomes, when activation is required.
- Revocation evidence and freshness, when configured.
- Critical extension semantics through a trusted host evaluator; unsupported or unevaluated critical extensions fail closed.

Proposed convenience methods:

    const detailed = await verifier.verifyDetailed(input);
    const valid = await verifier.verify(input); // Promise<boolean>
    await verifier.verifyOrThrow(input);         // Promise<void>

Ordinary invalidity should be represented by a result in the detailed API. The Phase 1 result contract separates document verification from activation and entitlement usability:

~~~typescript
interface VerificationResult {
  valid: boolean;
  finalized: boolean;
  activationStatus: "not-required" | "required" | "activated" | "invalid";
  usable: boolean;
}
~~~

A finalized license with activation mode required but no receipt may be cryptographically valid while its activationStatus is required and usable is false. A supplied invalid receipt produces activationStatus invalid and usable false. With activation mode none, activationStatus is not-required. verify() returns the document-validity boolean, not entitlement usability. Runtime entitlement helpers and protect() MUST require usable === true. verifyOrThrow MUST throw a typed MajikLicenseVerificationError when document verification is invalid; activation-pending is a separate authorization/usability outcome, not a malformed or unauthenticated license. Unexpected programmer/runtime errors should not be silently converted into false. The application-side MajikLicenseRuntime should expose the same verification naming and delegate to this verifier rather than duplicating its logic.

## 11. Bounded input and parser hardening

All parsers must enforce the implemented hard ceilings before expensive work:

| Input | Hard ceiling |
|---|---:|
| Complete `.mjklic` / CBOR / JSON UTF-8 document | 16 MiB |
| Canonical payload | 8 MiB |
| Subjects | 1,024 |
| Total V2 signature records, including the mandatory issuer record | 1,024 |
| Entitlement entries per collection | 4,096 |
| Metadata string | 16 KiB UTF-8 |
| Nesting depth | 16 |
| Aggregate JSON/document data nodes | 100,000 |
| Extension namespace entries | 64 |

Application-configured limits may be stricter. They must not silently raise protocol hard ceilings. The current validator enforces these ceilings, including the complete V2 signature-record count before cryptographic verification. Parsers also reject duplicate IDs, duplicate signer proofs, malformed base encodings, trailing CBOR data, invalid dates, impossible intervals, and unsupported required algorithms.

## 12. Validity, revocation, and offline use

`issuedAt`, optional `notBefore`, and optional `expiresAt` are signed claims. They do not by themselves provide trusted time. Offline clients may have manipulated clocks; anti-rollback requires a trusted-time source, short-lived signed authorization leases, server challenges, or explicit risk acceptance.

A `revocationId` is a lookup key, not proof of status. The verifier requires a trusted host `RevocationProvider` and checks the returned `revocationId`, license ID, issuer ID, `checkedAt`, and `expiresAt`. Maximum status age defaults to five minutes and may be configured up to a hard cap of 24 hours. Revoked, unknown, mismatched, stale, future-dated, expired, or unavailable status fails closed. The SDK does not ship the authenticated revocation transport or offline lease; offline behavior must be an explicit host policy, not an implicit assumption that the license is never revoked.

### 12.1 Activation gate

The signed activation policy is evaluated after license finalization and normal cryptographic verification. A finalized, verified license with activation mode required remains inactive until the verifier validates the separate activation receipt and `ActivationStateProvider` confirms one-time challenge consumption or an exact idempotent repeat of the same active activation. The provider contract defines challenge issuance, expiry, replay results, and atomic seat reservation/commit. Seat limits come from trusted activation-service configuration, not receipt fields. The SDK does not ship production shared persistence, issuer delegation, transfer/reactivation, or an offline activation lease. A license with activation mode none requires no receipt and still obeys independent revocation/device/session policy.

See [docs/ACTIVATION_AND_KEY_PROVISIONING.md](docs/ACTIVATION_AND_KEY_PROVISIONING.md) for the receipt trust model and the separate provider-defined recovery-material result.

## 13. Device and account binding

A device-bound license MUST verify fresh proof-of-possession from a device-specific asymmetric key registered to the selected authenticated subject. The current V1 policy is `deviceBindingPolicy: { mode: "registered-key", required: true, allowedFingerprints? }`. If `allowedFingerprints` is present, the registered device fingerprint MUST be an exact member. If omitted, the verifier may accept only an active device resolved by the publisher's independently trusted registry for that subject; it MUST NOT accept arbitrary or unregistered devices.

A fingerprint, device ID, OS attribute, hardware identifier, or metadata field is only a selector or supplementary signal. It is not proof. The verifier MUST resolve the full public-key descriptors, signer identity, exact device-proof algorithm set, and active/retired/revoked status from an independently configured device registry. Registry records MUST be scoped to the authenticated subject. The host registry is responsible for authenticating the relationship between the fingerprint and full signing-key set; the SDK additionally computes a deterministic digest of the complete sorted public-key descriptor set and binds that digest and the registered signer ID into the proof statement and challenge-state context.

For V1 device-session proof, the SDK reconstructs a canonical statement bound to the exact finalized-license digest and canonical payload digest, issuer/key, subject, one requested audience, registry device ID, registered signer ID, deterministic digest of the complete sorted public-key descriptor set, device fingerprint, exact registry-required algorithms, purpose, 32-byte nonce, challenge ID, challenge issue/expiry times, and proof timestamp. The signature input is `UTF8("MJKLIC:DEVICE-SESSION:V1\0") || coreDeterministicCBOR(statement)`. The detached signature timestamp MUST equal the proof timestamp and its `validUntil` MUST equal the challenge expiry. Device challenges have a five-minute maximum lifetime; a host may choose a shorter window, and challenge expiry MUST NOT exceed license expiry.

The SDK exports `buildDeviceProofStatementV1()`, `encodeDeviceProofStatementV1()`, and `createDeviceProofV1()`. The signing helper passes the fixed device-session purpose domain and exact registered-device algorithm set to `DeviceProofSigningProvider`; the provider operates through a local/platform key handle and returns a detached Majik Signature V2 record. Verification receives the ephemeral proof through `VerificationOptions.deviceProof`. `MajikLicenseVerifier.createDeviceProofChallenge()` prepares a device-only challenge after every non-device verification gate passes. `createRequiredProofChallenges()` prepares both purpose-labelled challenges when the license independently requires subject-session and device-session proofs. Neither helper returns a verification result or usable authorization.

The challenge-state provider MUST atomically consume the exact context after signature verification. Exact-proof idempotency is permitted only for the same proof digest and complete context while fresh; any changed proof using the same challenge is replay. Production registry and challenge providers require durable shared storage. An in-memory test double is not production replay protection. A device proof is transient evidence and MUST NOT be appended to or mutate the finalized license.

Subject/account proof and device proof answer different questions. Subject-session proof demonstrates current control of the issuer-authenticated subject key; device proof demonstrates current control of a registered device key. Both are required when both signed policies apply. A subject's account-key binding can use a Majik Key fingerprint or provider-specific identity descriptor, but the verifier must compare it with independently supplied account context.

Device private keys SHOULD be created and retained in platform-protected, preferably non-exportable storage where available. The SDK must request signing operations rather than private-key bytes. Platform attestation may supplement key proof only when validated against independently configured roots, fresh, and bound to the same challenge/key. Hardware and OS facts such as CPU, motherboard, model, serial number, and self-reported hardware-backed flags are mutable or spoofable and MUST NOT be treated as cryptographic identity.

Activation remains independent. An activation receipt may bind the trusted current device fingerprint, and the activation authority may require device proof before issuing it; a receipt fingerprint does not satisfy ongoing device-session proof. Device registration, revocation/replacement, device-slot concurrency, secure storage, platform attestation, and durable challenge storage remain host/platform responsibilities. Replacing a device excluded by the signed allowlist requires an issuer-issued replacement license with a new license ID and explicit supersession/revocation semantics.

## 14. Extensions and unknown fields

Extensions must be namespaced by provider, bounded, and contain public metadata only. Extensions MUST NOT be used to transport or persist private keys, secret key material, seeds, mnemonics, recovery phrases, passphrases, unlocked account exports, or reusable activation secrets. Unknown non-critical extensions may be ignored only when they do not alter core semantics. A critical extension MUST be evaluated by a trusted host `CriticalExtensionEvaluator` that recognizes the namespace and evaluates the exact signed extension value in verifier-derived license/issuer/subject/time context. Missing evaluators, unsupported namespaces, exceptions, malformed results, and policy denials fail closed. A namespace allowlist alone is insufficient. Core fields must never be reinterpreted by an extension.

## 15. Versioning and compatibility

MJKLIC uses independent version dimensions:

- **MJKLIC protocol version:** defines the licensing protocol's security semantics, domain separation, proof rules, and verification behavior.
- **Payload schema version:** defines the logical claim structure and field encoding for a given protocol generation.
- **Container version:** defines the outer `.mjklic` framing and serialization representation.
- **Majik Signature protocol/profile version:** defines the signature engine's own envelope and algorithm representation; it is a dependency-level version, not an MJKLIC version.

A schema-only change that preserves all protocol semantics may use a new schema version when explicitly specified as compatible. A change to signature meaning, challenge transcripts, issuer/subject proof semantics, canonical signed bytes, trust interpretation, or downgrade rules requires a new MJKLIC protocol version. A new Majik Signature protocol version does not automatically require a new MJKLIC protocol version; the adapter must map it explicitly and maintain the required verification profile.

The root facade dispatches from explicit, validated version declarations and uses one version-specific handler. A selected parser/handler failure is final. Unknown protocol, schema, or container versions MUST fail with typed unsupported-version errors. Implementations MUST NOT retry failed parsing or verification using an older protocol, weaker algorithm set, or alternate schema. There is no silent downgrade or fallback.

Historical signed bytes and their original canonicalization rules must remain reproducible for verification. Migration helpers may translate a representation but must never imply that an old license has been reissued, re-signed, or newly authorized.

## 16. Required conformance vectors

Before the specification is stable, publish vectors for:

- Minimal one-subject license.
- Version dispatch for every supported protocol/schema/container combination, including unknown-version and no-fallback failures.
- License-file scans proving that no private/secret key material or secret-bearing fields are serialized.
- Subject-key enrollment proof, activation receipt, ongoing subject-session proof, and device-session proof, including wrong-key, partial-hybrid-proof, expiry, context mismatch, and replay cases.
- Multi-subject license.
- Recipient acceptance `none`, `all`, and threshold policies.
- Activation policy `none` and `required`, including receipt-required gating and activation-bypass attempts.
- Issuer-generated key provisioning result separation and proof that provider-defined recovery material never enters license bytes.
- Hybrid issuer signature and any supported recipient signature profile.
- JSON and CBOR encodings yielding identical canonical payload bytes.
- Valid and invalid issuer trust cases.
- Payload tampering across every security-relevant field.
- Expired/not-yet-valid license and revocation status cases.
- Unknown schema/algorithm and downgrade attempts.
- Duplicate keys/IDs/signatures and malformed CBOR.
- Every configured parser size/count/depth boundary.

## 17. Open specification decisions

The following questions were reviewed during Phase 0 and assigned to later roadmap gates. Their absence from the Phase 0 checklist does not mean they are resolved; implementation must not assume an answer until the relevant gate approves it.

| Open decision | Roadmap gate | Phase 0 disposition |
|---|---|---|
| Concrete V1 CBOR and strict JSON codec implementations, public-key/V2-proof byte-string mappers, and independent conformance vectors | Phase 2 | The codecs and V1 mapping are integrated across root/factory/model/container paths, with focused RFC 8949 encoding examples and serialization round trips; broader interoperability evidence and local test execution remain open. |
| Dynamic issuer algorithm-resolution registry integration, experimental opt-in enforcement, and dependency capability snapshot/pin | Phase 3 | Phase 1 defines `IssueOptions.signaturePolicy` with optional `algorithms` and `allowExperimental`; registry resolution, experimental-marker enforcement, and dependency pinning are implemented with the cryptographic adapter. |
| Exact MJKLIC dispatch fields and wire representation | Phase 2 | Independent version dimensions and fail-closed behavior are agreed; bytes/layout are deferred. |
| Exact CBOR public-key byte-string mapping and enrollment-attestation cryptographic profile | Phase 2 and Phase 4 | Phase 1 fixes the normalized V1 public-key binding fields: every declared binding embeds complete public-key bytes, and enrollment/session proof modes require exactly one binding per subject. Resolver-only substitution is not permitted. V1 CBOR byte mapping and issuer-side pre-issuance enrollment proof verification are implemented; production account authentication and durable shared challenge state remain host responsibilities. |
| Subject enrollment/session proof challenge canonicalization, runtime verification and any optional ML-KEM/X25519 decryption-key proof | Phase 4 and Phase 5 | The V1 subject-session statement/domain, detached verification, freshness checks, and replay-state contract are implemented. Pre-issuance subject-key enrollment proof and issuer enforcement are implemented. Activation-time first-key enrollment is implemented; authenticated identity and durable shared challenge storage remain host responsibilities. Production device registry/storage and optional KEM proof remain deferred. |
| Mapping of the proof bundle and finalization attestation to Majik Signature V2 JSON/CBOR types | Phase 2 | V1 adapters map the V2 envelope/signature records and finalization hash/signature fields, integrated into the root/factory/model/container lifecycle with focused round-trip vectors; runtime trust and cryptographic verification remain Phase 3/4 work. |
| Issuer key delegation and rotation format | Phase 3 | Independent issuer trust and key identifiers are agreed; delegation format is deferred. |
| Subject entitlement inheritance, overrides, and conflict-resolution rules | Phase 1 | Resolved: license grants apply to all subjects; subject grants apply only to their subject; effective grants are additive; duplicate names across scopes are rejected; no overrides or deep merges. |
| Activation receipt canonical signing input/profile, trusted activation-authority delegation, and strict activation enforcement | Phase 4 and Phase 5 | Canonical V1 receipt bytes, domain separation, direct-trust signature verification, exact license/subject binding, first-time enrollment, and state-provider challenge consumption are implemented. Issuer-delegated authority chains, production database persistence, transfer/reactivation, and bounded offline leases remain deferred. |
| Device registration, device proof, and activation challenge format | Phase 5 | SDK-side V1 registered-device session proof contracts, canonical statement/domain, detached-signature verification, five-minute challenge ceiling, challenge-state interface, combined challenge preparation, and runtime evidence refresh are implemented. Authenticated registration/enrollment, durable registry/replay storage, platform secure storage, attestation verification, and publisher applications remain host/platform work. |
| Revocation status/list format and freshness semantics | Phase 4 | The verifier enforces exact reference/license/issuer binding, a five-minute default maximum age (24-hour cap), and status expiry. Authenticated transport/list format and offline lease remain host/release work. |
| Optional external anchoring of finalization evidence | Phase 8 or deployment-specific | Not required by the core V1 baseline. |
| Stable media type registration and ownership process | Phase 7 | Proposed media type remains provisional. |
| Initial CLI/runtime baseline | Phase 1 | Resolved: package requires Node.js `>=22.12.0`; broader multi-runtime compatibility and dependency support matrix remain a Phase 7 release decision. |

The pending/ready/finalized lifecycle, issuer-only finalization, and post-issuance recipient-response collection are specified in [docs/ISSUANCE_LIFECYCLE.md](docs/ISSUANCE_LIFECYCLE.md). The V1 TypeScript implementation includes issuer signing, pending response collection, independent finalization revalidation, recipient acceptance against independent issuer trust, the concrete verifier, runtime-gated entitlements, and provider-backed lifecycle CLI handlers. Trust-store implementation, secure key provisioning/delivery, and durable activation/revocation service backends remain host work.

These deferred decisions must be resolved before the corresponding implementation/release gate. They do not change the Phase 0 trust boundaries or permit weaker fallback behavior.