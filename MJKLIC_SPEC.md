# MJKLIC — MajikLicense Document and Container Specification

**File extension:** `.mjklic`  
**Proposed media type:** `application/vnd.majikah.mjklic` (registration/status to be confirmed)  
**Specification version:** 0.2 (design draft)  
**Proposed current protocol:** MJKLIC V1  
**Proposed payload schema:** 1  
**Proposed container version:** 1  
**Status:** Not stable; wire details and test vectors remain open.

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
- **Recipient acceptance:** optional subject signature/proof that acknowledges or activates a license according to the signed policy.
- **Trust anchor:** issuer public key or delegation root obtained independently of the untrusted license document.
- **Canonical payload:** deterministic byte representation authenticated by license signatures.

## 3. Document model

The outer document is conceptually:

```typescript
interface MjklicDocumentV1 {
  format: "MJKLIC";
  protocolVersion: 1;
  containerVersion: 1;
  payload: MajikLicensePayloadV1; // schemaVersion: 1
  proofs: LicenseProofBundleV1;
}
```

The `payload` contains the immutable licensing claims. `proofs` contain the cryptographic signature envelope and protocol-defined authenticated evidence. MJKLIC V1 uses Majik Signature V2's algorithm-agile multi-signature envelope through the Majik Signature adapter. The version fields are deliberately separate: `protocolVersion` selects MJKLIC V1 processing/security semantics; `payload.schemaVersion` selects the logical payload structure; `containerVersion` selects the outer file framing/encoding; and the embedded Majik Signature protocol/profile version selects the signature-envelope representation and processing rules. Exact MJKLIC framing is to be frozen only after implementation-independent review and test vectors.

### 3.1 Private-key exclusion — mandatory

A `.mjklic` file MUST NOT contain private or secret key material of any kind. This includes issuer or subject private signing keys, private KEM/key-agreement keys, secret seeds, mnemonic/recovery phrases, passphrases, unlocked account exports, symmetric content keys, derived shared secrets, or reusable activation secrets. This prohibition applies to the payload, proof bundle, extension values, metadata, and every serialization form (JSON, CBOR, and binary container).

A file MAY contain public keys, public-key fingerprints, algorithm/key identifiers, issuer signatures, recipient signatures, and other public verification evidence. Public keys are not trusted merely because they are embedded: an issuer signature must authenticate the subject-to-public-key association, and issuer authenticity must still be checked against independently configured issuer trust.

Parsers and serializers MUST use an explicit allowlisted schema, reject unknown or reserved private-key/secret property names at every security-relevant level, and never serialize a Majik Key private-key export. Extension data is public metadata only: an extension MUST NOT carry private keys, seeds, recovery material, passphrases, or reusable secrets. Extensions must use documented, bounded schemas; arbitrary opaque key/account exports are not valid extension values. Because an SDK cannot reliably infer whether arbitrary application-defined text is secret, extension authors and issuers remain responsible for supplying only public data. The SDK should pass a Majik Key handle/provider to cryptographic adapters and request sign/decrypt operations without exporting secret bytes.

### 3.2 Signature envelope and finalization state

The MJKLIC V1 proof bundle MUST carry a Majik Signature V2 multi-signature envelope. Its signer policy MUST always use an explicit allowlist: when recipient acceptance is `none`, the allowlist contains only the issuer; when recipient acceptance is enabled, it contains the issuer and the exact subject public-key descriptors eligible to accept. Unknown signers MUST NOT be appendable. Its algorithm policy MUST use `{ mode: "issuer" }`: the issuer is the first signer and the exact algorithm set selected for the issuer's signature becomes mandatory for every later signer in that license envelope.

A license may be in a pending, unsealed state while required recipient acceptance signatures are being collected. A pending license is not a finalized, activatable license. Once the configured acceptance policy is satisfied, the issuer applies the Majik Signature V2 envelope seal and then creates a separate issuer-signed finalization attestation over the exact sealed envelope. When acceptance mode is `none`, the issuer may finalize immediately after its own signature. Every finalized MJKLIC V1 document MUST contain a valid envelope seal and a valid issuer-signed finalization attestation.

Conceptual proof-bundle shape:

```typescript
interface LicenseProofBundleV1 {
  signatureEnvelope: MajikSignatureEnvelopeV2;
  // Absent while pending; required on every finalized license.
  finalization?: FinalizationAttestationV1;
}
```

The finalization attestation is deliberately stored beside, not inside, the signature envelope it authenticates. A finalized document is identified by the presence of a structurally valid finalization block; verification must still authenticate it cryptographically.

MJKLIC's `.mjklic` container is its own format, not a native embedded-file format supported by Majik Signature's `sealFile()` helpers. The MJKLIC adapter therefore applies and verifies the V2 envelope-level `withSeal()` / `verifySeal()` contract on the embedded signature envelope before serializing the final container. It then signs a domain-separated finalization statement that binds the exact canonical sealed-envelope digest and relevant license context; this signature is stored beside, not inside, the envelope it commits to.

The seal is an integrity commitment over the current signature-envelope state; it is not an additional digital signature or a storage-level write-protection mechanism. It makes modifications detectable by a conforming verifier and causes the Majik Signature V2 envelope API to reject further signature appends after sealing. Because the seal is an unkeyed hash, MJKLIC MUST add a separate issuer-signed finalization attestation over the canonical digest of the complete sealed envelope and relevant document context. The attestation MUST bind at least the protocol/container/schema versions, license ID, issuer ID, payload digest, sealed-envelope digest (including the seal), seal hash, seal timestamp, `sealedBy`, required algorithm set, and finalization timestamp. It MUST use a MJKLIC-specific domain-separated statement and the same exact issuer-selected algorithm set. The attestation is stored beside, not inside, the envelope it commits to, avoiding recursive hashing. The verifier MUST validate the attestation against independently trusted issuer keys. A changed envelope or recomputed seal then changes the committed digest and invalidates the attestation. This is cryptographic tamper evidence, not physical write protection; no file format can stop an attacker from overwriting bytes. The verifier MUST still independently validate issuer trust, every required signature, envelope policy, acceptance policy, and the finalization attestation. `sealedBy` MUST match the trusted issuer signer.

## 4. Proposed payload schema

The following is a logical schema, not yet the final wire schema:

```typescript
interface MajikLicensePayloadV1 {
  schema: "MJKLIC-PAYLOAD";
  schemaVersion: 1;

  licenseId: string;

  issuer: {
    issuerId: string;
    keyId: string;
  };

  audience: string[];

  subjects: Array<{
    subjectId: string;
    identity: {
      type: string;
      value: string;
    };
    role?: string;
    keyBindings?: Array<{
      provider: "majik-key" | "external";
      keyFingerprint: string;
      publicKeys?: Array<{
        keyId: string;
        algorithmId: string;
        publicKey: string; // canonical Base64url; public material only
      }>;
      enrollmentProof?: {
        method: "signature";
        profileId: string;
        verifiedAt: string;
      };
    }>;
    entitlements?: EntitlementSetV1;
    constraints?: LicenseConstraintsV1;
  }>;

  entitlements: EntitlementSetV1;
  constraints?: LicenseConstraintsV1;

  validity: {
    issuedAt: string;
    notBefore?: string;
    expiresAt?: string;
  };

  acceptancePolicy: {
    mode: "none" | "all" | "threshold";
    threshold?: number;
  };

  subjectProofPolicy?: {
    mode: "none" | "activation" | "each-session";
    method: "signature";
    requiredKeyIds?: string[];
  };

  devicePolicy?: {
    mode: "none" | "account" | "device" | "account-and-device";
    maxDevices?: number;
    requireDeviceProof?: boolean;
  };

  revocation?: {
    revocationId: string;
    statusReference?: string;
  };

  extensions?: Record<string, unknown>;
}

interface EntitlementSetV1 {
  features?: string[];
  tier?: string;
  quantities?: Record<string, number>;
  licenseType?: string;
  [providerNamespacedExtension: string]: unknown;
}

interface LicenseConstraintsV1 {
  maxUsers?: number;
  maxDevices?: number;
  productVersionRange?: string;
  deployment?: string[];
  [providerNamespacedExtension: string]: unknown;
}
```

### 4.1 Issuer

`issuerId` is a stable provider-defined identifier. `keyId` selects an issuer verification key from the verifier's configured trust set. Issuer public keys may be carried as non-authoritative hints, but the verifier must resolve and trust the matching key independently.

### 4.2 Audience

Audience values identify the software product(s) or services that may consume the license. A verifier must check its configured audience. A matching audience does not prove issuer authenticity.

### 4.3 One or many subjects

`subjects` must contain at least one subject and have unique, canonical `subjectId` values. The format supports one subject and multiple subjects without requiring an SDK-specific account system. Identity descriptors are provider-defined and should prefer opaque IDs or public-key fingerprints over unnecessary personal data.

The spec must define whether common entitlements apply to every subject and how subject-specific overrides combine with common entitlements. Ambiguous merging is forbidden; the initial implementation should define one deterministic precedence rule or reject overlapping grants.

### 4.4 Recipient acceptance

The issuer signature is mandatory for every issued license. `acceptancePolicy` controls whether additional subject signatures are required:

- `none`: no recipient signature required.
- `all`: every subject selected by the policy must produce a valid acceptance proof.
- `threshold`: at least `threshold` distinct eligible subjects must produce valid acceptance proofs.

Acceptance proofs must bind the license ID, canonical payload digest, subject ID/key binding, audience, and acceptance purpose using explicit domain separation. The verifier counts only valid proofs from expected subjects. Signature count alone is insufficient.

Recipient acceptance is not equivalent to issuer authorization. A subject cannot create or expand its own entitlement by signing arbitrary data.

### 4.5 Subject key binding and proof of possession

Subject key binding answers a different question from issuer authorization and recipient acceptance:

- The issuer signature proves that an authorized issuer granted the license and authenticated the subject/key-binding claims.
- Enrollment proof of possession establishes that the enrolling client could use the private signing key corresponding to the submitted public key at issuance time.
- An activation/session proof establishes that the subject can currently use the corresponding private key.
- Recipient acceptance establishes agreement/acceptance when that separate policy is enabled.

When a publisher binds a Majik Key to a subject, the issuer MUST verify an enrollment proof before issuing a license containing that binding. The issuer (or its trusted enrollment service) MUST first authenticate the account/subject using the publisher's identity system. It then issues a fresh, cryptographically random, single-use challenge scoped to the subject/account, requested key fingerprint and key IDs, license audience, proof purpose, challenge ID, and expiry. The unlocked Majik Key signs the canonical, domain-separated challenge using the required signing-key profile. The issuer verifies every required signature component against the proposed public keys and checks the claimed Majik Key fingerprint/key-set relationship through the Majik Key adapter. Only then may it sign the subject/key association into the license payload.

A challenge should commit to at least:

- MJKLIC protocol identifier and protocol version.
- A distinct purpose string (for example, `MJKLIC:SUBJECT-KEY-POSSESSION:V1`).
- A fresh challenge ID and at least 32 bytes of cryptographically random nonce material.
- Subject/account ID, audience, and license ID when one has already been allocated.
- The public-key/key-set fingerprint and the required algorithm/key IDs.
- Issued-at and short expiry times; online verifiers also keep one-time consumption state.

At activation or each session, the runtime may require a new signature over a fresh challenge. The response is verified against the issuer-authenticated public keys in the license (or against a trusted resolver result whose binding to the license is checked). The challenge response is transient protocol evidence; it does not require embedding private material or a reusable secret in the file. Online services MUST reject expired, mismatched, or previously consumed challenge IDs.

The `subjectProofPolicy` controls runtime proof frequency and is separate from `acceptancePolicy`. For a multi-subject license, each subject has an independent key binding and proof result; a verifier must not satisfy one subject's requirement with another subject's signature.

A successful proof establishes control of the corresponding private signing key at the time of proof. It does NOT, by itself, prove a person's legal identity, exclusive ownership, account entitlement, or freedom from key-sharing/relay. The issuer's account-authentication and enrollment process supplies the identity association; the challenge proves key control.

The public-key bytes MAY be embedded in the license to support offline proof verification. If they are omitted, a trusted resolver must supply them and prove that the returned key set matches the issuer-signed fingerprint/binding. Embedded public keys are public values, but their association with a subject is trusted only because the issuer signed that association.

**Majik Envelope is not required for the default proof.** A Majik Signature challenge-response is the simplest proof that the subject can access the required signing key. A separate MJKMSG encrypted challenge MAY be added by a future policy if a publisher specifically needs proof that the subject can also access ML-KEM/X25519 decryption private keys. Encrypting a nonce alone does not prove decryption to the issuer; the recipient must return a fresh authenticated response bound to that challenge, and the verifier must enforce single-use/expiry. Such a feature should remain optional and should not make MJKLIC depend on Majik Envelope by default.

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
- Device-binding policy.
- Revocation identifier/reference where present.
- Any critical extension fields.

The signing input must be domain-separated, for example:

```text
UTF8("MJKLIC:LICENSE-PAYLOAD:V1\\0") || canonicalPayloadBytes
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

### 6.2 Recipient proofs and signer policy

MJKLIC V1 MUST represent issuer and optional recipient acceptance signatures in a Majik Signature V2 multi-signature envelope over the same canonical MJKLIC payload bytes. The issuer signature is mandatory and MUST be the first signature in the envelope. If recipient acceptance is enabled, each acceptance proof MUST come from an expected subject/key binding in the issuer-signed payload and MUST be counted by subject identity and role, not by raw signature count.

The V2 envelope signer policy MUST be established before the issuer signs using `signers: { mode: "allowlist", allowedSigners: [...] }` and `algorithms: { mode: "issuer" }`. The allowlist MUST contain the issuer and only those subject signer descriptors permitted by the signed acceptance policy; for `none`, it contains only the issuer. A finalized license MUST NOT permit new signers after sealing. Acceptance requirements are evaluated before finalization; an unsealed pending envelope does not represent an active license.

### 6.3 Algorithm agility and issuer-controlled requirements

MajikLicense MUST support every signature-purpose algorithm that the installed Majik Signature release exposes through its registered signature-handler registry and permits through its resolver. The SDK MUST obtain this capability dynamically from Majik Signature; it MUST NOT maintain a second hard-coded algorithm catalogue. Non-signature-purpose algorithms (hashes, KEMs, key agreement, encryption, and similar identifiers) MUST NOT be accepted as signature algorithms. Algorithms marked experimental by the dependency require explicit issuer opt-in and MUST NOT be selected by the default profile.

The default profile is Majik Signature's **Hybrid Standard** profile, Ed25519 plus ML-DSA-87 (the dependency's `DEFAULT_SIGNATURE_ALGORITHMS` / `SIGNATURE_PROFILE_HYBRID_STANDARD_ALGORITHMS`). Unless the issuer explicitly supplies a different non-empty algorithm set, the issuer MUST sign with this profile.

The issuer MAY select any supported combination of one or more registered signature algorithms that are available in the issuer's Majik Key and accepted by the installed Majik Signature registry. The issuer's selected set is authoritative for that license. MJKLIC V1 MUST configure the Majik Signature V2 envelope policy with `algorithms: { mode: "issuer" }`. The issuer's first signature selects the exact algorithm set; the V2 policy commitment binds that set, and all subsequent signer records MUST use exactly the same set. Every listed algorithm is required (logical AND): each algorithm-specific signature must be present and valid. A subset, fallback, OR interpretation, silent substitution, or downgrade is forbidden.

Algorithm profile names are descriptive presets only. The canonical sorted algorithm IDs recorded in the issuer signature and authenticated by the envelope policy are authoritative. If an issuer or recipient Majik Key lacks any required keypair, signing/acceptance MUST fail; the SDK MUST NOT silently reduce the policy to the algorithms available on that key. The verifier MUST compare every required signer record's exact algorithm set to the issuer-selected set and MUST verify every component.

### 6.4 Signature expiration

MJKLIC V1 MUST use Majik Signature V2's signed `validUntil` field for signature expiration. The single source of truth is the MJKLIC payload's optional `validity.expiresAt`: when present, the issuer and every required signer record MUST carry the same canonical timestamp as `validUntil`; when absent, `validUntil` MUST be omitted from every record. An unset expiration therefore means no signature expiration, not an implicit default lifetime.

Majik Signature V2 includes `validUntil` in the canonical signature payload and its verification operation rejects the record after that time. MJKLIC MUST pass the verifier's trusted/current time through the Majik Signature verification options. A mismatch between payload `expiresAt` and any required signature's `validUntil` MUST fail closed. MJKLIC still independently enforces `notBefore`, validity interval consistency, and any other license time policy. Signature expiration does not replace issuer trust, revocation, trusted-time, or offline-lease policy.

### 6.5 Mandatory finalization seal

Every finalized `.mjklic` document MUST contain a valid Majik Signature V2 envelope seal. The issuer applies the seal only after all required issuer and recipient signatures are present and the signed acceptance policy is satisfied. The V2 seal's `sealedBy` fingerprint MUST equal the trusted issuer signer ID, and the issuer MUST be a signer in the envelope. For an issuer-controlled algorithm policy, only the policy issuer is permitted to seal under the V2 envelope rules.

The MJKLIC adapter MUST use the V2 envelope-level seal operation for the `.mjklic` proof envelope, not assume that the generic `MajikSignature.sealFile()` embedded-file helper understands the custom MJKLIC container. Verification MUST require that a seal is present and that `verifySeal()` succeeds. It MUST then separately verify issuer trust, each required signature, algorithm policy, recipient acceptance, and all signed payload claims; a valid seal alone is not proof that any signature or identity is valid.

Every finalized `.mjklic` document MUST contain a valid Majik Signature V2 envelope seal. The issuer applies the seal only after all required issuer and recipient signatures are present and the signed acceptance policy is satisfied. The V2 seal's `sealedBy` fingerprint MUST equal the trusted issuer signer ID, and the issuer MUST be a signer in the envelope. For an issuer-controlled algorithm policy, only the policy issuer is permitted to seal under the V2 envelope rules.

The MJKLIC adapter MUST use the V2 envelope-level seal operation for the `.mjklic` proof envelope, not assume that the generic `MajikSignature.sealFile()` embedded-file helper understands the custom MJKLIC container. Verification MUST require that a seal is present and that `verifySeal()` succeeds. It MUST then separately verify issuer trust, each required signature, algorithm policy, recipient acceptance, and all signed payload claims; a valid seal alone is not proof that any signature or identity is valid.

The V2 seal is a hash-based envelope-integrity commitment. It is not a new signature, does not physically prevent a file from being overwritten, and does not independently authenticate the `sealedBy` identity. To prevent an attacker from changing the seal timestamp or recomputing a replacement unkeyed seal, every finalized proof bundle MUST also contain an issuer-signed finalization attestation.

Conceptually:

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
  issuerSignature: MajikSignatureV2RecordV2;
}
```

The statement is encoded deterministically and signed with a dedicated domain separator (for example, `MJKLIC:FINALIZATION:V1`). The issuer signature MUST use the exact same required algorithm set and `validUntil` as the license's issuer signature. The attestation MUST be stored beside, not inside, the envelope digest it authenticates, avoiding recursive hashing. The verifier recomputes the payload and sealed-envelope digests, compares every statement field to the parsed document, and verifies the attestation against the independently trusted issuer key.

The finalization attestation authenticates the exact seal state and sealer identity; the envelope seal provides the separate integrity-lock signal and prevents further signature appends in the Majik Signature V2 API. Neither operation physically prevents a hostile actor from overwriting a file, but changes to the finalized document fail the issuer-signed finalization check, the license signature checks, or both. Any amendment MUST be issued as a new license (with a new license ID and an explicit replacement/supersession or revocation relationship), never by modifying a finalized license.

#### Finalization attestation

A finalized proof bundle contains the Majik Signature V2 envelope plus a separate issuer-signed finalization statement. The statement commits to the canonical digest of the complete sealed envelope and the license context. It uses the dedicated `MJKLIC:FINALIZATION:V1` domain, includes the license/protocol/schema/container IDs, issuer ID, payload digest, sealed-envelope digest, seal hash, seal timestamp, `sealedBy`, exact required algorithms, and `finalizedAt`. The issuer signs it with the same algorithm set and `validUntil` as the issuer's license signature. The attestation is stored beside, not inside, the envelope it commits to.

A finalized license is valid only when the finalization attestation exists, its issuer signature verifies against independently trusted issuer keys, and the recomputed payload/envelope/seal digests exactly match the statement. This authenticates the seal state and finalization time even though the underlying envelope seal itself is an unkeyed hash.

### 6.6 Key rotation and delegation

Issuer key IDs must support rotation. Trust configuration may accept multiple active keys, time-bounded keys, or a signed delegation chain rooted in a separately trusted authority. Root and delegated-key lifecycle requirements remain an open design item for the first stable release.

### 6.7 Subject proof signatures

Subject proof signatures use the Majik Signature adapter with an explicitly required, algorithm-aware signer descriptor. The exact signature profile and all required algorithm IDs are part of verifier policy and the challenge context. Every selected algorithm component must verify; a partial proof is invalid. A subject public key embedded in the license is usable for this check only after the license's issuer signature and issuer trust have been verified.

## 7. JSON representation

JSON is the human-inspectable interchange representation. It must:

- Include an explicit format marker and container/schema versions.
- Use strict field types and canonical encodings for byte strings.
- Reject duplicate object keys before values are normalized.
- Reject accessors, inherited security-relevant properties, sparse arrays, and unexpected object shapes when accepting live JavaScript objects.
- Reject unsupported critical fields and invalid field combinations.
- Normalize to the same canonical payload as CBOR.

Pretty-printing and key ordering are not signed. The normalized canonical payload is signed, not the raw JSON text.

## 8. CBOR and `.mjklic` representation

CBOR is the preferred binary representation. The container must use deterministic encoding for the signed payload and have explicit format/container version markers. The final specification must define:

- How the declared `protocolVersion`, `payload.schemaVersion`, and `containerVersion` are encoded and validated.
- Whether a magic prefix is used before the CBOR item.
- Integer/map keys or text keys and their canonical ordering.
- Definite-length/indefinite-length rules.
- Duplicate map-key behavior (reject).
- Trailing bytes behavior (reject).
- Embedded signature-envelope representation.
- Maximum total size and per-section limits.

The initial implementation should not guess container semantics at runtime. Unknown versions and ambiguous formats must fail with typed errors.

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
- toCBOR() emits the deterministic CBOR document representation; toBytes() emits the complete versioned .mjklic container representation. The final framing decision determines whether these byte sequences differ.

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
- Revocation evidence and freshness, when configured.

Proposed convenience methods:

    const detailed = await verifier.verifyDetailed(input);
    const valid = await verifier.verify(input); // Promise<boolean>
    await verifier.verifyOrThrow(input);         // Promise<void>

Ordinary invalidity should be represented by a result in the detailed API. verifyOrThrow should throw a typed MajikLicenseVerificationError with a stable code. Unexpected programmer/runtime errors should not be silently converted into false. The application-side MajikLicenseRuntime should expose the same verification naming and delegate to this verifier rather than duplicating its logic.

## 11. Bounded input and parser hardening

All parsers must enforce limits before expensive work. Initial proposed hard ceilings (to be reviewed and frozen with implementation/test vectors):

| Input | Proposed maximum |
|---|---:|
| Complete `.mjklic` / CBOR / JSON UTF-8 document | 16 MiB |
| Canonical payload | 8 MiB |
| Subjects | 1,024 |
| Signature proofs | 1,024 |
| Entitlement entries per collection | 4,096 |
| Metadata string | 16 KiB UTF-8 |
| Nesting depth | 16 |
| Extension namespace entries | 64 |

Application-configured limits may be stricter. They must not silently raise protocol hard ceilings. Exact numeric values remain draft until measured and implemented. Parsers must also reject duplicate IDs, duplicate signer proofs, malformed base encodings, trailing CBOR data, invalid dates, impossible intervals, and unsupported required algorithms.

## 12. Validity, revocation, and offline use

`issuedAt`, optional `notBefore`, and optional `expiresAt` are signed claims. They do not by themselves provide trusted time. Offline clients may have manipulated clocks; anti-rollback requires a trusted-time source, short-lived signed authorization leases, server challenges, or explicit risk acceptance.

A `revocationId` is a lookup key, not proof of status. Revocation responses must be authenticated, scoped to the issuer/license, and freshness-bounded. Offline behavior must be an explicit policy (for example, last-known status within a defined lease), not an implicit assumption that the license is never revoked.

## 13. Device and account binding

Device-bound licenses should bind to a device public-key fingerprint and verify fresh proof-of-possession challenges. Device private keys should be stored in platform-protected facilities where available. OS and hardware attributes may be supplementary signals, but CPU/motherboard/serial identifiers are mutable or spoofable and must not be treated as cryptographically reliable identity.

A subject's account-key binding can use a Majik Key fingerprint or provider-specific identity descriptor. The verifier must compare it with independently supplied account context. The license file must never contain private key material, mnemonic/recovery phrases, passwords, or reusable activation secrets.

## 14. Extensions and unknown fields

Extensions must be namespaced by provider, bounded, and contain public metadata only. Extensions MUST NOT be used to transport or persist private keys, secret key material, seeds, mnemonics, recovery phrases, passphrases, unlocked account exports, or reusable activation secrets. Unknown non-critical extensions may be preserved only if their schema and canonicalization rules are stable and they do not alter core semantics; implementations should reject opaque extension values that do not conform to a documented public-data schema. Unknown critical extensions must cause verification to fail closed. Core fields must never be reinterpreted by an extension.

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
- Subject key enrollment proof, activation/session proof, wrong-key, partial-hybrid-proof, expiry, context mismatch, and replay cases.
- Multi-subject license.
- Recipient acceptance `none`, `all`, and threshold policies.
- Hybrid issuer signature and any supported recipient signature profile.
- JSON and CBOR encodings yielding identical canonical payload bytes.
- Valid and invalid issuer trust cases.
- Payload tampering across every security-relevant field.
- Expired/not-yet-valid license and revocation status cases.
- Unknown schema/algorithm and downgrade attempts.
- Duplicate keys/IDs/signatures and malformed CBOR.
- Every configured parser size/count/depth boundary.

## 17. Open specification decisions

- Final `.mjklic` framing and magic bytes.
- Exact canonical CBOR profile and JSON duplicate-key parser strategy.
- Final explicit issuer algorithm-selection API, including experimental-algorithm opt-in and the dependency capability snapshot/release pin.
- Finalization API/state transitions for pending acceptance, automatic sealing when no acceptance is required, and issuer-only sealing.
- Whether optional external anchoring of the final seal is required for any deployment.
- Exact MJKLIC V1 protocol dispatch fields and wire layout, independent of payload schema and container versions.
- Final subject key-binding schema, embedded-public-key versus trusted-resolver policy, and issuer enrollment attestation fields.
- Required subject proof frequency and whether any deployment needs optional encrypted proof of ML-KEM/X25519 decryption-key access.
- Final mapping of the MJKLIC proof bundle to Majik Signature V2's envelope/policy JSON and CBOR types.
- Issuer key delegation and rotation format.
- Subject entitlement inheritance and override rules.
- Recipient acceptance proof lifecycle for post-issuance acceptance.
- Device registration/activation protocol and challenge format.
- Revocation-list/status response format and freshness semantics.
- Whether a stable media type is registered and under which ownership/domain process.

These decisions must be resolved before declaring MJKLIC V1 stable.
