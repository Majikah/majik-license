# MJKLIC — MajikLicense Document and Container Specification

**File extension:** `.mjklic`  
**Proposed media type:** `application/vnd.majikah.mjklic` (registration/status to be confirmed)  
**Specification version:** 0.1 (design draft)  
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
  containerVersion: 1;
  payload: MajikLicensePayloadV1;
  proofs: LicenseProofBundleV1;
}
```

The `payload` contains the immutable licensing claims. `proofs` contain the cryptographic signature envelope and any protocol-defined authenticated evidence. The exact wire map and framing are to be frozen only after implementation-independent review and test vectors.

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
    keyBinding?: {
      provider: "majik-key" | "external";
      keyFingerprint: string;
    };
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

The preferred canonical representation is deterministic CBOR for the normalized payload. Both JSON and CBOR input paths must normalize into the same payload and produce exactly the same canonical bytes. JSON whitespace and object-property order must not affect verification.

## 6. Signature and trust model

### 6.1 Mandatory issuer proof

Every issued license must contain a valid issuer signature over the canonical payload. The verifier must:

1. Resolve the issuer using trusted configuration or a verified delegation chain.
2. Confirm that the payload issuer ID and key ID match the trusted descriptor.
3. Enforce the configured algorithm policy.
4. Verify the signature over the exact canonical payload bytes.

A key included in the document cannot establish its own trust.

### 6.2 Optional recipient proofs

When recipient acceptance is enabled, each acceptance proof must correspond to an expected subject in the issuer-signed payload and use that subject's trusted/issuer-bound public-key identity. The exact proof packaging may reuse a Majik Signature V2 multi-signature envelope, subject to a documented adapter and policy mapping.

### 6.3 Algorithm policy

The issuer's accepted algorithm set must be explicit and policy-enforced. The initial first-party adapter is intended to use Majik Signature's hybrid Ed25519 + ML-DSA-87 default, subject to the dependency's current supported profiles and migration guidance. No silent fallback or downgrade is permitted. Algorithm agility does not mean every supported algorithm is equally strong or suitable.

### 6.4 Key rotation and delegation

Issuer key IDs must support rotation. Trust configuration may accept multiple active keys, time-bounded keys, or a signed delegation chain rooted in a separately trusted authority. Root and delegated-key lifecycle requirements remain an open design item for the first stable release.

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
- Issuer trust and issuer signature.
- Recipient acceptance policy.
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

Extensions must be namespaced by provider and bounded. Unknown non-critical extensions may be preserved only if canonicalization rules are stable and they do not alter core semantics. Unknown critical extensions must cause verification to fail closed. Core fields must never be reinterpreted by an extension.

## 15. Versioning and compatibility

Container version, payload schema version, and underlying Majik Signature protocol version are distinct. A new signature-library protocol version must not automatically require a new MJKLIC payload version. Parsers dispatch explicitly by declared version and never retry failed verification under an older version.

New required semantics require a new payload schema version. Historical signed bytes must remain reproducible for verification. Migration helpers may translate representation but must never imply that an old license has been reissued or newly authorized.

## 16. Required conformance vectors

Before the specification is stable, publish vectors for:

- Minimal one-subject license.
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
- Whether signature proofs are a nested Majik Signature V2 envelope or a MJKLIC-defined proof array backed by that library.
- Issuer key delegation and rotation format.
- Subject entitlement inheritance and override rules.
- Recipient acceptance proof lifecycle for post-issuance acceptance.
- Device registration/activation protocol and challenge format.
- Revocation-list/status response format and freshness semantics.
- Whether a stable media type is registered and under which ownership/domain process.

These decisions must be resolved before declaring MJKLIC V1 stable.
