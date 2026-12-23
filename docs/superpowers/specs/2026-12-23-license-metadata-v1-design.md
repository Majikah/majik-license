# LicenseMetadata V1 — corrected design proposal

**Status:** Corrected proposal for the next SDK implementation batch. This document supersedes the earlier signed-payload placement proposal. `LicenseMetadata` is purely presentational and is deliberately outside every authenticated MJKLIC V1 claim and digest scope.

## 1. Goal

Add an optional, typed `LicenseMetadata` property to the outer MJKLIC V1 document. It carries display information about the licensed software, issuer/publisher, target application, and platform. Applications may extend it with their own required and optional fields.

The shape follows the reusable domain-type, immutable-value, strict-validation, and generic extension pattern used by MajikTicket's `TicketMetadata` / `EventMetadata`:

- [MajikTicket metadata domain types](https://github.com/Majikah/majik-ticket/blob/main/src/domain/metadata.ts)
- [MajikTicket metadata validation](https://github.com/Majikah/majik-ticket/blob/main/src/validation/metadata.ts)
- [MajikTicket metadata codec](https://github.com/Majikah/majik-ticket/blob/main/src/protocol/v1/metadata-codec.ts)
- [MajikTicket metadata design notes](https://github.com/Majikah/majik-ticket/blob/main/docs/DISPLAY_METADATA.md)
- [MajikTicket document model and withMetadata()](https://github.com/Majikah/majik-ticket/blob/main/src/domain/ticket-document.ts)

The defining behavior is the same as TicketMetadata: metadata is optional, display-only, unsigned, independently replaceable, and excluded from authenticated data and digest scopes.

## 2. Placement and trust semantics

The property belongs on the outer document, alongside `payload` and `proofs`:

```ts
interface MjklicDocumentV1 {
  format: "MJKLIC";
  protocolVersion: 1;
  containerVersion: 1;
  payload: LicensePayloadV1;       // issuer-authenticated claims
  proofs: LicenseProofBundleV1;    // cryptographic evidence
  metadata?: LicenseMetadata;      // unsigned display-only information
}
```

It MUST NOT be added to `LicensePayloadV1`, the canonical payload map, the issuer signature input, or any finalization-attestation statement/digest.

Consequences:

1. Adding, changing, or removing metadata MUST NOT change canonical payload bytes/digest or the issuer signature.
2. Adding, changing, or removing metadata MUST NOT invalidate the envelope seal or finalization attestation.
3. `MajikLicense.withMetadata()` MUST return a new immutable document with the same payload and proof bundle and replacement metadata. Passing `undefined` removes it.
4. JSON and deterministic-CBOR serialization include metadata as an ordinary outer-document field, but parsing/serialization MUST NOT promote it into authenticated claims.
5. Metadata may be supplied before issuance and carried through issuance/acceptance/finalization, or attached/replaced after issuance. It remains equally untrusted in either case.

The SDK MUST clearly document that metadata can be modified by anyone holding the file. It is a presentation hint, not evidence that a software name, publisher display name, application label, or platform claim is true. A UI may display it with an “unverified/presentational” trust posture. It MUST NOT be used for issuer trust, audience matching, entitlement decisions, validity checks, subject identity, activation, acceptance, enrollment, session/device proof, revocation, or any authorization decision.

The authoritative cryptographic issuer remains `payload.issuer`, independently checked against verifier-configured trust. The authoritative audience remains `payload.audience`. The descriptive `metadata.issuer` block is not a trust anchor and may differ from the cryptographic issuer descriptor without changing verification.

## 3. Proposed public type pattern

The public types should be exported from `src/core/types/index.ts` and the package root.

```ts
export type LicenseMetadataValue = JsonValue;
export type LicenseMetadataJSON = JsonObject;

export type LicenseSoftwareMetadata = Readonly<{
  name: string;
  identifier?: string;
  version?: string;
  vendor?: string;
  description?: string;
  websiteUrl?: string;
  logoUrl?: string;
}>;

export type LicenseIssuerMetadata = Readonly<{
  name: string;
  websiteUrl?: string;
  supportUrl?: string;
  privacyPolicyUrl?: string;
  termsOfServiceUrl?: string;
}>;

export type LicenseApplicationMetadata = Readonly<{
  name: string;
  identifier?: string;
  version?: string;
  build?: string;
  channel?: string;
  websiteUrl?: string;
  iconUrl?: string;
}>;

export type LicensePlatformMetadata = Readonly<{
  name: string;
  version?: string;
  architecture?: string;
  runtime?: string;
  runtimeVersion?: string;
}>;

export type LicenseMetadata<
  TRequired extends Record<string, JsonValue> = Record<never, never>,
  TOptional extends Record<string, JsonValue> = Record<never, never>,
> = Readonly<{
  software: LicenseSoftwareMetadata;
  issuer: LicenseIssuerMetadata;
  application: LicenseApplicationMetadata;
  platform?: LicensePlatformMetadata;
  description?: string;
} & TRequired & Partial<TOptional>>;
```

The intended semantics are:

- If metadata is present, `software`, `issuer`, and `application` are required objects.
- `software.name`, `issuer.name`, and `application.name` are required non-empty strings.
- Identifiers, versions, vendor, descriptive text, and URLs are optional.
- `platform` is optional; when present, `platform.name` is required. Version, architecture, and runtime details are optional.
- `TRequired` and `TOptional` describe application-specific flattened custom fields at compile time. Required custom properties are required by the TypeScript type; optional custom properties are optional.
- Built-in field names are reserved and custom fields MUST NOT collide with them.
- Publishers SHOULD use stable reverse-DNS names or another collision-resistant naming convention for custom fields.

The generic parameters cannot be recovered from an untyped parsed file. The SDK validates custom values as safe bounded JSON, while applications that require runtime presence or semantics for their own custom fields MUST run their own schema validator. Custom metadata is never a critical policy mechanism. Continue using `LicenseExtension` and `CriticalExtensionEvaluator` for policy extensions that must fail closed when unknown.

## 4. Draft, document, and lifecycle API

Follow the immutable snapshot semantics of MajikTicket while fitting the current MajikLicense draft/document model:

- `MajikLicenseDraft` exposes optional `metadata` and an immutable `withMetadata(metadata | undefined)` method. This stores presentation data separately from `draft.payload`.
- Draft construction remains backward-compatible for payload-only input. Metadata may be supplied through an explicit metadata option or attached through `draft.withMetadata()`; do not wrap or rename the existing payload input shape.
- Issuance copies draft metadata to the resulting outer `MjklicDocumentV1.metadata` without passing it to the canonical payload builder.
- Recipient acceptance preserves the incoming document metadata.
- `collectAcceptance(currentPending, recipientResponse)` preserves the current pending document's metadata; a recipient response MUST NOT overwrite it as a side effect of collecting signatures.
- `finalize(pending)` preserves pending metadata.
- Generated-recipient-key issuance preserves draft metadata.
- `MajikLicense` exposes a safe `metadata` getter and immutable `withMetadata(metadata | undefined)` replacement method. Metadata can be changed or removed without resigning.
- The document's JSON/CBOR representations include metadata at the outer level. No metadata is inserted into `MajikLicenseDraft.payload`.

The exact factory option name and overload should be selected to preserve existing call sites and avoid overloading `LicenseLimits` with display data.

## 5. Value and validation rules

V1 metadata is JSON-compatible data only. It does not accept `MajikMoney`, `Uint8Array`, opaque class instances, functions, symbols, dates, or implicit binary/image payloads. Use bounded HTTP(S) URLs for logo/icon references; parsing and verification MUST NOT fetch them.

The validator MUST:

- Require plain objects with enumerable own data properties only; reject getters, setters, symbols, inherited members, explicit `undefined`, cycles, sparse arrays, and opaque class instances.
- Require the three core metadata objects and their required `name` fields when metadata is present.
- Validate optional string values as non-empty where provided, trimmed, bounded, and well-formed Unicode.
- Validate URLs as absolute HTTP(S) URLs without embedded credentials. Never dereference them.
- Validate platform and nested objects with exact built-in keys plus bounded custom JSON fields.
- Reject unsafe/prototype-sensitive keys, built-in name collisions, and secret-bearing field names. Reuse the document-level secret scan over outer metadata.
- Preserve the MJKLIC V1 safe-integer-only value model; floating-point numbers, NaN, and infinities are invalid.
- Enforce top-level entry, collection, depth, per-string, aggregate node, and document byte bounds. Introduce a metadata-specific byte ceiling only when it is consistently enforced in construction, JSON parsing, and CBOR parsing.
- Deep-clone and freeze plain nested objects/arrays so caller-owned mutations cannot change a draft/document snapshot.
- Return detached metadata snapshots when mutable byte-like values are ever supported; the recommended V1 contract avoids byte arrays entirely.

Validation occurs at document construction/parsing, not payload validation. Payload canonicalization remains unchanged and must ignore document metadata.

## 6. Encoding and cryptographic behavior

The existing generic JSON and deterministic-CBOR outer document codecs carry the optional metadata map as ordinary JSON-compatible data. The V1 wire mapper adds/removes it only at the document level. It MUST NOT modify `v1PayloadToCborWire()` or `DeterministicCborV1PayloadCanonicalizer` to include metadata.

Cryptographic behavior MUST be demonstrably unchanged:

- Canonical payload bytes and payload digest are identical for the same payload/proofs regardless of metadata presence or contents.
- Issuer payload verification succeeds after metadata is changed or removed.
- Envelope seal and finalization-attestation verification succeed after metadata is changed or removed.
- JSON/CBOR round trips preserve metadata and the signed payload/proofs unchanged.
- Updating metadata changes serialized document bytes, but does not change signed claims or cryptographic verification results.

## 7. Versioning and compatibility

The new field is on the outer MJKLIC V1 document, not the V1 payload schema. Existing payload schema, canonical payload encoding, signature domain, finalization statement, and crypto vectors remain unchanged.

The document validator will accept the optional `metadata` key and continue accepting existing documents that omit it. Strict older SDK versions that do not recognize outer metadata may reject documents containing it; they MUST fail closed rather than silently treating an unknown field as trusted data. This reader-compatibility limitation must be documented.

## 8. Tests

Required coverage:

- Valid core metadata with only the required nested names.
- Each optional built-in field independently and in combination.
- Optional platform; if present, `platform.name` is required.
- Compile-time custom required/optional metadata types.
- Safe custom JSON fields and rejection of unsupported built-in keys, reserved collisions, malformed URLs, credential-bearing URLs, explicit undefined, accessors, symbols, inherited/prototype-sensitive keys, secret-like names, cycles, sparse arrays, floats, malformed Unicode, and excessive depth/string/entry/aggregate size.
- Draft/document metadata snapshot immutability and metadata getter detachment.
- `withMetadata()` replacement/removal preserves the exact payload and proof bundle.
- Issuance, recipient acceptance, acceptance collection, generated-key issuance, and finalization preserve metadata according to the lifecycle rules.
- JSON and CBOR outer-document round-trip equivalence.
- Canonical payload bytes/digest and finalization evidence remain identical when only metadata changes.
- A finalized license remains cryptographically valid after metadata modification/removal.
- Legacy documents without metadata remain accepted.
- Verifier/runtime authorization outcomes are unaffected by metadata contents.

No CI workflows or GitHub Actions are introduced by this feature.

## 9. Deferred decisions

- A publisher-specific runtime metadata schema registry is not part of the SDK's first implementation. Applications validate their custom required fields at their own boundary.
- Metadata is not an update manifest, download descriptor, refresh endpoint, compatibility policy, or entitlement engine.
- Embedded logos/icons, MIME sniffing, image codecs, metadata networking, and non-JSON binary values are out of scope.
- The first iteration models one optional platform descriptor. Multiple platform targets may be represented through custom fields or added in a separately versioned design if concrete requirements emerge.
