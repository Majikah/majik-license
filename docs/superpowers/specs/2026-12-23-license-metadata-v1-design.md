# LicenseMetadata V1 — design proposal

**Status:** Proposed design for the next SDK implementation batch. The decisions below are intended to guide implementation; they are not yet a frozen MJKLIC wire specification.

## 1. Goal

Add an optional, typed `LicenseMetadata` property to an MJKLIC V1 license. It carries descriptive information about the licensed software, issuer/publisher, target application, and platform. Applications may extend it with their own required and optional fields.

The shape follows the reusable domain-type, immutable-value, strict-validation, and generic extension pattern used by MajikTicket's `TicketMetadata` / `EventMetadata`:

- [MajikTicket metadata domain types](https://github.com/Majikah/majik-ticket/blob/main/src/domain/metadata.ts)
- [MajikTicket metadata validation](https://github.com/Majikah/majik-ticket/blob/main/src/validation/metadata.ts)
- [MajikTicket metadata encoding](https://github.com/Majikah/majik-ticket/blob/main/src/protocol/v1/metadata-codec.ts)
- [MajikTicket metadata design notes](https://github.com/Majikah/majik-ticket/blob/main/docs/DISPLAY_METADATA.md)

MajikTicket's metadata is explicitly unsigned display data on the outer ticket document. MajikLicense should not copy that trust placement for publisher/software identity: license metadata will be **inside the issuer-authenticated payload**.

## 2. Placement and trust semantics

The new property is:

```ts
interface LicensePayloadV1 {
  // Existing fields...
  readonly metadata?: LicenseMetadata;
}
```

It MUST be placed at `payload.metadata`, not at the outer `MjklicDocumentV1` level.

Reasons:

1. Software, issuer-display, application, and platform descriptions are expected to be presented as information supplied by the issuer.
2. Putting metadata in the canonical payload means the existing issuer signature, payload digest, finalization attestation, and deterministic-CBOR pipeline cover it automatically.
3. A mutation to metadata after issuance MUST invalidate issuer-payload verification.
4. The SDK MUST NOT introduce an unsigned metadata override that can replace the issuer-authenticated value.

The nested `metadata.issuer` object is descriptive only. The cryptographic issuer identity continues to come from `payload.issuer.issuerId`, `keyId`, and `signerId`, checked against independently provisioned issuer trust. Likewise, `payload.audience` remains the authoritative application audience. Metadata MUST NOT replace issuer trust, audience checks, entitlements, constraints, validity, activation, acceptance, or proof policy.

Metadata is immutable after issuance. A metadata update requires a newly issued license and, where applicable, the existing signed supersession relationship. The verifier and runtime MUST NOT make authorization decisions from metadata.

## 3. Proposed public type pattern

The intended public types are exported from the core type barrel and package root:

```ts
export type LicenseMetadataValue = JsonValue;
export type LicenseMetadataJSON = JsonObject;

/** Core required software identity and optional descriptive properties. */
export type LicenseSoftwareMetadata = Readonly<{
  name: string;
  identifier?: string;
  version?: string;
  vendor?: string;
  description?: string;
  websiteUrl?: string;
  logoUrl?: string;
}>;

/** Display information for the issuer; it does not establish issuer trust. */
export type LicenseIssuerMetadata = Readonly<{
  name: string;
  websiteUrl?: string;
  supportUrl?: string;
  privacyPolicyUrl?: string;
  termsOfServiceUrl?: string;
}>;

/** Descriptive identity of the application covered by the license audience. */
export type LicenseApplicationMetadata = Readonly<{
  name: string;
  identifier?: string;
  version?: string;
  build?: string;
  channel?: string;
  websiteUrl?: string;
  iconUrl?: string;
}>;

/** Optional platform detail; if present, name is required. */
export type LicensePlatformMetadata = Readonly<{
  name: string;
  version?: string;
  architecture?: string;
  runtime?: string;
  runtimeVersion?: string;
}>;

/**
 * Custom fields are flattened beside the built-in fields, as in EventMetadata.
 * TRequired and TOptional let a publisher describe its own required/optional
 * compile-time fields without changing the SDK's base contract.
 */
export type LicenseMetadata<
  TRequired extends object = Record<never, never>,
  TOptional extends object = Readonly<Record<string, JsonValue>>,
> = Readonly<{
  software: LicenseSoftwareMetadata;
  issuer: LicenseIssuerMetadata;
  application: LicenseApplicationMetadata;
  platform?: LicensePlatformMetadata;
  description?: string;
} & TRequired & Partial<TOptional>>;
```

The exact type aliases and field names should be finalized during implementation, but these semantics are the intended contract:

- If `metadata` is present, `software`, `issuer`, and `application` are required objects.
- `software.name`, `issuer.name`, and `application.name` are required non-empty strings.
- Their identifiers, versions, vendor, descriptions, URLs, build, and channel fields are optional.
- `platform` is optional so a license may target multiple or platform-neutral audiences. When present, `platform.name` is required; version, architecture, and runtime details are optional.
- Custom fields are flattened into the metadata object. The generic's required and optional type parameters allow applications to declare their own compile-time contract.
- Built-in field names are reserved and custom fields MUST NOT collide with them.
- Applications SHOULD use reverse-DNS or otherwise stable namespaced custom field names to reduce cross-vendor collisions.

The SDK can validate the generic JSON shape of arbitrary custom fields, but it cannot infer an application's generic type when parsing an untyped document. A publisher that requires runtime presence/semantics for its own custom fields MUST apply its own schema validation after parsing. Custom fields MUST NOT be treated as critical authorization rules. Policy extensions that must fail closed when unknown continue to use `LicenseExtension` and `CriticalExtensionEvaluator`.

## 4. Value and validation rules

V1 metadata is JSON-compatible data only. It does not accept `MajikMoney`, `Uint8Array`, opaque class instances, functions, symbols, dates, or implicit binary/image payloads. Use bounded absolute URLs for logos/icons rather than embedding arbitrary binary data.

The validator MUST:

- Require a plain object with enumerable own data properties only; reject getters, setters, symbols, inherited members, explicit `undefined`, cycles, and sparse arrays.
- Require all three core objects and their required `name` fields when `metadata` is present.
- Validate optional string fields as trimmed, non-empty, bounded, well-formed Unicode strings.
- Validate URLs as absolute HTTP(S) URLs with no embedded credentials. Parsing and verification MUST NOT dereference/fetch metadata URLs.
- Validate platform and custom nested objects with exact built-in keys plus bounded custom JSON fields.
- Reject unsafe/prototype-sensitive keys, reserved built-in collisions, and secret-bearing field names using the existing document-level secret scan.
- Preserve the V1 safe-integer-only numeric model; floats, NaN, and infinities are invalid.
- Reuse configured maximum nesting, per-string, and aggregate node/document/payload bounds. Add a dedicated metadata entry/byte ceiling only if it can be enforced consistently at construction, JSON parse, and CBOR parse boundaries.
- Deep-clone and freeze the normalized metadata so caller-owned objects cannot mutate a draft or parsed document after validation.

Validation MUST occur in `validateLicensePayloadV1()` and therefore apply consistently to drafts, JSON parsing, CBOR parsing, issuer input, and canonicalization. No validation-only path may accept a shape that the canonical payload path rejects.

## 5. Encoding and cryptographic behavior

All metadata values are ordinary JSON-compatible payload values. The current `v1PayloadToCborWire()` mapping converts only schema-defined public-key/signature byte fields; metadata strings and values remain ordinary CBOR text, integers, arrays, maps, booleans, and null. No metadata URL fetch, Base64 heuristic, custom CBOR tag, or non-JSON in-memory type is introduced.

Because `payload.metadata` is part of the canonical payload map:

- It is included in the issuer's canonical payload signature and payload digest.
- It is included in the finalization-attestation payload digest.
- JSON and deterministic-CBOR representations MUST round-trip to the same normalized metadata.
- Changing, removing, or replacing metadata after issuance MUST result in issuer-payload signature failure.
- The metadata is authenticated as issuer-supplied descriptive content, but metadata values are not independent trust anchors and do not authorize code execution or entitlements.

## 6. Versioning and compatibility

The repository's V1 schema is still an implementation candidate and has not been frozen. Add `metadata` now as an optional field in the V1 payload schema before that freeze.

New SDK versions MUST continue to accept existing V1 payloads without `metadata`. Strict older SDK versions that do not recognize the new property may reject newly issued payloads containing it as an unsupported field; they MUST fail closed rather than ignore an unknown signed top-level claim. This is a one-way reader-compatibility boundary, not a reason to relax exact-key validation.

After MJKLIC V1 is frozen/released, additions to the signed payload schema require an explicit new payload schema version or protocol decision. Do not silently add further top-level fields to a frozen V1 schema.

## 7. Tests

Required coverage:

- Valid core metadata with only the required nested names.
- Every optional built-in field independently and in combination.
- Optional `platform`, including required `platform.name` when present.
- Generic required/optional custom type contracts and accepted arbitrary JSON custom values.
- Rejection of missing core objects/names, unsupported built-in keys, reserved-key collisions, malformed URLs, credentials in URLs, explicit undefined, accessors, symbols, inherited/prototype-sensitive keys, secret-like names, cycles, sparse arrays, floats, malformed Unicode, excessive depth/string/entry/aggregate size.
- Draft and parsed document immutability after source-object mutation.
- JSON and CBOR round-trip equivalence.
- Real issuer signature verification succeeds with metadata and fails after metadata mutation/removal/substitution.
- Legacy payloads without metadata remain accepted by the new SDK.
- Existing verifier/runtime decisions remain unchanged by metadata presence or values.

No CI workflows or GitHub Actions are introduced by this feature.

## 8. Deferred decisions

- A publisher-specific runtime metadata schema registry is not part of the first SDK implementation. Applications can validate their custom generic fields at their own boundary.
- Metadata is not a policy/entitlement engine, app update mechanism, download manifest, license refresh endpoint, or source of platform compatibility enforcement.
- Embedded logos/icons, MIME sniffing, image codecs, metadata networking, and unsigned outer-document metadata are out of scope for V1.
- The first iteration models one optional platform descriptor. Multiple platform targets can be represented by custom fields or added in a separately versioned schema once concrete requirements exist.
