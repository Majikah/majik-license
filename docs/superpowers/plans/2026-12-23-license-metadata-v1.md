# LicenseMetadata V1 — implementation plan

**Status:** Planned next SDK feature. The design is recorded in [the LicenseMetadata V1 proposal](../specs/2026-12-23-license-metadata-v1-design.md). No runtime implementation is included in this planning change.

## Objective

Implement optional, issuer-authenticated `payload.metadata` with typed required/optional software, issuer, application, and platform fields plus JSON-compatible publisher-defined custom fields. Follow the typed generic metadata pattern used by MajikTicket, but keep license metadata inside the signed payload.

## Task 1 — Domain and public API

- [ ] Add `src/core/types/license-metadata.ts`.
- [ ] Define `LicenseMetadataValue`, `LicenseMetadataJSON`, `LicenseSoftwareMetadata`, `LicenseIssuerMetadata`, `LicenseApplicationMetadata`, `LicensePlatformMetadata`, and generic `LicenseMetadata<TRequired, TOptional>`.
- [ ] Use required `software.name`, `issuer.name`, and `application.name`; make `platform` and descriptive/version/build/channel/URL fields optional.
- [ ] Add optional `metadata?: LicenseMetadata` to `LicensePayloadV1`.
- [ ] Export the metadata domain types through `src/core/types/index.ts` and the package root.
- [ ] Add compile-time type-contract tests for required core fields, optional core fields, and app-specific required/optional custom properties.

## Task 2 — Strict runtime validation

- [ ] Add focused metadata validators or a dedicated `validateLicenseMetadata()` used by `validateLicensePayloadV1()`.
- [ ] Permit only the documented built-in fields and validated generic custom JSON values; reserve all built-in names.
- [ ] Enforce required nested objects and required `name` fields, strict URL/text/Unicode validation, safe integers, and existing document limits.
- [ ] Reject accessors, symbols, inherited/opaque values, undefined, cycles, sparse arrays, secret-bearing keys, and prototype-sensitive names.
- [ ] Normalize by cloning and freezing nested values; do not retain mutable caller references.
- [ ] Ensure the same validator is used by draft creation, JSON parsing, CBOR parsing, issuer input, and canonical payload encoding.

## Task 3 — Canonical payload and serialization

- [ ] Add `metadata` to the exact V1 payload allowlist and normalized result in `src/core/validation/payload-validator.ts`.
- [ ] Confirm the generic payload-to-CBOR mapper preserves metadata as ordinary JSON-compatible CBOR values; do not introduce metadata-specific byte tags or URL fetching.
- [ ] Confirm strict JSON serialization and deterministic-CBOR document serialization round-trip the same metadata.
- [ ] Keep metadata only at `payload.metadata`; do not add an unsigned outer document metadata field or metadata mutation API.

## Task 4 — Security and lifecycle tests

- [ ] Add `test/unit/license-metadata.test.ts` for required/optional fields, custom fields, malformed values, bounds, and immutability.
- [ ] Extend payload-validator tests for metadata acceptance/rejection and backwards compatibility with payloads lacking metadata.
- [ ] Add JSON/CBOR round-trip tests covering metadata.
- [ ] Add issuer/verifier integration coverage proving metadata is covered by the issuer signature and tampering/removal/substitution invalidates the license.
- [ ] Verify metadata never changes entitlement, audience, activation, acceptance, subject-proof, or device-proof decisions.

## Task 5 — Documentation

- [ ] Update `MJKLIC_SPEC.md` with the V1 signed metadata field, schema shape, validation limits, and trust semantics.
- [ ] Update `docs/API_SURFACE.md` and README with public types and usage examples.
- [ ] Update `docs/ISSUANCE_LIFECYCLE.md` to show metadata supplied at draft construction and frozen by issuance.
- [ ] Update threat model to clarify authenticated display metadata is still not an independent trust anchor and must not drive authorization.
- [ ] Add a compatibility note: new readers accept legacy payloads without metadata; old strict readers may reject payloads that include the new field.

## Manual validation gate

The repository maintainer runs validation locally. Keep the implementation PR in draft until the maintainer reports the results:

```bash
npm run typecheck
npm run typecheck:test
npm test -- test/unit/license-metadata.test.ts
npm test -- test/unit/payload-validator.test.ts
npm test -- test/unit/factory.test.ts
npm test -- test/unit/verifier-v1.test.ts
npm test
npm run build
```

Do not add CI/GitHub Actions as part of this work. No test, typecheck, or build result is claimed by the planning change.

## Completion criteria

- The public generic types support built-in required/optional properties and publisher-defined required/optional fields.
- Runtime validation is strict, bounded, immutable, and consistent across construction and both serialization paths.
- Metadata is included in the canonical issuer-signed payload; metadata tampering is detected.
- Legacy V1 licenses without metadata still parse and verify.
- Documentation and manual validation results are recorded before the implementation PR is merged.
