# LicenseMetadata V1 — corrected implementation plan

**Status:** Planned next SDK feature. This corrected plan supersedes the earlier proposal to place metadata in the signed payload. Runtime implementation is not included in this planning change.

## Objective

Implement optional, display-only `LicenseMetadata` on the outer MJKLIC V1 document, following MajikTicket's TicketMetadata pattern. Metadata is unsigned, replaceable, excluded from the canonical payload and all crypto digest scopes, and cannot influence authorization.

## Task 1 — Domain and public API

- [x] Add `src/core/types/license-metadata.ts`.
- [x] Define `LicenseMetadataValue`, `LicenseMetadataJSON`, `LicenseSoftwareMetadata`, `LicenseIssuerMetadata`, `LicenseApplicationMetadata`, `LicensePlatformMetadata`, and generic `LicenseMetadata<TRequired, TOptional>`.
- [x] Require software/issuer/application objects and their `name`; platform remains optional but requires `name` when present.
- [x] Add optional `metadata?: LicenseMetadata` to `MjklicDocumentV1`, never to `LicensePayloadV1`.
- [x] Add optional metadata storage and immutable `withMetadata()` support to `MajikLicenseDraft`.
- [x] Expose safe metadata access and immutable `MajikLicense.withMetadata(metadata | undefined)`; replacement/removal retains identical payload and proof bundle.
- [x] Add a backwards-compatible draft/factory metadata option or method without wrapping or renaming existing payload inputs.
- [x] Export metadata types and validators through the core type/validation barrels and package root.
- [x] Add compile-time type-contract tests for built-in fields and application-required/optional custom fields.

## Task 2 — Strict runtime validation and snapshots

- [x] Add `src/core/validation/license-metadata-validator.ts` (or equivalently named focused module) and `validateLicenseMetadata()`.
- [x] Validate metadata at the outer document boundary; keep `validateLicensePayloadV1()` and canonical payload validation metadata-unaware.
- [x] Permit only documented built-in fields and bounded custom JSON fields; reserve every built-in key.
- [x] Enforce required core names, optional text/URL rules, Unicode validity, safe integers, and document/metadata limits.
- [x] Reject accessors, symbols, inherited/opaque values, explicit undefined, cycles, sparse arrays, secret-bearing keys, and prototype-sensitive names.
- [x] Deep-clone/freeze all nested metadata values; expose a safe detached snapshot.
- [x] Reuse secret-field scanning and aggregate document bounds for outer metadata.

## Task 3 — Lifecycle preservation

- [x] Carry draft metadata into the newly issued outer document without adding it to the signed payload.
- [x] Preserve incoming metadata in recipient acceptance.
- [x] Preserve current-pending metadata during acceptance collection; never replace it from recipient response data.
- [x] Preserve metadata during finalization and generated-key issuance.
- [x] Ensure immutable `withMetadata()` works on pending and finalized documents and permits explicit removal.

## Task 4 — Outer JSON/CBOR serialization only

- [x] Add `metadata` to the exact outer-document allowlist and normalized result in `validateLicenseDocumentV1()`.
- [x] Update `MajikLicenseV1WireMapper.documentToWire/documentFromWire` to encode/decode metadata at the document level.
- [x] Keep `LicensePayloadV1`, `v1PayloadToCborWire()`, canonical payload bytes, issuer signatures, and finalization statements unchanged.
- [x] Confirm strict JSON and deterministic-CBOR round trips preserve metadata without byte/tag heuristics or URL fetching.
- [x] Do not add an unsigned metadata field inside proofs, signatures, or payload claims.

## Task 5 — Security and lifecycle tests

- [x] Add `test/unit/license-metadata.test.ts` for schema, custom fields, rejection rules, limits, snapshots, and `withMetadata()`.
- [x] Extend document-validator tests for optional outer metadata and backwards compatibility.
- [x] Add JSON/CBOR document round-trip tests.
- [x] Add issuer/verifier tests proving payload digest, issuer signature, envelope seal, finalization attestation, and verification status are unaffected by metadata changes.
- [x] Add lifecycle tests for draft issuance, recipient acceptance, collection, generated-key issuance, and finalization metadata preservation.
- [x] Verify metadata never changes entitlement, audience, activation, acceptance, subject-proof, device-proof, revocation, or authorization decisions.

## Task 6 — Documentation

- [x] Update `MJKLIC_SPEC.md` to define outer-document `metadata` as optional, unsigned, replaceable, and excluded from every authenticated/digest scope.
- [x] Update `docs/API_SURFACE.md` and README with public types and usage examples.
- [x] Update `docs/ISSUANCE_LIFECYCLE.md` to explain draft/document metadata preservation and post-issuance replacement.
- [x] Update the threat model to state that display values, including metadata.issuer, are untrusted and cannot be shown as independently verified identity.
- [x] Add a compatibility note for strict older readers that reject the new outer field.

## Manual validation gate

The repository maintainer runs validation locally. Keep the implementation PR in draft until the maintainer reports the results:

```bash
npm run typecheck
npm run typecheck:test
npm run audit:types -- --write
npm run audit:types:check
npm test -- test/unit/license-metadata.test.ts
npm test -- test/unit/document-validator.test.ts
npm test -- test/unit/factory.test.ts
npm test -- test/unit/verifier-v1.test.ts
npm test
npm run build
```

Do not add CI/GitHub Actions as part of this work. No test, typecheck, or build result is claimed by the planning change.

## Completion criteria

- The typed metadata contract exposes required built-in fields and application-specific required/optional generic fields.
- Metadata is strictly validated, bounded, deeply snapshotted, and replaceable through immutable APIs.
- Metadata is carried only on the outer document and serialized through JSON/CBOR without entering the signed payload.
- Metadata changes/removal do not alter payload signatures, payload digests, envelope seals, finalization attestations, or verifier authorization results.
- Existing documents without metadata continue to parse and verify.
- Documentation and maintainer-run validation results are recorded before implementation PR merge.
