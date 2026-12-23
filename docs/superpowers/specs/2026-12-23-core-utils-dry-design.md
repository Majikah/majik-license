# Core utilities and DRY refactor design

**Date:** 2026-12-23  
**Status:** Proposed implementation baseline  
**Scope:** Internal duplication reduction and additive public `./utils` entry point.

## Intent

Simplify MajikLicense without removing protocol context, lifecycle features, security checks, or existing public entry points. Shared, protocol-neutral logic belongs under `src/core`; small pure functions should own deterministic transformations and comparisons. The new `src/core/utils/index.ts` is the discoverable utility barrel for SDK consumers and internal modules.

## Existing design to preserve

The current boundaries are useful and remain intact:

- `core`: domain types, limits, validation, immutable models, codecs and common primitives.
- `protocol`: protocol dispatch and version-specific payload/wire semantics.
- `factory`: validated construction and JSON/CBOR parsing facade.
- `issuer`, `recipient`, `verifier`: separate lifecycle/security responsibilities.
- `adapters`: Majik Key and Majik Signature integration.
- `runtime`, `activation`, `revocation`, `provisioning`, `cli-core`: independent capabilities.

The SDK's current security model is non-negotiable: parsing and inspection never imply issuer trust, signature validity, finalization, activation, or entitlement usability. Runtime validation remains mandatory at untrusted-data boundaries. V1's deterministic-CBOR wire mapping continues to convert only schema-defined public-key fields.

## Approaches considered

1. **Compatibility-first core consolidation (chosen).** Extract duplicated protocol-neutral helpers into small pure modules under `src/core/utils`, centralize common validation guards, and have issuer/recipient/verifier/wire code consume those helpers. Add payload/document construction, parsing and unverified inspection helpers through the `./utils` export. Keep service and protocol responsibilities where they are. This achieves DRY with the smallest semantic and compatibility risk.
2. **Utilities-only additive layer.** Add `./utils` wrappers but leave existing duplicated helpers in place. This is less invasive but fails the explicit DRY requirement and creates parallel implementations.
3. **Aggressive flattening/rewrite.** Fold factories, services, adapters and protocol code into fewer modules. This makes file counts smaller at the cost of coupling protocol versions, cryptographic adapters and lifecycle policy; it risks losing context and behavior and is rejected.

## Design

### Shared pure helpers

Create focused modules under `src/core/utils`:

- `encoding.ts`: canonical standard Base64 and unpadded Base64url encode/decode/conversion. Invalid input raises the SDK's typed input error; wire decoding preserves its existing parse-error boundary for non-byte CBOR values.
- `collections.ts`: deterministic string-set comparison and sorted unique strings. Duplicate handling is explicit so existing issuer/recipient behavior and verifier strictness remain unchanged.
- `serialization.ts`: deterministic JSON stringification for JSON-compatible values, used only for stable comparisons—not as a replacement for the normative CBOR signature format.
- `signers.ts`: build signer descriptors from trusted key records or subject bindings, normalize descriptors and compare signer sets. The algorithm-ID resolver is injected so core remains independent of Majik Signature's registry.
- `digests.ts`: map a Majik Signature hash JSON value into the protocol's `LicenseDigest` and compare digests.
- `versions.ts`: compare dotted numeric version strings without lossy JavaScript-number conversion; malformed or unsupported version text returns `undefined`.

Add shared `requireString`, `requireCanonicalTimestamp`, and `assertNoUndefinedFields` guards to `core/validation/guards.ts` and use them from both validators.

### Developer utilities

The `src/core/utils/index.ts` barrel exposes:

- `buildLicensePayloadV1`, `createLicenseDraft`, and `createLicenseDocumentV1` for validated payload and immutable model construction.
- `parseLicensePayloadV1` and `parseLicenseDocumentV1` for structural parsing/normalization with optional limits.
- `inspectLicenseDocumentV1` for a validated, immutable metadata summary explicitly marked `verificationStatus: "unverified"`.
- The pure encoding, collection, signer, digest and version helpers above.

These functions delegate to existing validators/models; they must not reimplement schema rules. Document and payload parsing remain distinct from cryptographic verification.

### Migration and upgrade policy

Do not add a fake or automatic V1-to-V1 migration. No later protocol/schema version currently exists, and rewriting a signed V1 payload invalidates its issuer signature and finalization attestation. Migration/upgrade APIs will be added only with a concrete target version, explicit field mapping, and a re-issuance/re-signing policy. Unknown versions continue to fail closed through the protocol dispatcher.

### Compatibility and packaging

- Preserve current public methods, type names and root exports.
- Add `"./utils"` with the requested `dist/core/utils/index` declaration/import/default targets.
- Do not add dependencies, CI workflows, or crypto shortcuts.
- Internal modules import focused utility files directly rather than importing their own barrel, avoiding circular dependencies.

## Validation

Add focused Vitest coverage for encoding canonicality, duplicate-aware set equality, stable JSON ordering, signer normalization, digest mapping, numeric version comparison, constructors/parsers, and unverified inspection. Retain all existing lifecycle, protocol, serialization, CLI, adversarial parsing and type-contract tests. Required manual commands remain `npm run typecheck`, `npm run typecheck:test`, `npm test`, and `npm run build`.
