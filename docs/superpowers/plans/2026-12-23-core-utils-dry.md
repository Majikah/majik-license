# Core Utilities and DRY Refactor Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Consolidate repeated logic under `src/core` and add a safe, typed `majik-license/utils` developer API without changing existing SDK behavior.

**Architecture:** Keep protocol, lifecycle and adapter boundaries intact. Extract pure cross-cutting helpers into focused `src/core/utils` modules, reuse common validation guards, and expose validated builder/parser/inspection helpers through a dedicated barrel and package export.

**Tech Stack:** TypeScript 6, Node.js >=22.12.0, Vitest 5, existing Majik Key/Majik Signature adapters.

**Spec:** `docs/superpowers/specs/2026-12-23-core-utils-dry-design.md`

## Execution status

Implementation and documentation changes are committed on `refactor/core-utils-dry`. The focused test file is present, but the RED/GREEN test cycles and the final npm commands have not been executed in this hosted session because this environment has no repository checkout and cannot resolve GitHub for a local clone. Do not treat these tests as passing until they are run from a local checkout. The plan below leaves those verification steps unchecked.

## Global Constraints

- Preserve all existing public SDK entry points and method behavior.
- Runtime validation remains mandatory for untrusted inputs.
- Parsing and inspection never establish cryptographic trust or usability.
- V1 signed payload canonicalization remains deterministic CBOR.
- Core utility modules must not depend on Majik Signature's algorithm registry; inject the resolver at the adapter boundary.
- No new runtime dependencies and no CI workflow changes.
- Unknown protocol/schema versions fail closed.

## Review Focus

- Non-canonical or malformed Base64url, including padding and invalid trailing bits: reject with typed SDK errors.
- Duplicate algorithm/string entries: preserve explicit existing duplicate semantics at each call site.
- Sparse arrays, accessors, prototype-sensitive keys and undefined fields: retain the current validation guarantees.
- Inspection of pending/finalized documents: report structural lifecycle only and always mark verification as unverified.
- Numeric version strings beyond JavaScript's safe integer range: compare without precision loss; malformed text is not comparable.

---

### Task 1: Shared pure core utilities

**Files:**
- Create: `src/core/utils/encoding.ts`
- Create: `src/core/utils/collections.ts`
- Create: `src/core/utils/serialization.ts`
- Create: `src/core/utils/signers.ts`
- Create: `src/core/utils/digests.ts`
- Create: `src/core/utils/versions.ts`
- Create: `test/unit/core-utils.test.ts`

**Interfaces:**
- `encodeBase64(bytes: Uint8Array): string`
- `encodeBase64Url(bytes: Uint8Array): string`
- `decodeBase64Url(value: unknown, field?: string): Uint8Array`
- `decodeBase64UrlToBase64(value: unknown, field?: string): string`
- `sortUniqueStrings(values: readonly string[]): readonly string[]`
- `equalStringSets(left, right, options?): boolean`, with duplicate handling explicit.
- `stableStringify(value: unknown): string`
- `buildSignerDescriptorFromTrustedKey(trusted, algorithmIds, options?): SignerDescriptorBuildResult`
- `buildSignerDescriptorFromBinding(binding, algorithmIds): SignerDescriptorBuildResult`
- `toExpectedSignerDescriptor(descriptor, resolveKeyIds): ExpectedSignerDescriptor`
- `equalSignerSets(left, right): boolean`
- `hasUniqueStrings(values): boolean`
- `toLicenseDigest(digest: { alg: string; hash: string }): LicenseDigest`
- `equalLicenseDigests(left, right): boolean`
- `compareNumericVersionStrings(left: string, right: string): number | undefined`

- [ ] Write unit tests first for valid/invalid Base64 and Base64url, duplicate-aware string-set behavior, nested stable object ordering, trusted/subject signer descriptor construction and key-size bounds, signer/key ordering, digest mapping, and large dotted-version comparisons.
- [ ] Run `npm test -- test/unit/core-utils.test.ts`; confirm the tests fail because the utility modules/exports do not yet exist.
- [ ] Implement the six focused modules with pure transformations and typed errors. Keep the Majik Signature key-ID resolver as an injected function.
- [ ] Re-run the focused test and the full suite; expected: all new cases pass and existing cases remain green.
- [ ] Commit: `refactor(core): add shared pure utility primitives`.

### Task 2: Reuse validation, encoding and signer logic

**Files:**
- Modify: `src/core/validation/guards.ts`
- Modify: `src/core/validation/payload-validator.ts`
- Modify: `src/core/validation/document-validator.ts`
- Modify: `src/protocol/v1/payload-wire.ts`
- Modify: `src/protocol/v1/activation-receipt.ts`
- Modify: `src/activation/activation-receipt-verifier-v1.ts`
- Modify: `src/adapters/majik-key/majik-key-provider-adapter.ts`
- Modify: `src/adapters/majik-signature/majik-signature-v2-adapter.ts`
- Modify: `src/issuer/majik-license-issuer-v1-service.ts`
- Modify: `src/recipient/majik-license-recipient-v1-service.ts`
- Modify: `src/verifier/majik-license-verifier-v1-service.ts`

**Interfaces:**
- `requireString(value, field, maximumLength): string`
- `requireCanonicalTimestamp(value, field): string`
- `assertNoUndefinedFields(record, field): void`
- Lifecycle services use the shared signer, set, digest and Base64url helpers; their public port contracts remain unchanged.

- [ ] Add/extend guard tests before changing validator call sites.
- [ ] Run the focused validator tests and confirm the new guard tests fail before implementation.
- [ ] Centralize the shared guards; remove duplicate validator-local wrappers.
- [ ] Replace repeated Base64/Base64url, trusted/subject signer descriptor construction, signer normalization/comparison, string-set and digest mapping bodies with the shared pure helpers across lifecycle services, activation verification, and adapters.
- [ ] Preserve the verifier's duplicate rejection and issuer/recipient's current set comparison behavior explicitly.
- [ ] Run `npm run typecheck`, `npm run typecheck:test`, the focused validation/lifecycle tests and `npm test`; expected: no type errors or test failures.
- [ ] Commit: `refactor(core): deduplicate validation and lifecycle helpers`.

### Task 3: Add the public developer utilities API

**Files:**
- Create: `src/core/utils/builders.ts`
- Create: `src/core/utils/parsing.ts`
- Create: `src/core/utils/inspection.ts`
- Create: `src/core/utils/index.ts`
- Modify: `src/index.ts`
- Modify: `package.json`
- Modify: `test/unit/core-utils.test.ts`

**Interfaces:**
- `buildLicensePayloadV1(input, limits?): LicensePayloadV1`
- `createLicenseDraft(input, limits?): MajikLicenseDraft`
- `createLicenseDocumentV1(input, codecs, limits?): MajikLicense`
- `parseLicensePayloadV1(input, limits?): LicensePayloadV1`
- `parseLicenseDocumentV1(input, limits?): MjklicDocumentV1`
- `inspectLicenseDocumentV1(input, limits?): LicenseDocumentInspection`

- [ ] Add tests for draft/document construction, payload/document parsing, and inspection of pending and finalized documents; assert inspection always reports `verificationStatus: "unverified"`.
- [ ] Run the focused tests and confirm missing exports fail before implementation.
- [ ] Implement helpers as thin delegates to existing validators/models; do not repeat schema logic.
- [ ] Export helpers from `src/core/utils/index.ts` and the root TypeScript barrel.
- [ ] Add the `./utils` package export with `types`, `import`, and `default` targets under `dist/core/utils/index`.
- [ ] Run focused tests, typechecks and build; expected: `dist/core/utils/index.d.ts` and `dist/core/utils/index.js` are emitted.
- [ ] Commit: `feat(utils): expose validated license developer helpers`.

### Task 4: Document the new structure and compatibility guarantees

**Files:**
- Modify: `README.md`
- Modify: `docs/ARCHITECTURE.md`
- Create: `docs/superpowers/specs/2026-12-23-core-utils-dry-design.md`
- Create: `docs/superpowers/plans/2026-12-23-core-utils-dry.md`

- [ ] Document the `./utils` entry point, example imports, pure helper responsibilities, and unverified inspection semantics.
- [ ] Document why V1-to-V1 automatic migration is not offered and that real upgrades must define version mapping and signature/re-issuance rules.
- [ ] Check documentation examples against the exported declarations.
- [ ] Run the final manual validation commands: `npm run typecheck`, `npm run typecheck:test`, `npm test`, `npm run build`.
- [ ] Commit: `docs: describe core utilities and DRY architecture`.

## Deferred by design

- Automatic license migration/upgrade: no target protocol/schema version or re-signing contract exists yet.
- Renaming/removing existing public methods or types: unnecessary for this refactor and would create avoidable compatibility risk.
- Adding CI workflows: explicitly out of scope.
