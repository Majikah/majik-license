# MajikLicense TypeScript Type-Safety Audit — Baseline

**Status:** Batches 1–4 are merged in PRs #31–#34. Batch 5 (CLI/provider and public contracts, including lifecycle test-coverage close-out for Issue #20) is in progress on `refactor/type-safety-cli-and-lifecycle-coverage`. A compiler-backed inventory runner is included; its generated report and final remediation review remain pending maintainer execution.  
**Tracking:** [Issue #23](https://github.com/Majikah/majik-license/issues/23).  
**Baseline:** `main` at `9eab77b898a65331996f0476fbfebed63929ba5a132183c5c54e1dd8e3c97388` (after Phase 6 PR #29 was merged).

## 1. Scope and method

The initial inventory enumerated **103 TypeScript source files** under `src/`, across the activation, adapter, CLI, core, device, factory, format, issuer, protocol, provisioning, recipient, revocation, runtime, serialization, and verifier modules.

The first pass was a source-text scan for:

- Explicit `any` and `unknown` type markers.
- Broad `Record<string, unknown>` / `Record<string, any>` usage.
- `as unknown as` double assertions.
- Other `as Type` assertions.
- Non-null assertions.
- Obvious source-level suppression directives.

Representative high-risk sites were then read in context to distinguish conversion shortcuts from intentional trust-boundary validation.

**Limitations:** this is a lexical baseline, not a TypeScript compiler-API/AST report. It does not prove the absence of inferred `any`, evaluate all generic instantiations, or establish whether each assertion is actually unsafe. Counts below are pattern hits from the initial scan and are starting points for manual review, not defects by definition. A later batch should add a compiler/AST-backed inventory where it materially improves precision.

## 2. Baseline findings

### Compiler configuration

- `strict: true` is enabled in `tsconfig.json`; build and test configurations extend it.
- `skipLibCheck: true` is enabled.
- No dedicated type-lint or compiler-API audit command is currently part of the package scripts.
- `test/type-contracts.test.ts` already provides eight public API/type-contract test cases covering root exports, lifecycle method returns, activation policy separation, generated-key provisioning, CLI validation summaries, activation receipts, callback preservation, and acceptance-policy discrimination.

The initial source scan did not identify a direct `any` annotation. Because the scan is not AST-backed, this is a preliminary finding rather than a final acceptance claim. The existing strict compiler mode should continue to guard implicit-any regressions.

### `unknown` usage

`unknown` is present in several important and generally appropriate boundaries:

- Untrusted JSON/CBOR and document inputs: `src/serialization/json/strict-json-codec.ts`, `src/core/cbor/cbor-x-codec.ts`, `src/core/model/majik-license-draft.ts`, and `src/factory/majik-license-factory.ts`.
- Runtime validators and wire parsers: `src/core/validation/guards.ts`, `src/core/validation/payload-validator.ts`, `src/core/validation/document-validator.ts`, and `src/protocol/v1/*`.
- Dynamic host/provider loading: `src/cli.ts` and `src/cli-core/lifecycle.ts`.
- Error causes and catch boundaries: `src/core/errors/base.ts` and CLI error normalization.
- Generic callback preservation: `src/runtime/types.ts` and `src/runtime/majik-license-runtime.ts`.

These usages must not be mechanically replaced with `any` or prematurely narrowed types. The target is a deliberate conversion from untrusted `unknown` to a validated domain type, with runtime checks retained.

### Double assertions

The initial scan identified **38 source lines containing `as unknown as` across 11 modules**. The main clusters are:

| Area | Representative locations | Audit focus |
|---|---|---|
| Majik Signature V2 adapter | `src/adapters/majik-signature/majik-signature-v2-adapter.ts:393,475,630,647,693` | Model the external SDK's `toJSON()` result and the MJKLIC envelope/Cbor conversion as explicit adapter boundaries. |
| Signature CBOR wire codec | `src/adapters/majik-signature/v2-cbor-wire-codec.ts:75,93,106` | Validate and map external CBOR objects into precise local wire types. |
| V1 document and payload wire mapping | `src/protocol/v1/wire.ts:35,50,88,105`; `src/protocol/v1/payload-wire.ts:68,102` | Construct `CborValue` and document/payload types through typed recursive mappers rather than asserting compatibility. |
| Payload/document validation | `src/core/validation/payload-validator.ts:37,102`; `src/core/validation/document-validator.ts:131,172` | Preserve shape checks while returning explicitly constructed validated domain values. |
| Lifecycle services | `src/issuer/majik-license-issuer-v1-service.ts`, `src/recipient/majik-license-recipient-v1-service.ts`, `src/verifier/majik-license-verifier-v1-service.ts` | Separate third-party envelope conversion from local domain and canonical-statement representations. |
| Activation receipt parsing | `src/protocol/v1/activation-receipt.ts:68`; related verifier parsing in `src/activation/activation-receipt-verifier-v1.ts` | Give receipt statements and CBOR conversion an explicit, validated mapping. |

The exact line references may move as the audit proceeds. A double assertion is a review signal, not proof of a bug: a justified third-party boundary may retain a narrow, documented assertion after its input and output contracts are verified.

### Other assertion and narrowing hotspots

- `src/core/validation/payload-validator.ts:18-155` validates untrusted records and then uses direct assertions for entitlement, subject, acceptance, activation, proof-policy, and timestamp fields. Prefer typed parser helpers or assertion functions that narrow the specific validated shape.
- `src/activation/activation-receipt-verifier-v1.ts:120-231` validates receipt fields and then repeats many string assertions while constructing the final statement. A typed field parser can make the validation-to-domain transition clearer.
- `src/cli.ts:27-81` dynamically imports a host module, reads its exports as records, and narrows command handlers. Keep this as an untrusted plugin boundary, but strengthen the function-signature checks and isolate any unavoidable module-shape assertion.
- `src/core/limits.ts:44-53` uses casts around number and key narrowing after runtime checks. Review whether a generic key/value helper can preserve the relation without repeated assertions.
- Non-null assertions occur in array/index paths such as `src/core/cbor/strict-preflight.ts`, issuer/recipient services, and the verifier. Some follow preceding cardinality checks; review each for a local invariant or replace it with an explicit guard so the proof is visible to the type checker.
- Dynamic `Record<string, unknown>` values are used in parsing, normalization, and comparison helpers. Keep them at dynamic object boundaries and avoid allowing them to leak into domain services.

## 3. Remediation progress

### Batch 1 — Validated domain construction

**Implementation:** Merged in PR #31. The changes cover:

- `src/core/validation/payload-validator.ts`: parse issuer, subjects, key bindings, entitlements, constraints, policies, validity, revocation, relationships, and extensions into explicit immutable domain objects. The validator no longer returns untrusted records through double assertions or repeats primitive casts after validation.
- `src/core/validation/document-validator.ts`: construct finalization statements/digests and the proof bundle explicitly; clone and freeze signature-envelope and signature JSON objects before exposing them as domain data.
- `src/activation/activation-receipt-verifier-v1.ts`: construct the activation statement, authority descriptor, digest, and recipient binding from narrowed fields; clone/freeze the signature object before calling the signature adapter.
- `src/core/validation/guards.ts`: add reusable immutable JSON-object cloning and explicit JSON-object narrowing helpers.

The public domain shape and protocol semantics are intended to remain unchanged. Runtime validation is retained, with explicit rejection of undefined record fields and detached immutable snapshots at the validation boundary. V1 payload/document CBOR wire mapping was remediated in Batch 2. Activation-receipt wire conversion and remaining JSON/CBOR codec hotspots remain separately reviewable.

**Regression coverage added:** payload nested-value detachment/freezing, document signature-envelope detachment/freezing, and rejection of inherited properties on activation-receipt signature data.

**Validation status:** PR #31 was merged by the maintainer after their manual validation.


### Batch 2 — Serialization and protocol wire mappings

**Implementation:** merged in PR #32.

- `src/protocol/v1/payload-wire.ts`: introduce a recursive, runtime-checked conversion from validated JSON-shaped/domain values to `CborValue`; explicitly clone byte strings and preserve string-keyed CBOR maps. Remove the payload wire mapper's domain-to-CBOR double assertions.
- `src/protocol/v1/wire.ts`: route finalization/document wire objects through the checked CBOR-value builder. Decoded payload/document values remain `unknown` until `validateLicenseDocumentV1` constructs the domain object; remove the wire mapper's payload/document/finalization double assertions.
- `src/serialization/json/strict-json-codec.ts`: traverse narrowed JSON objects with `Object.entries`, removing an unnecessary object assertion and non-null assertion while retaining parser validation.
- `test/unit/v1-wire.test.ts`: add focused coverage for detached byte strings, string-keyed map preservation, unsafe numeric values, and accessor rejection.

This batch is intentionally limited to local serialization and protocol mapping. Majik Signature SDK conversion assertions remain for Batch 3, where the external cryptographic adapter boundary can be modeled and reviewed separately. No wire-format or protocol-byte changes are intended.

**Validation status:** Merged by the maintainer in PR #32. No claim is made here about commands not reported in the PR conversation.


### Batch 3 — Cryptographic adapter boundaries

**Implementation:** merged in PR #33.

- `src/core/cbor/value.ts`: add a shared recursive converter from unknown external SDK values to `CborValue`. It validates safe integer and string bounds, plain-object/data-property shape, dense arrays, text-only map keys, supported byte strings, cycle/depth/node bounds, and copies byte arrays.
- `src/protocol/v1/payload-wire.ts`: reuse the shared CBOR converter rather than maintaining a protocol-local implementation.
- `src/adapters/majik-signature/sdk-data.ts`: validate, detach, and freeze SDK-produced JSON values; require V2 envelope output to declare `version: 2`.
- `src/adapters/majik-signature/v2-cbor-wire-codec.ts`: remove assertions on SDK CBOR decoder, `toJSON()`, and `toCBOR()` results by passing them through checked local converters.
- `src/adapters/majik-signature/majik-signature-v2-adapter.ts`: remove double assertions from envelope/signature outputs and finalization-statement conversion; narrow seal data before exposing it; resolve signer algorithm identifiers from the actual registered required set rather than asserting a string to `KeyId`.
- `src/adapters/majik-key/majik-key-provider-adapter.ts`: explicitly type algorithm-registry results and remove a redundant literal assertion.
- `test/unit/crypto-adapters.test.ts`: cover JSON detachment/freezing, V2 version enforcement, accessor rejection, CBOR byte-array detachment, text-only maps, cycle rejection, and safe-integer enforcement.

The external SDK remains the owner of its V2 cryptographic object schemas. The local adapter now validates JSON/CBOR representations before returning them to the MJKLIC domain, instead of assuming the SDK's inferred return types satisfy local contracts. No algorithm selection, signing bytes, domain separation, key handling, or protocol wire semantics are intentionally changed.

**Validation status:** Merged by the maintainer in PR #33. This report does not claim execution of commands whose results were not explicitly recorded.


### Batch 4 — Lifecycle service contracts

**Implementation:** merged in PR #34.

- `src/adapters/majik-signature/key-ids.ts`: add one checked conversion from public algorithm identifier strings to the `KeyId` union returned by the Majik Signature registry. Empty, unsupported, and duplicate identifiers fail rather than being asserted into the key type.
- `src/issuer/majik-license-issuer-v1-service.ts`: use checked algorithm identifiers for MajikKey operations and expected-signer construction; replace SDK envelope `toJSON()` double assertions with detached, validated V2 envelope snapshots; convert acceptance statements through the shared CBOR value mapper; remove unchecked stable-record and array/index assertions.
- `src/recipient/majik-license-recipient-v1-service.ts`: apply the same checked signer/key/envelope/CBOR conversions; remove the trusted-issuer non-null assertion and guard the mandatory issuer record explicitly.
- `src/verifier/majik-license-verifier-v1-service.ts`: construct expected signer types through registry-resolved KeyIds; validate SDK envelope JSON and narrow seal/hash fields explicitly; keep finalization attestation types from the validated document contract; remove repeated casts and subject/binding/index non-null assertions.
- `test/unit/lifecycle-type-safety.test.ts`: prove registry-backed identifier mapping retains requested order and rejects empty, duplicate, and unregistered values.

The changes are service-boundary typing and explicit invariant checks only. The existing issuer trust, exact signer allowlist, algorithm-set, acceptance-counting, timestamp/expiry, signature verification, seal, finalization, and activation decision rules are intended to remain unchanged. No public service-port signature or protocol semantics are intentionally changed.

**Validation status:** PR #34 was merged by the maintainer. No individual command output was reported in this audit; this document does not infer a successful test/typecheck/build run from the merge alone.


### Batch 5 — CLI/provider and lifecycle test contracts

**Implementation in progress:** proposed on `refactor/type-safety-cli-and-lifecycle-coverage`.

- `src/activation/activation-receipt-verifier-v1.ts`: expose `parseActivationReceiptV1(unknown)` as the structural validation boundary; enforce exact receipt keys/version, construct the typed statement, and clone/freeze the authority signature JSON before a typed receipt reaches verification.
- `src/cli-core/lifecycle.ts`: route detached activation-receipt files through the validated parser instead of asserting decoded JSON to `ActivationReceiptV1`; narrow verifier, issuer, and recipient resolver outputs through guarded callable-property checks.
- `src/cli.ts`: remove broad module-record and provider-factory assertions; inspect dynamically imported module exports as unknown values, verify every required command handler, and invoke an explicitly checked factory.
- `test/cli/provider.test.ts`, `test/cli/lifecycle.test.ts`, and `test/cli/verification.test.ts`: cover non-function provider exports, incomplete resolver facades, and malformed activation receipt JSON rejected before verifier invocation.
- `test/type-contracts.test.ts`: assert the exported CLI handler, provider-module, main-option, and generic `CliResult` contracts, including invalid result combinations.
- `scripts/type-safety-audit.mjs` and the `audit:types` package command: add a TypeScript compiler-API inventory for explicit/inferred `any`, explicit `unknown`, broad records/index signatures, type assertions, double assertions, and non-null assertions. Run with `npm run audit:types`; add `-- --write` to generate `docs/TYPE_SAFETY_AUDIT_AST.md`.
- `test/SCENARIO_MATRIX.md` and `CHECKLIST.md`: map the Issue #20 lifecycle coverage areas, including concurrent in-memory activation reservation/consumption contract coverage, and add the additional CLI/provider boundary cases.

The CLI handler signatures and runtime lifecycle policy are intended to remain unchanged. The receipt parser adds explicit structural validation before verification; it does not establish authority trust, verify cryptographic signatures, or consume activation state. The scenario matrix maps existing repository-owned test coverage and does not claim production host adapters, independent interoperability, sustained fuzzing, or external security review.

**Validation status:** The assistant has not run TypeScript, Vitest, the AST audit, or the build. Maintainer-run validation remains required. The compiler-backed runner is included but its output has not yet been generated or reviewed.

## 4. Priority map for remediation PRs

1. **Validated domain construction:** strengthen shared guards and the payload/document/activation validators. This is the foundation because later services depend on the domain values produced here.
2. **Serialization and protocol wire types:** replace avoidable casts in JSON/CBOR codecs and V1 wire mappers with typed recursive conversion helpers. Runtime rejection of malformed or unsupported values must remain unchanged.
3. **Cryptographic adapter boundaries:** define narrow, explicit local representations for Majik Signature V2 `toJSON()`, signatures, signer descriptors, and envelope wire data. Any third-party assertion that remains must be localized and documented.
4. **Issuer, recipient, activation, and verifier services:** consume the stronger types from the previous batches and remove repeated casts/non-null assertions where the invariant can be represented directly.
5. **CLI/provider and lifecycle test contracts:** validate detached receipt input, narrow dynamic providers, check public CLI contracts, and align the CLI tests with the Issue #20 matrix.
6. **Audit closure:** run/review the compiler-backed inventory, remediate remaining repository-owned findings, document justified residual `unknown`/assertions, and record maintainer-run typecheck, tests, and build.

## 5. Non-goals and security constraints

- Do not replace `unknown` with `any` to make code compile.
- Do not remove runtime validation for JSON, CBOR, filesystem, CLI, network, or provider data.
- Do not cast untrusted input directly into domain types.
- Do not change protocol bytes, serialization behavior, cryptographic policy, or public runtime semantics as a side effect of type cleanup.
- Keep any unavoidable third-party casts isolated in a small adapter and explain why their types cannot be expressed directly.
- Do not add CI/GitHub Actions as part of Issue #23. Validation remains manual as requested.
- Do not describe an inventory pass as completion of the repository-wide audit.

## 6. Baseline exit criteria

- [x] Enumerate the complete current `src/**/*.ts` source-file set (103 files).
- [x] Record the initial lexical findings and high-priority module clusters.
- [x] Separate legitimate untrusted-boundary `unknown` usage from candidate narrowing/conversion improvements.
- [ ] Complete AST/compiler-backed inventory of explicit and inferred `any`, assertions, index signatures, and non-null assertions.
- [ ] Complete the remediation batches and add targeted type-contract/runtime regression coverage.
- [ ] Document justified residual exceptions and maintainer-run validation results.

This document records the starting point for the audit. It is not a claim that the SDK is already fully type-safe or that every pattern listed should be removed.
