# MajikLicense API Surface

**Status:** Phase 1 API/domain scaffold complete; Phase 2 serialization integrated; Phase 3 crypto adapters and issuer/recipient V1 lifecycle services are implemented; Phase 4 now includes the concrete V1 verifier, provider-backed `verify` / `entitlements` CLI handlers, and a concrete detached activation-receipt verifier that requires an `ActivationStateProvider` for challenge consumption and seat-state enforcement. Local validation is pending. Issuer and activation-authority trust are resolved independently from license and receipt contents. The host supplies the durable transactional store and authoritative seat configuration. Revocation responses are bound to the signed reference and checked for freshness (five-minute default, configurable up to 24 hours); the host still owns the authenticated revocation source and any offline policy. Issuer delegation, activation-time first-key enrollment, production durable state storage, and authenticated device registration/platform adapters remain open. Pre-issuance subject-key enrollment is implemented in the SDK; publishers still own account authentication and production durable/shared challenge storage. V1 subject-session proof statement generation, detached signing, verifier enforcement, and replay-state provider contracts are implemented. Phase 5 now adds registered-device session proof statement/signing helpers, independent subject-scoped registry and durable challenge-state contracts, detached verifier enforcement, combined challenge preparation, and per-operation runtime evidence refresh. Production registry/replay storage, platform secure-storage, and attestation adapters remain host/platform work.

## Package entrypoints

| Entry | Purpose |
|---|---|
| `majik-license` / package root | Public SDK classes, models, types, validators, protocol and adapter contracts |
| `majik-license/cli` | Commander program factory and runner |
| `majik-license/protocol` | Version-neutral protocol handler and dispatcher |
| `majik-license/protocol/v1` | MJKLIC V1 protocol-specific contracts and handler |
| `majik-license/cbor` | Deterministic-CBOR codec types and V1 options |
| `majik-license/utils` | Validated builders/parsers, unverified inspection, and shared pure developer helpers |

Package executable aliases are `mjklic` and `majik-license`.

## Utility subpath

Import developer helpers from `majik-license/utils`:

```ts
import {
  createLicenseDraft,
  parseLicenseDocumentV1,
  inspectLicenseDocumentV1,
} from "majik-license/utils";
```

The API delegates construction and parsing to the V1 validators and immutable document model. Inspection exposes the structural lifecycle state and always returns `verificationStatus: "unverified"`; it is not a substitute for `MajikLicenseVerifier`.

The same entry point exports pure helpers for canonical Base64url encoding/decoding, stable string-set and signer-set comparison, normalized digest mapping, deterministic comparison serialization, and dotted numeric-version comparison. It does not supply an automatic V1 migration/upgrade because no target schema exists and modifying a signed payload requires issuer re-issuance.

## Core public classes

| Class | Responsibility | Important boundary |
|---|---|---|
| `MajikLicenseDraft` | Validated unsigned issuer input | Has no issuer proof and grants no rights |
| `MajikLicense` | Protocol-aware root SDK orchestrator for version detection, parsing, dispatch, profile draft creation, and optional issue delegation | Requires injected codecs; an issuer facade is optional; dispatches the declared protocol/schema/container tuple and never falls back |
| `MajikLicenseDocumentV1` / `MajikLicenseRecordV1` | Immutable V1 normalized document model | Structural validation only; parsing is not cryptographic verification |
| `MajikLicenseFactory` | Creates validated generic, single-user, multi-user, and perpetual drafts; parses JSON/CBOR/MJKLIC documents | Requires injected strict JSON and deterministic-CBOR codecs |
| `MajikLicenseIssuer` | `issue`, `issueWithGeneratedRecipientKey`, `collectAcceptance`, and `finalize` facade contracts | Generated-key issuance is guarded to a single-subject draft with acceptance mode `none` and subject proof omitted/`none`; it preserves every claim and returns a separate sensitive provisioning result |
| `MajikLicenseIssuerV1Service` | Concrete V1 issuer port implementation | Signs canonical payloads, creates pending/finalized documents, verifies/merges one new recipient proof, revalidates acceptance policy, seals and signs finalization attestations; depends on configured local issuer identity and injected providers |
| `MajikLicenseRecipient` | `accept` facade for recipient-side acceptance | Requires the authenticated subject, exact application audience, and local key capability |
| `MajikLicenseRecipientV1Service` | Concrete V1 recipient lifecycle port | Resolves independent issuer trust, verifies issuer and prior recipient records, matches the local acceptance binding, and appends one purpose-specific acceptance signature |
| `MajikLicenseVerifier` | Detailed, boolean and throwing verification facade | Verifies finalized licenses and exposes subject-session, device-only, and combined required-proof challenge preparation; pending documents are rejected unconditionally |
| `MajikLicenseVerifierV1Service` | Concrete V1 verification port | Resolves issuer trust and registered-device keys independently; verifies issuer/recipient/session/device signatures, exact algorithms, finalization, validity/context, stateful activation and subject/device challenges, revocation freshness, and critical extensions. Device registry and challenge persistence are injected host providers. |
| `MajikLicenseActivationReceiptVerifierV1` | Concrete detached activation receipt verifier | Resolves authority keys independently, verifies the canonical statement and exact bindings/signature, then requires atomic challenge consumption and seat activation through `ActivationStateProvider`; fails closed on replay or state-provider failure |
| `SubjectSessionProofStateProvider` | Subject-session challenge state port | Issues context-bound 32-byte nonce challenges and atomically consumes verified proof digests; production durable/shared persistence is host-owned |
| `MajikLicenseRuntime` | Verifier-backed entitlement checks and protected callback wrapper | Accepts `verificationOptionsProvider` to refresh current context and short-lived proof evidence on each verification operation; defense in depth only, not a DRM guarantee |
| `MajikLicenseProtocolDispatcher` | Resolves one protocol/schema/container handler tuple | Unknown versions fail closed; no fallback |
| `MajikLicenseV1Handler` | V1 validation and canonicalization boundary | Uses the injected V1 canonicalizer |
| `CborXDeterministicCodec` | Concrete RFC 8949 core-deterministic CBOR encoder/decoder with strict preflight | The preflight scanner rejects duplicates before cbor-x can normalize them; no tags or records are accepted |
| `StrictJsonCodecV1` | Concrete duplicate-key-aware JSON parser and serializer | JSON remains secondary interchange, not the signed binary representation |
| `MajikLicenseV1CborWireCodec` | V1 document-to-CBOR wire codec | Used by the V1 protocol handler, factory parser, immutable document model, and `.mjklic` container |
| `MajikSignatureV2CborWireCodec` | Versioned Majik Signature V2 envelope/record conversion for MJKLIC | Uses the dependency's own V2 schema and byte-field mapping; temporary dependency-native encoding is never emitted as `.mjklic` bytes |
| `MajikKeyProviderAdapter` | Concrete `MajikKeyProvider` implementation | Resolves an authenticated subject to a local Majik Key handle; emits public bindings and local raw proof signatures only |
| `MajikSignatureV2Adapter` | Concrete `MajikSignatureAdapter` implementation | Creates/appends purpose-domain V2 records, signs detached session proofs, verifies envelope/detached records against externally expected signer descriptors, seals envelopes, and signs finalization statements; supports verification-only construction |

## Protocol-aware root orchestrator

`src/majik-license.ts` is the main programmatic API. Configure one root instance with the required strict JSON and deterministic-CBOR codecs; V1 is registered automatically and additional protocol handlers can be supplied as they are implemented.

```ts
import {
  MajikLicense,
  CborXDeterministicCodec,
  StrictJsonCodecV1,
} from "@majikah/majik-license";

const sdk = new MajikLicense({
  codecs: {
    cbor: new CborXDeterministicCodec(),
    json: new StrictJsonCodecV1(),
  },
});

// Object and JSON representations remain normalized JSON data.
const fromJson = sdk.parseJSON(jsonText);
const fromObject = sdk.fromJSON(document);

// The V1 model emits the normative byte-oriented CBOR representation.
// toBytes() is the .mjklic file representation and equals toCBOR().
const licenseBytes = fromObject.toBytes();
const fromBinary = sdk.deserialize(licenseBytes);
const fromCbor = sdk.fromCBOR(licenseBytes);

// Version inspection accepts parsed document objects and immutable models.
const version = MajikLicense.getProtocolVersion(fromJson);
const descriptor = MajikLicense.getProtocolDescriptor(fromBinary);

// Explicit protocol-specific access remains available.
const legacyV1 = sdk.v1.fromJSON(document);
```

The current default is `MajikLicense.currentProtocolVersion === 1`. The `v1` namespace exposes V1-specific draft and parser operations. The root does not guess a protocol from a failed parser: it reads the declared version tuple, selects one registered handler, and lets that handler validate and create its model. Missing, malformed, or unsupported declarations fail closed.

Each `MajikLicenseDocumentModel` carries the `MAJIK_LICENSE_DOCUMENT_MODEL` runtime brand and an immutable, frozen `protocolDescriptor`. The root validates that model descriptor against the source tuple after `createModel()` returns. New handlers implement the shared `ProtocolHandler` contract and provide `createModel()` for their own version-specific immutable model; handler methods are snapshotted when registered. A future protocol therefore does not need to reuse the V1 document type.

The old V1 document model is exported explicitly as `MajikLicenseDocumentV1` and `MajikLicenseRecordV1`; `MajikLicense` at the package root is now the orchestrator.

### License profile shortcuts

The root orchestrator and its explicit `v1` facade expose three validated creation helpers:

- `createSingleUserLicenseDraft({ ..., subject })` creates a draft containing exactly one subject.
- `createMultiUserLicenseDraft({ ..., subjects })` requires at least two subjects; V1 validation enforces unique subject IDs and the configured maximum.
- `createPerpetualLicenseDraft({ ..., subjects, validity })` creates a one-or-many-subject draft whose validity contains `issuedAt` and optional `notBefore`, but no `expiresAt`.

Each helper requires the issuer identity, audience, entitlements, validity, recipient-acceptance policy, and activation policy to be supplied explicitly. It does not invent IDs, dates, default entitlements, expiry windows, or security policy. All constructed payloads pass through the same V1 payload validator and limits as `createDraft()`.

The root can optionally receive an already configured issuer facade:

```ts
const issuingSdk = new MajikLicense({
  codecs: {
    cbor: new CborXDeterministicCodec(),
    json: new StrictJsonCodecV1(),
  },
  issuer: configuredIssuer, // MajikLicenseIssuer facade configured by the host
});

const singleDraft = issuingSdk.createSingleUserLicenseDraft({
  licenseId: "license-user-001",
  issuer: { issuerId: "publisher.example", keyId: "issuer-key", signerId: "issuer-fingerprint" },
  audience: ["com.publisher.desktop"],
  subject: { subjectId: "user-001" },
  entitlements: [{ name: "feature.pro", scope: { kind: "license" } }],
  validity: { issuedAt: "2026-12-23T00:00:00.000Z", expiresAt: "2027-12-23T00:00:00.000Z" },
  acceptancePolicy: { mode: "none" },
  activationPolicy: { mode: "none" },
});

const multiDraft = issuingSdk.createMultiUserLicenseDraft({
  licenseId: "license-team-001",
  issuer: { issuerId: "publisher.example", keyId: "issuer-key", signerId: "issuer-fingerprint" },
  audience: ["com.publisher.desktop"],
  subjects: [{ subjectId: "user-001" }, { subjectId: "user-002" }],
  entitlements: [],
  validity: { issuedAt: "2026-12-23T00:00:00.000Z" },
  acceptancePolicy: { mode: "none" },
  activationPolicy: { mode: "none" },
});

const perpetualDraft = issuingSdk.createPerpetualLicenseDraft({
  licenseId: "license-perpetual-001",
  issuer: { issuerId: "publisher.example", keyId: "issuer-key", signerId: "issuer-fingerprint" },
  audience: ["com.publisher.desktop"],
  subjects: [{ subjectId: "user-001" }],
  entitlements: [],
  validity: { issuedAt: "2026-12-23T00:00:00.000Z" },
  acceptancePolicy: { mode: "none" },
  activationPolicy: { mode: "none" },
});

// One-call creation + issue variants use the same validated draft builders.
const issued = await issuingSdk.issueSingleUserLicense({
  licenseId: "license-user-002",
  issuer: { issuerId: "publisher.example", keyId: "issuer-key", signerId: "issuer-fingerprint" },
  audience: ["com.publisher.desktop"],
  subject: { subjectId: "user-002" },
  entitlements: [],
  validity: { issuedAt: "2026-12-23T00:00:00.000Z" },
  acceptancePolicy: { mode: "none" },
  activationPolicy: { mode: "none" },
});
```

The matching one-call methods are `issueSingleUserLicense()`, `issueMultiUserLicense()`, and `issuePerpetualLicense()`; generic `issue(draft, options?)` remains available. Issue shortcuts require `MajikLicenseOptions.issuer` and delegate to its `issue()` method. The returned document may be pending or finalized according to the signed recipient-acceptance policy: `none` can finalize immediately, while `all` and `threshold` require the remaining acceptance/collection/finalization lifecycle. A perpetual license is an unexpired validity claim, not a promise of irrevocable access; revocation, activation, audience, device, and other signed or runtime policies still apply.

### Phase 2 serialization components

The concrete CBOR codec validates one top-level data item before decoding, including preferred integer/length widths, bytewise deterministic map ordering, text-only keys, duplicate-key rejection, fatal UTF-8, no tags or indefinite lengths, no floats/unsupported simple values, safe-integer bounds, and trailing-data rejection. The JSON codec independently parses strings and objects so duplicate keys are rejected before property overwrite; it rejects prototype-sensitive keys, unsafe numeric values, malformed Unicode, trailing data, and configured size/depth/node excesses.

The V1 wire mapper converts only schema-defined subject public-key bytes, Majik Signature V2 signature/envelope fields, and finalization digest/signature fields into CBOR byte strings. It deliberately leaves metadata strings untouched. The V1 payload canonicalizer uses that byte-oriented payload mapping and deterministic CBOR for the issuer-signed payload. The root decodes the CBOR data model, dispatches from its declared protocol tuple, and invokes the selected handler's wire-normalization hook before model validation. The V1 factory, model serializer, and `.mjklic` container use the same wire codec. Round-trip and independent RFC 8949 examples are covered by tests; local execution of the full suite and build remains a merge gate.

## Error hierarchy

All SDK errors extend `MajikLicenseError`, which supplies a stable `code`, `category`, optional cause, and bounded safe context.

- `MajikLicenseInputError`
- `MajikLicenseParseError`
- `MajikLicenseLimitError`
- `MajikLicenseSchemaError`
- `MajikLicenseConfigurationError`
- `MajikLicenseCryptoError`
- `MajikLicenseTrustError`
- `MajikLicenseSignatureError`
- `MajikLicensePolicyError`
- `MajikLicenseValidityError`
- `MajikLicenseDeviceError`
- `MajikLicenseRevocationError`
- `MajikLicenseAuthorizationError`
- `MajikLicenseVerificationError`
- `MajikLicenseUnsupportedVersionError`
- `MajikLicenseNotImplementedError`

Ordinary verification failures belong in `VerificationResult`. `verifyOrThrow()` converts an invalid detailed result to `MajikLicenseVerificationError`; unexpected programmer/runtime failures are not silently converted to `false`.

## Domain types

The `src/core/types/` module exports the normalized domain model:

- Common JSON types, branded-by-convention identifiers, dates, Base64url and readonly helpers.
- Issuer, audience, subject, public-key binding and public-key descriptor types.
- License- and subject-scoped entitlement types, constraints and validity.
- Recipient acceptance, signed activation policy (`none` / `required`), and subject proof-of-possession policies.
- `LicenseActivationPolicyV1` is required in every V1 payload; `SubjectProofPolicy` is limited to `none`, `enrollment`, or `session`.
- `LicenseActivationPolicyV1`, detached `ActivationReceiptV1`, `ActivationStatus`, and `ActivationReceiptVerifier` are public contracts. `MajikLicenseActivationReceiptVerifierV1` verifies domain-separated receipt statements against independently trusted activation-authority keys, binds them to the exact finalized license digest, issuer, subject, recipient key binding, and validity window, then consumes the matching challenge through `ActivationStateProvider`. The pre-enrolled path requires an exact issuer-signed binding match. For a keyless subject, the verifier permits first-time mode only when the issuer-signed subject has zero bindings and the signed policies do not require issuer-pre-enrolled recipient acceptance or subject-proof keys; it recomputes the complete public-key-set digest and consumes state with the first-time mode and exact recipient proof algorithms. The SDK exports `createActivationRecipientKeyProofV1()` and `verifyActivationRecipientKeyProofV1()` so recipient applications and activation-authority hosts can create and verify the transient proof under a separate purpose domain. The proof is not embedded in the existing receipt schema. The host must authenticate accounts and supply durable shared persistence; issuer delegation remains open. `VerificationResult` distinguishes cryptographic `valid`, structural `finalized`, `activationStatus`, and entitlement `usable`.
- `GeneratedRecipientKeyIssueResult`, `OneTimeRecipientProvisioningMaterial`, `RecipientKeyProvisioningRequest`, and `RecipientKeyProvisioningProvider` define the explicit key-provisioning contract. The request carries only the license ID, authenticated subject ID, and exact issuer-required algorithms. The one-time handle exposes a matching key fingerprint, `takeRecoveryMaterial()`, and `dispose()`; the SDK treats the returned text as opaque and leaves recovery format/metadata to the host and key-management library. The provider remains separate from `MajikKeyProvider`; authenticated delivery remains host/application work.
- Device binding, revocation reference/status and signed supersession/revocation relationship types.
- Namespaced extensions and `LicensePayloadV1`.
- `LicenseMetadata` and its software, issuer-display, application, platform, JSON value, and generic custom-field contracts. Metadata is an optional unsigned property of the outer V1 document, not a payload claim.
- Signature-envelope, recipient-acceptance and finalization-attestation types.
- Versioned MJKLIC document, serialization/factory/issue/verification options, and detailed verification results.

The document model exposes immutable `metadata` and `withMetadata(metadata | undefined)` APIs. `MajikLicenseDraft.withMetadata()` keeps display data separate from `draft.payload`; issuance, acceptance, collection, and finalization preserve it. Metadata is deeply snapshotted, bounded JSON, and untrusted. Replacing or removing metadata never changes canonical payload bytes or cryptographic evidence.

The document validator enforces the configured maximum V2 signature-record count (including the mandatory issuer record) before cryptographic verification. The Phase 1 validator enforces an explicit activation policy (`none` / `required`) in each V1 payload, separate from subject proof policy, as well as unique subjects/audiences/key IDs/algorithm IDs/fingerprints, acceptance-key eligibility, threshold bounds, strict validity timestamps, safe-integer metadata, bounded nesting/strings/nodes, and rejection of unknown fields and secret-bearing document field names. The runtime facade gates entitlement helpers on `VerificationResult.usable`, not only `valid`. License-scoped and subject-scoped grants are resolved as an additive union for a subject; duplicate names within a scope or across license/subject scopes are rejected. V1 does not apply overrides or deep merges.

## Dependency ports

The SDK separates domain operations from concrete cryptographic and external services. Phase 1 defined the activation-policy, detached receipt, activation-state, and generated-recipient-key provisioning contracts. Phase 4 implements direct-trust receipt signature verification, exact license/subject/key binding, stateful activation, subject-session proof verification with exact signer/algorithm/context checks, revocation freshness enforcement, and trusted critical-extension evaluation. The production activation/session state databases, authenticated subject and device enrollment/registration, production device registry/replay storage, secure recipient-key generation/delivery, issuer delegation, platform secure-storage adapters, and attestation verification remain host/application work. The SDK implements subject-session and registered-device proof statement generation and verifier enforcement.

| Port | Location | Responsibility |
|---|---|---|
| `DeterministicCborCodec` | `core/cbor` | RFC 8949 core-deterministic CBOR encode/decode options |
| `StrictJsonCodec` | `serialization/json` | Secondary JSON decode/encode; duplicate-key rejection is required |
| `MajikKeyProvider` | `adapters/majik-key` | Resolve public subject key bindings and sign through local key handles; never exports recovery secrets |
| `MajikKeyProviderAdapter` | `adapters/majik-key` | Concrete local Majik Key implementation of the provider port |
| `RecipientKeyProvisioningProvider` | `provisioning` | Explicit recipient key generation, exact issuer-required algorithms, an enrollment signing capability bound to the same generated key handle, and a one-time provider-defined recovery-material handle; deliberately separate from `MajikKeyProvider` |
| `ActivationAuthorityTrustProvider` | `activation` | Resolve independently trusted activation-authority public keys and optional issuer scoping |
| `ActivationReceiptVerifier` | `activation` | Verify detached receipt signature, authority trust, exact license/subject/key binding, validity, and state-provider consumption result |
| `ActivationStateProvider` | `activation` | Issue bound one-time challenges, reserve seats, atomically consume challenges, enforce configured seat limits, and return idempotent/replay outcomes; production persistence is host supplied |
| `RevocationProvider` | `core/types/revocation` | Resolve a status for the signed revocation reference; verifier checks reference/license/issuer binding, status age (five-minute default, maximum 24 hours), and status expiry |
| `CriticalExtensionEvaluator` | `core/types/extensions` | Declare namespace support and evaluate the exact signed critical extension value in verifier-derived context; required for every critical extension |
| `MajikSignatureAdapter` | `adapters/majik-signature` | Resolve registered algorithms, sign/append/verify, seal, and sign finalization statements |
| `MajikSignatureV2Adapter` | `adapters/majik-signature` | Concrete Majik Signature V2 implementation; verification-only instances need only trusted public descriptors and the CBOR codec |
| `MajikLicenseIssuerPort` | `issuer` | Issue, provision recipient key for dedicated issuance, verify/merge recipient responses, and finalize |
| `MajikLicenseIssuerV1Service` | `issuer` | Concrete V1 implementation for issuer-side issuance, including mandatory enrollment proof for every embedded subject binding, acceptance collection, and finalization; private key material remains within local signing providers |
| `MajikLicenseRecipientPort` | `recipient` | Verify issuer authorization, audience, eligibility and existing acceptance proofs, then append acceptance locally |
| `IssuerTrustProvider` | `core/types/issuer` | Resolve a trusted issuer key independently of an untrusted license document |
| `MajikLicenseRecipientV1Service` | `recipient` | Concrete V1 implementation of the recipient acceptance port; application supplies the trust provider and recipient-bound signing adapter |
| `MajikLicenseVerifierPort` | `verifier` | Evaluate issuer trust, signatures, acceptance, validity, finalization, detached activation evidence/status, and policy |
| `VerificationResult` | `core/types/result` | Distinguish cryptographic `valid`, structural `finalized`, `activationStatus`, and entitlement `usable` state |
| `DeviceKeyRegistryProvider` | `core/types/device` | Resolve an active, subject-scoped registered device to its full public-key descriptors, signer ID, fingerprint, and exact required algorithms. The registry is host-owned and independently trusted. |
| `DeviceProofSigningProvider` | `device` | Sign canonical statement bytes under the fixed device-session domain through a local/platform key handle; private-key material is not exported. |
| `DeviceProofStateProvider` | `core/types/device` | Issue context-bound 32-byte nonce challenges and atomically consume verified proof digests; production durable/shared persistence remains host-owned. |
| `SubjectEnrollmentStateProvider` | `core/types/subject-enrollment` | Issue issuer/license/subject/audience/key-set-bound enrollment challenges and atomically consume verified proof digests; production durable/shared persistence remains host-owned. |
| `SubjectEnrollmentSigningProvider` | `subject-enrollment` | Sign the canonical enrollment statement with a local subject key handle under the fixed enrollment domain without exporting private material. |
| Revocation ports | `revocation` | Authenticated revocation status checks |

These interfaces are security boundaries. Implementations must independently verify the issuer-signed payload, exact signer/algorithm policy, subject binding, acceptance statement, expiry, and finalization evidence. A caller-supplied port is trusted infrastructure; the facade does not claim to prove that an arbitrary injected implementation is correct.

No adapter API may export private key bytes, seeds, mnemonics, passphrases, or recovery material. The sole result-level exception is the separately named `GeneratedRecipientKeyIssueResult` returned by the explicit issuer provisioning method; it exposes provider-defined recovery material through a one-time opaque handle, outside the license. It is not an adapter result, is not serializable with the license, and must be handled as publisher-custodial secret material.

See [first-party cryptographic adapters](CRYPTO_ADAPTERS.md) for adapter construction, public-key-only verification, and security boundaries. The issuer implementation is `MajikLicenseIssuerV1Service`; its configured identity is not a replacement for an external trust provider on the recipient/verifier side.

## Subject-key enrollment — Phase 3 SDK implementation

The pre-issuance enrollment protocol is implemented in the SDK. See [the approved design](superpowers/specs/2026-12-23-subject-enrollment-proof-v1-design.md) and [implementation plan](superpowers/plans/2026-12-23-subject-enrollment-proof-v1.md).

The SDK exports:

- `SubjectEnrollmentStateProvider` — issue context-bound 32-byte nonce challenges and atomically consume verified proof digests. Production implementations must use durable shared storage.
- `SubjectEnrollmentSigningProvider` — sign canonical statement bytes with the local subject key handle under the fixed enrollment purpose domain without exposing private-key material.
- `buildSubjectEnrollmentStatementV1()`, `encodeSubjectEnrollmentStatementV1()`, and `createSubjectEnrollmentProofV1()` — construct and sign the deterministic-CBOR statement.
- `MajikLicenseIssuer.createSubjectEnrollmentChallenge()` — prepare a challenge for one subject/key binding in a validated draft.
- `IssueOptions.subjectEnrollmentProofs` — provide exactly one transient proof for every embedded subject-key binding.

`MajikLicenseIssuerV1Service.issue()` rejects key-bound drafts without complete valid enrollment proofs. It verifies every required signature algorithm before consuming state and adds `enrolledAt` / `enrollmentProofId` itself. This applies even when `subjectProofPolicy` is `none`; that policy only controls ongoing session proofs. A draft without subject key bindings does not require enrollment-state infrastructure. The publisher must authenticate the subject/account before challenge preparation and configure a durable, shared provider in production.

## Device proof boundary — Phase 5 SDK implementation

The legacy opaque-byte `DeviceProofRequest` / `DeviceProofProvider` / `DeviceProofVerifier` types remain deprecated compatibility scaffolding. The V1 verifier now enforces `deviceBindingPolicy.mode === "registered-key"` using detached Majik Signature V2 proof records.

The SDK exports:

- `DeviceKeyRegistryProvider` — independently resolve an active subject-scoped device registration, including complete public-key descriptors, signer ID, fingerprint, and exact required algorithms.
- `DeviceProofSigningProvider` — sign canonical statement bytes through a local/platform key handle without exporting private-key material.
- `DeviceProofStateProvider` — issue and atomically consume context-bound device challenges. Production durable/shared persistence is host-owned.
- `buildDeviceProofStatementV1()`, `encodeDeviceProofStatementV1()`, and `createDeviceProofV1()` — construct the deterministic statement and obtain a detached V2 signature under `MJKLIC:DEVICE-SESSION:V1`.
- `MajikLicenseVerifier.createDeviceProofChallenge()` — prepare a device-only challenge after non-device verification gates pass.
- `MajikLicenseVerifier.createRequiredProofChallenges()` — prepare purpose-labelled subject-session and device challenges together when both are required.

The statement binds exact finalized-license and canonical-payload digests, issuer/key, subject, one audience, device ID, registered signer ID, digest of the complete sorted key descriptor set, fingerprint, exact registry algorithms, challenge, 32-byte nonce, and timestamps. The maximum challenge lifetime is five minutes. The verifier checks the detached signature and exact algorithm set before challenge consumption. A fingerprint supplied in `VerificationOptions.deviceKeyFingerprint` remains a lookup selector only and cannot replace proof. Device proof remains distinct from subject-session proof and activation.

Production registration/enrollment, durable registry/replay storage, platform secure-storage adapters, and independently rooted attestation remain host/platform responsibilities. See [device-proof design](superpowers/specs/2026-12-23-device-proof-v1-design.md) and [implementation plan](superpowers/plans/2026-12-23-device-proof-v1.md).

## Actual `src/` layout

```text
src/
  adapters/
    majik-key/
    majik-signature/
  cli-core/
  cli.ts
  core/
    cbor/
    errors/
    model/
    schema/
    types/
    validation/
    limits.ts
  activation/                  # detached activation receipt and verifier port contracts
  device/
  factory/
  format/
    mjklic/
  issuer/
  protocol/
    v1/
  provisioning/                # explicit recipient key provisioning capability/result contracts
  recipient/
  revocation/
  runtime/
  serialization/
    json/
  verifier/
  majik-license.ts
  index.ts
```

The public root entry exports the classes, types, errors, validators, CBOR and protocol contracts, MJKLIC format, factory, service facades, runtime, activation/device/revocation ports, provisioning contracts, and Majik adapters. The CLI is exported through its dedicated subpath so importing the main SDK does not execute Commander.

## Revocation freshness and critical extensions

`VerificationOptions.maximumRevocationStatusAgeSeconds` defaults to five minutes and is capped at 24 hours. A returned status must match the signed `revocationId`, license ID, and issuer ID; its `checkedAt` must not be in the future or older than the configured maximum age; its `expiresAt` must be later than both `checkedAt` and the verifier's current time. Revoked, unknown, stale, mismatched, or unavailable status fails closed. The `RevocationProvider` is trusted host infrastructure; the SDK does not implement a signed revocation-list transport or an offline grace lease.

Unknown non-critical extensions may be ignored. A critical extension requires a trusted `CriticalExtensionEvaluator` injected when constructing `MajikLicenseVerifierV1Service`. The evaluator must both report support for the namespace and evaluate the exact extension value in the authenticated license/issuer/subject/time context. A namespace allowlist alone is insufficient; missing evaluators, unsupported namespaces, exceptions, malformed results, and policy failures all fail closed.

## Phase boundaries

| Phase | Responsibility |
|---|---|
| Phase 1 | Types, models, validators, activation policy/receipt/status contracts, dedicated recipient-key provisioning/issuer-result contracts, service/adapter ports, lifecycle result types, source layout, Commander command contracts, initial Vitest suites |
| Phase 2 | Strict deterministic-CBOR and duplicate-aware JSON codecs, V1 wire mapping/canonicalization, root/factory/model/container integration, round-trip tests, independent RFC 8949 examples, secret-bearing input rejection, and structural CLI `inspect` are implemented; local validation remains required |
| Phase 3 | Crypto adapters, concrete issuer/recipient V1 lifecycle services, and provider-backed `issue` / `accept` / `collect` / `finalize` CLI handlers are implemented. Concrete application trust storage, authenticated enrollment, and generated-key provider/delivery remain |
| Phase 4 | Concrete V1 verifier, independent issuer/activation-authority trust, expiry, seal/finalization-attestation validation, stateful activation receipt verification, replay/seat-state contracts, freshness-bounded revocation checks, critical-extension evaluation, and runtime entitlement enforcement are implemented. Local validation is still required; production persistence and delegated trust remain host/follow-on work |
| Phase 5 onward | Host device enrollment/registry/storage/attestation integrations and publisher application integration, adversarial hardening, release readiness |

