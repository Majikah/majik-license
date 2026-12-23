# MajikLicense

**A provider-neutral, cryptographically verifiable software licensing SDK.**

MajikLicense is intended for software publishers that need to create, issue, distribute, parse, serialize, and verify portable license documents for one or many end users. It is not a Majikah-product licensing service and does not assume that Majikah is the issuer.

The canonical license-file extension is **`.mjklic`**.

> **Project status: Phase 3 includes SDK-enforced pre-issuance subject-key enrollment and issuer-side generated-recipient-key orchestration. Phase 4 includes the concrete V1 verifier, direct-trust activation receipt verification, activation-time first-key enrollment, stateful activation-state contracts, freshness-bounded revocation checks, trusted critical-extension evaluation, and runtime-gated entitlements. Phase 5 includes SDK subject-session and registered-device proof enforcement. Maintainer validation remains a release gate.** The SDK includes strict deterministic-CBOR/JSON serialization, V1 root/factory/model/container integration, first-party Majik Key / Majik Signature V2 adapters, concrete V1 issue/accept/collect/finalize services, detached subject-key enrollment proof and issuer enforcement, activation-time first-key enrollment, subject-session and device proof verification, and provider-backed CLI lifecycle/verification handlers. The host still supplies authenticated account context, production durable/shared activation, enrollment, session, and device replay state, revocation sources, the concrete generated-recipient-key recovery provider and authenticated delivery, issuer delegation, platform key storage, and attestation. MajikLicense retains `@majikah/majik-key` as a direct dependency for its first-party key/signature adapters; account creation, recovery-format policy, unlocking, and storage remain in Majik Key and the host application. Offline leases, cross-worker database validation, broader interoperability/fuzz testing, and independent cryptographic review remain open. Run typecheck, test, and build before release; MJKLIC V1 remains a draft.

## Goals

- Support independent issuers and software providers.
- Support licenses addressed to one subject or multiple subjects.
- Authenticate the complete license payload so that changes to issuer, subjects, audience, entitlements, validity, or constraints are detectable.
- Use Majik Key for key identity and management and Majik Signature for algorithm-agile signature operations, behind clean adapters; default to Hybrid Standard (Ed25519 + ML-DSA-87) while allowing issuer-selected supported combinations.
- Enforce the issuer's exact required algorithm set for every signer, use Majik Signature's signed `validUntil` for optional license expiry, and require an issuer-applied envelope seal plus issuer-signed finalization attestation on every finalized license.
- Use deterministic CBOR as the normative .mjklic binary format; keep JSON as a secondary inspection/interchange representation.
- Require issuance-time proof-of-possession for every embedded subject public-key binding; separately enforce ongoing subject-session proof when `subjectProofPolicy.mode` is `session`.
- Provide a Commander-based CLI that shares the same domain services and provider adapters as the TypeScript API.
- Provide detailed verification results, boolean convenience verification, and throwing verification APIs.
- Offer an optional app-runtime helper for entitlement checks and guarded feature execution.
- Use bounded inputs, deterministic serialization, structured errors, and DRY validation/encoding primitives.
- Use a protocol-versioned architecture with isolated version handlers, strict version dispatch, and no silent downgrade/fallback.
- Never include private keys or recovery material in `.mjklic` files. Recipient acceptance and activation are independent issuer policies; the issuer can require no co-signature and can independently choose whether activation is disabled or mandatory.
- Prefer recipient-side Majik Key generation. The optional `issueWithGeneratedRecipientKey()` orchestration uses an application-supplied provider and returns provider-defined recovery material through a one-time handle beside the finalized license; it never embeds that material in license bytes. MajikLicense does not model mnemonic formats, recovery profiles, language, entropy, or derivation policy. The host application uses Majik Key's public APIs directly when it needs account creation or recovery and owns authenticated delivery.
- Require Vitest unit tests, including adversarial and security-focused test suites.

## Non-goals and security boundaries

MajikLicense is a licensing protocol and SDK, not a DRM guarantee, identity provider, certificate authority, trusted clock, device-attestation service, payment processor, activation backend, or revocation server. A `.mjklic` file may contain issuer-authenticated public keys, signed activation policy, and public signature proofs, but never private keys, seeds, mnemonics, passphrases, or unlocked key exports. The only planned SDK response containing recipient recovery material is the explicit, sensitive issuer-provisioning result; it is separate from the license and carries publisher-custody risk. Recipient-side key generation is preferred. Proof of possession demonstrates control of a corresponding private key at a point in time; it does not independently prove legal identity. Local verification can detect unauthorized document changes and verify configured trust relationships, but it cannot make a hostile client process unpatchable. `protect()` is defense in depth; publishers must enforce sensitive server-side operations independently.

## Planning documents

- [Phase 0 design decisions](docs/PHASE_0_DECISIONS.md)
- [Contributor guide](CONTRIBUTING.md)
- [Phase 1 API surface](docs/API_SURFACE.md)
- [CLI guide](docs/CLI.md)
- [Master plan](MASTERPLAN.md)
- [Architecture and API design](docs/ARCHITECTURE.md)
- [Core utilities and DRY refactor design](docs/superpowers/specs/2026-12-23-core-utils-dry-design.md)
- [Issuance and recipient-acceptance lifecycle](docs/ISSUANCE_LIFECYCLE.md)
- [First-party cryptographic adapters](docs/CRYPTO_ADAPTERS.md)
- [Activation state and seat policy](docs/ACTIVATION_STATE_AND_SEATS.md)
- [Activation-time first-key enrollment design](docs/superpowers/specs/2026-12-23-activation-time-first-key-enrollment-design.md)
- [Activation-time first-key enrollment implementation plan](docs/superpowers/plans/2026-12-23-activation-time-first-key-enrollment.md)
- [Activation and recipient key provisioning](docs/ACTIVATION_AND_KEY_PROVISIONING.md)
- [Threat model](docs/THREAT_MODEL.md)
- [MJKLIC protocol specification](MJKLIC_SPEC.md)
- [Roadmap](ROADMAP.md)
- [Development and security checklist](CHECKLIST.md)

## Testing and validation

The test suite is split into focused unit tests, CLI tests, and end-to-end lifecycle scenarios using real Majik Key and Majik Signature adapters. See the [test scenario matrix](test/SCENARIO_MATRIX.md) for coverage mapping and the explicit host/provider gaps.

Run the checks locally:

```bash
npm run typecheck
npm run typecheck:test
npm run test:unit
npm run test:cli
npm run test:e2e
npm test
npm run build
```

GitHub Actions runs the same validation sequence for pushes and pull requests. Test coverage and test execution are tracked separately; adding a scenario does not mean it has passed.

## Design baseline

1. The **issuer** is the entity that authorizes a license and signs the license grant.
2. A **subject** is an end user, account, organization member, or other recipient identified according to the publisher's policy. A license may contain one or many subjects.
3. The issuer signature is mandatory. Recipient acceptance is a separate configurable policy. Activation is another explicit issuer-signed policy (`none` or `required`); subject key proof-of-possession and device binding remain independent.
4. The license payload is canonicalized and signed as a whole. Verification uses independently configured issuer trust, not keys trusted merely because they appear inside an untrusted file.
5. Product/application identity is represented as an audience constraint, separately from the issuer's cryptographic identity.
6. MJKLIC protocol version, payload schema version, container version, and Majik Signature profile version are distinct; each protocol generation has its own isolated handler.
7. **V1 .mjklic files are CBOR-based:** exactly one RFC 8949 core-deterministic CBOR data item, with no ZIP or JSON wrapper. JSON is secondary interchange/inspection and unsigned-draft input.
8. Unknown versions, critical fields, and unsupported policy requirements fail closed; parsers and verifiers never retry under older or weaker semantics.
9. Majik Key and Majik Signature are used through narrow adapters so licensing-domain logic does not duplicate key management or cryptographic primitives.
10. The issuer chooses the exact required signature algorithm set from Majik Signature's supported registry; Hybrid Standard (Ed25519 + ML-DSA-87) is the default and every selected component is mandatory.
11. Optional `validity.expiresAt` maps to each required Majik Signature `validUntil`; when unset, no signature expiration is added.
12. A license is not finalized until its recipient-acceptance policy is satisfied, the issuer applies a valid Majik Signature V2 envelope seal, and the issuer signs a separate attestation over the exact sealed envelope.
13. The Commander CLI and TypeScript API use the same factory, service facades, protocol handlers, and adapters. CLI commands are an alternate interface, not a second implementation.
14. No `.mjklic` document, ordinary API response, or adapter result may contain private keys, secret KEM/key-agreement keys, seeds, mnemonics, passphrases, recovery phrases, unlocked key exports, symmetric keys, or derived secrets. The explicit `issueWithGeneratedRecipientKey()` result is a separately typed, sensitive exception and must never serialize provider-defined recovery material with the license.
15. Finalization and cryptographic verification do not imply activation: `VerificationResult` distinguishes `valid`, `finalized`, `activationStatus`, and `usable`; runtime entitlement gates require `usable`.
16. Local verification and `protect()` wrappers are defense in depth, not DRM. High-value authorization must be enforced by a trusted publisher service.

## Proposed package

`@majikah/majik-license`

The package name is a distribution namespace only. The SDK's issuer, subject, audience, entitlement, and trust models must remain usable by third-party software providers.

## Root SDK API

The package root exposes `MajikLicense` as the protocol-aware SDK orchestrator. It detects the declared protocol, payload-schema, and container versions, then delegates to exactly one registered version handler. V1 is the current protocol; explicit version-specific operations remain available through `sdk.v1`.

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

const fromJson = sdk.parseJSON(licenseJson);
const fromObject = sdk.fromJSON(licenseDocument);
const protocolVersion = MajikLicense.getProtocolVersion(fromJson);
```

The root requires codec injection; concrete implementations are available as `CborXDeterministicCodec` and `StrictJsonCodecV1`. JSON objects are dispatched from their declared `protocolVersion`, `payload.schemaVersion`, and `containerVersion`; JSON text is decoded strictly. CBOR input is decoded once, dispatched by the declared version tuple, then normalized by that version handler's wire mapper. Unknown, missing, or unsupported versions fail closed. V1 document models use the same byte-field mapper for `toCBOR()` and `toBytes()`; `sdk.fromCBOR()`, `sdk.deserialize(bytes)`, the factory, and `MjklicContainerCodec` use the matching V1 wire codec. Parsing and inspection never establish issuer trust or cryptographic validity.

The immutable V1 document model is exported as `MajikLicenseDocumentV1` / `MajikLicenseRecordV1`. The unqualified `MajikLicense` name is reserved for the root orchestrator, and future protocol handlers can return their own model types through the shared document-model contract.

### Optional display-only metadata

A draft may carry unsigned, replaceable descriptive metadata on the outer document. It is not part of `draft.payload` and is never used for issuer trust or authorization:

```ts
const draft = sdk.createDraft(payload).withMetadata({
  software: { name: "Majik Suite", version: "4.2.0" },
  issuer: { name: "Example Publisher", websiteUrl: "https://example.com" },
  application: { name: "Desktop App", version: "4.2.0" },
  platform: { name: "Windows", version: "11" },
  "com.example.licenseTier": "professional",
});
```

When metadata is present, `software`, `issuer`, and `application` each require a `name`; `platform` is optional. Built-in URL references must be absolute HTTP(S) URLs without embedded credentials. Namespaced custom fields are bounded JSON values and can be described with `LicenseMetadata<TRequired, TOptional>`. The SDK validates and freezes metadata but cannot infer application-specific required fields when parsing.

A parsed V1 document exposes a read-only `metadata` snapshot and `withMetadata(metadata | undefined)` returns a new document with that display data replaced or removed. Metadata is untrusted even after the license signature verifies: for example, `metadata.issuer.name` is a display label, not a trusted issuer identity. Changing metadata does not change the payload, signature, seal, or finalization attestation.


## Developer utilities

The dedicated `majik-license/utils` subpath provides convenience functions for constructing, parsing, comparing, and structurally inspecting V1 license data without bypassing the SDK's validators.

```ts
import {
  createLicenseDraft,
  parseLicenseDocumentV1,
  inspectLicenseDocumentV1,
} from "majik-license/utils";

const draft = createLicenseDraft(draftPayload);
const document = parseLicenseDocumentV1(receivedDocument);
const summary = inspectLicenseDocumentV1(document);

console.log(summary.verificationStatus); // "unverified"
```

The utils API includes validated payload/document builders, canonical Base64url helpers, set and signer comparisons, digest helpers, stable JSON comparison text, and numeric dotted-version comparison. These helpers are delegates to the existing domain validators/models where appropriate; they are not alternate schema implementations.

Inspection reports only structural fields and whether a finalization attestation is present. It does not verify that attestation, establish issuer trust, activate a subject, or authorize entitlements. Use `MajikLicenseVerifier` and the runtime gate for those decisions.

No automatic migration/upgrade function is offered for V1-to-V1 documents. There is no later schema/protocol target, and mutating a signed payload invalidates its issuer signature and finalization attestation. A future upgrade must define its target-version mapping and require the appropriate issuer re-issuance/re-signing workflow.

### Quick license creation profiles

The root orchestrator includes typed helpers for common license shapes. The helpers create validated unsigned drafts; required issuer, audience, entitlement, validity, acceptance, and activation claims are still supplied by the publisher:

```ts
const singleUserDraft = sdk.createSingleUserLicenseDraft({
  licenseId: "license-user-001",
  issuer: { issuerId: "publisher.example", keyId: "issuer-key", signerId: "issuer-fingerprint" },
  audience: ["com.publisher.desktop"],
  subject: { subjectId: "user-001" },
  entitlements: [{ name: "feature.pro", scope: { kind: "license" } }],
  validity: {
    issuedAt: "2026-12-23T00:00:00.000Z",
    expiresAt: "2027-12-23T00:00:00.000Z",
  },
  acceptancePolicy: { mode: "none" },
  activationPolicy: { mode: "none" },
});

const multiUserDraft = sdk.createMultiUserLicenseDraft({
  licenseId: "license-team-001",
  issuer: { issuerId: "publisher.example", keyId: "issuer-key", signerId: "issuer-fingerprint" },
  audience: ["com.publisher.desktop"],
  subjects: [{ subjectId: "user-001" }, { subjectId: "user-002" }],
  entitlements: [],
  validity: { issuedAt: "2026-12-23T00:00:00.000Z" },
  acceptancePolicy: { mode: "none" },
  activationPolicy: { mode: "none" },
});

const perpetualDraft = sdk.createPerpetualLicenseDraft({
  licenseId: "license-perpetual-001",
  issuer: { issuerId: "publisher.example", keyId: "issuer-key", signerId: "issuer-fingerprint" },
  audience: ["com.publisher.desktop"],
  subjects: [{ subjectId: "user-001" }],
  entitlements: [],
  validity: { issuedAt: "2026-12-23T00:00:00.000Z" },
  acceptancePolicy: { mode: "none" },
  activationPolicy: { mode: "none" },
});
```

For one-call creation and issuance, configure the root with an existing `MajikLicenseIssuer` facade using `MajikLicenseOptions.issuer`, then call `issueSingleUserLicense()`, `issueMultiUserLicense()`, or `issuePerpetualLicense()`. These delegate to the issuer's ordinary `issue()` method. The result is pending or finalized according to the signed acceptance policy; a perpetual license omits expiry but remains subject to revocation, activation, and all other applicable policies.

## CLI

The package exposes the `mjklic` and `majik-license` executable aliases. The Phase 3 `issue`, `accept`, `collect`, and `finalize` handlers are operational when configured with a trusted ESM provider module through `MJKLIC_CLI_PROVIDER_MODULE`. The provider resolves local Majik Key handles and independent issuer trust; the CLI itself never receives private-key bytes or passphrases.

```sh
npx mjklic --help
npx mjklic draft validate ./license-draft.json
```

Draft validation, structural `inspect`, provider-backed lifecycle operations, and Phase 4 `verify` / `entitlements` handlers are available. `inspect` explicitly labels the document unverified. Verification commands require a host provider that resolves issuer trust independently from the license; `entitlements` uses the runtime gate and exposes grants only when the finalized license is verified and usable. Required activation receipts are verified against independently trusted activation-authority keys and a required `ActivationStateProvider`. The SDK defines challenge issuance/consumption and seat-reservation contracts; publishers supply the durable shared store and trusted seat policy. Revocation status is checked against the exact signed reference with a five-minute default freshness window (24-hour maximum), and unsupported critical extensions fail closed. See the [CLI guide](docs/CLI.md).

No CI workflow is added by this phase.