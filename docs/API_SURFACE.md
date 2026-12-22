# MajikLicense Phase 1 API Surface

**Status:** Phase 1 TypeScript scaffold. This document inventories the exported API responsibilities and actual source layout. It does not claim the cryptographic or concrete serialization implementations scheduled for later phases are complete.

## Package entrypoints

| Entry | Purpose |
|---|---|
| `majik-license` / package root | Public SDK classes, models, types, validators, protocol and adapter contracts |
| `majik-license/cli` | Commander program factory and runner |
| `majik-license/protocol` | Version-neutral protocol handler and dispatcher |
| `majik-license/protocol/v1` | MJKLIC V1 protocol-specific contracts and handler |
| `majik-license/cbor` | Deterministic-CBOR codec types and V1 options |

Package executable aliases are `mjklic` and `majik-license`.

## Core public classes

| Class | Responsibility | Important boundary |
|---|---|---|
| `MajikLicenseDraft` | Validated unsigned issuer input | Has no issuer proof and grants no rights |
| `MajikLicense` | Protocol-aware root SDK orchestrator for version detection, parsing, dispatch, and draft creation | Requires injected codecs; dispatches the declared protocol/schema/container tuple and never falls back |
| `MajikLicenseDocumentV1` / `MajikLicenseRecordV1` | Immutable V1 normalized document model | Structural validation only; parsing is not cryptographic verification |
| `MajikLicenseFactory` | Creates drafts and parses JSON/CBOR/MJKLIC documents | Requires injected strict JSON and deterministic-CBOR codecs |
| `MajikLicenseIssuer` | `issue`, `issueWithGeneratedRecipientKey`, `collectAcceptance`, and `finalize` facade contracts | Generated-key issuance is guarded to a single-subject draft with acceptance mode `none` and subject proof omitted/`none`; it preserves every claim and returns a separate sensitive provisioning result |
| `MajikLicenseRecipient` | `accept` facade for recipient-side acceptance | Recipient key access must remain inside the local Majik Key provider |
| `MajikLicenseVerifier` | Detailed, boolean and throwing verification facade | Pending `MajikLicenseDocumentV1` instances are rejected unconditionally |
| `MajikLicenseRuntime` | Verifier-backed entitlement checks and protected callback wrapper | Defense in depth only; not a DRM guarantee |
| `MajikLicenseProtocolDispatcher` | Resolves one protocol/schema/container handler tuple | Unknown versions fail closed; no fallback |
| `MajikLicenseV1Handler` | V1 validation and canonicalization boundary | Uses an injected canonicalizer |

## Protocol-aware root orchestrator

`src/majik-license.ts` is the main programmatic API. Configure one root instance with the required strict JSON and deterministic-CBOR codecs; V1 is registered automatically and additional protocol handlers can be supplied as they are implemented.

```ts
import { MajikLicense } from "@majikah/majik-license";

const sdk = new MajikLicense({ codecs });

// The root selects a handler from protocolVersion + payload.schemaVersion
// + containerVersion. Uint8Array input is deterministic CBOR.
const license = sdk.deserialize(bytes);
const fromJson = sdk.parseJSON(jsonText);
const fromObject = sdk.fromJSON(document);

// Version inspection accepts parsed document objects and immutable
// version-specific document models.
const version = MajikLicense.getProtocolVersion(license);
const descriptor = MajikLicense.getProtocolDescriptor(license);

// Explicit protocol-specific access remains available.
const legacyV1 = sdk.v1.fromJSON(v1Document);
```

The current default is `MajikLicense.currentProtocolVersion === 1`. The `v1` namespace exposes V1-specific draft and parser operations. The root does not guess a protocol from a failed parser: it reads the declared version tuple, selects one registered handler, and lets that handler validate and create its model. Missing, malformed, or unsupported declarations fail closed.

Each `MajikLicenseDocumentModel` carries the `MAJIK_LICENSE_DOCUMENT_MODEL` runtime brand and an immutable, frozen `protocolDescriptor`. The root validates that model descriptor against the source tuple after `createModel()` returns. New handlers implement the shared `ProtocolHandler` contract and provide `createModel()` for their own version-specific immutable model; handler methods are snapshotted when registered. A future protocol therefore does not need to reuse the V1 document type.

The old V1 document model is exported explicitly as `MajikLicenseDocumentV1` and `MajikLicenseRecordV1`; `MajikLicense` at the package root is now the orchestrator.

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
- `LicenseActivationPolicyV1`, detached `ActivationReceiptV1`, `ActivationStatus`, and `ActivationReceiptVerifier` are scaffolded. `VerificationResult` distinguishes cryptographic `valid`, structural `finalized`, `activationStatus`, and entitlement `usable`. Receipt canonicalization/signature verification and activation-authority integration remain later-phase work.
- `GeneratedRecipientKeyIssueResult`, `OneTimeRecipientProvisioningMaterial`, and `RecipientKeyProvisioningProvider` are scaffolded public contracts. Concrete key generation remains Phase 3 work.
- Device binding, revocation reference/status and signed supersession/revocation relationship types.
- Namespaced extensions and `LicensePayloadV1`.
- Signature-envelope, recipient-acceptance and finalization-attestation types.
- Versioned MJKLIC document, serialization/factory/issue/verification options, and detailed verification results.

The Phase 1 validator enforces an explicit activation policy (`none` / `required`) in each V1 payload, separate from subject proof policy, as well as unique subjects/audiences/key IDs/algorithm IDs/fingerprints, acceptance-key eligibility, threshold bounds, strict validity timestamps, safe-integer metadata, bounded nesting/strings/nodes, and rejection of unknown fields and secret-bearing document field names. The runtime facade gates entitlement helpers on `VerificationResult.usable`, not only `valid`. License-scoped and subject-scoped grants are resolved as an additive union for a subject; duplicate names within a scope or across license/subject scopes are rejected. V1 does not apply overrides or deep merges.

## Dependency ports

The scaffold deliberately separates domain operations from concrete cryptographic and external services. Phase 1 includes the V1 activation-policy validator, detached activation-receipt/activation-verifier contracts, activation lifecycle result fields, and generated-key issuance/provider/result contracts. Concrete receipt signature/trust verification and recipient-key generation remain later-phase implementations.

| Port | Location | Responsibility |
|---|---|---|
| `DeterministicCborCodec` | `core/cbor` | RFC 8949 core-deterministic CBOR encode/decode options |
| `StrictJsonCodec` | `serialization/json` | Secondary JSON decode/encode; duplicate-key rejection is required |
| `MajikKeyProvider` | `adapters/majik-key` | Resolve public subject key bindings and sign through local key handles; never exports recovery secrets |
| `RecipientKeyProvisioningProvider` | `provisioning` | Explicit recipient key generation and one-time recovery-material handle; deliberately separate from `MajikKeyProvider` |
| `ActivationReceiptVerifier` | `activation` | Verify detached receipt signature, activation-authority trust/delegation, exact license/subject/key binding, validity, and replay/status policy |
| `MajikSignatureAdapter` | `adapters/majik-signature` | Resolve registered algorithms, sign/append/verify, seal, and sign finalization statements |
| `MajikLicenseIssuerPort` | `issuer` | Issue, provision recipient key for dedicated issuance, verify/merge recipient responses, and finalize |
| `MajikLicenseRecipientPort` | `recipient` | Verify issuer authorization and eligibility, then sign acceptance locally |
| `MajikLicenseVerifierPort` | `verifier` | Evaluate issuer trust, signatures, acceptance, validity, finalization, detached activation evidence/status, and policy |
| `VerificationResult` | `core/types/result` | Distinguish cryptographic `valid`, structural `finalized`, `activationStatus`, and entitlement `usable` state |
| Device proof ports | `device` | Device challenge/response verification |
| Revocation ports | `revocation` | Authenticated revocation status checks |

These interfaces are security boundaries. Implementations must independently verify the issuer-signed payload, exact signer/algorithm policy, subject binding, acceptance statement, expiry, and finalization evidence. A caller-supplied port is trusted infrastructure; the facade does not claim to prove that an arbitrary injected implementation is correct.

No adapter API may export private key bytes, seeds, mnemonics, passphrases, or recovery material. The sole planned result-level exception is the separately named `GeneratedRecipientKeyIssueResult` returned by the explicit issuer provisioning method; it may expose a mnemonic outside the license. It is not an adapter result, is not serializable with the license, and must be handled as publisher-custodial secret material.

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

## Phase boundaries

| Phase | Responsibility |
|---|---|
| Phase 1 | Types, models, validators, activation policy/receipt/status contracts, dedicated recipient-key provisioning/issuer-result contracts, service/adapter ports, lifecycle result types, source layout, Commander command contracts, initial Vitest suites |
| Phase 2 | Concrete cbor-x adapter, strict JSON parser, exact CBOR wire mapping, `.mjklic` parser/serializer and independent vectors |
| Phase 3 | Majik Signature/Majik Key adapter implementations, cryptographic issue/accept/collect/finalize orchestration, concrete generated-recipient-key provisioning |
| Phase 4 | Complete verifier, trust resolution, expiry, seal/attestation validation, detached activation receipt trust/verification, revocation and entitlement enforcement |
| Phase 5 onward | Reference activation service and publisher app integration, device proof, adversarial hardening, release readiness |

