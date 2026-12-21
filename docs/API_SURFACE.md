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
| `MajikLicense` | Immutable normalized document with JSON/CBOR serialization and entitlement-claim accessors | Construction validates structure; parsing is not cryptographic verification |
| `MajikLicenseFactory` | Creates drafts and parses JSON/CBOR/MJKLIC documents | Requires injected strict JSON and deterministic-CBOR codecs |
| `MajikLicenseIssuer` | `issue`, `collectAcceptance`, and `finalize` facade; future `issueWithGeneratedRecipientKey` convenience operation | Ordinary issue result stays secret-free; dedicated provisioning result is explicitly sensitive and separate from the license |
| `MajikLicenseRecipient` | `accept` facade for recipient-side acceptance | Recipient key access must remain inside the local Majik Key provider |
| `MajikLicenseVerifier` | Detailed, boolean and throwing verification facade | Pending `MajikLicense` instances are rejected unconditionally |
| `MajikLicenseRuntime` | Verifier-backed entitlement checks and protected callback wrapper | Defense in depth only; not a DRM guarantee |
| `MajikLicenseProtocolDispatcher` | Resolves one protocol/schema/container handler tuple | Unknown versions fail closed; no fallback |
| `MajikLicenseV1Handler` | V1 validation and canonicalization boundary | Uses an injected canonicalizer |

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
- Activation receipt and issuer-generated recipient-key provisioning result contracts (planned; not yet scaffolded).
- Device binding, revocation reference/status and signed supersession/revocation relationship types.
- Namespaced extensions and `LicensePayloadV1`.
- Signature-envelope, recipient-acceptance and finalization-attestation types.
- Versioned MJKLIC document, serialization/factory/issue/verification options, and detailed verification results.

The Phase 1 validator enforces unique subjects/audiences/key IDs/algorithm IDs/fingerprints, acceptance-key eligibility, threshold bounds, strict validity timestamps, safe-integer metadata, bounded nesting/strings/nodes, and rejection of unknown fields and secret-bearing document field names. License-scoped and subject-scoped grants with the same entitlement name are rejected until precedence semantics are explicitly designed.

## Dependency ports

The scaffold deliberately separates domain operations from concrete cryptographic and external services. The activation policy and provisioning result described here are design contracts for future phases, not implemented APIs.

| Port | Location | Responsibility |
|---|---|---|
| `DeterministicCborCodec` | `core/cbor` | RFC 8949 core-deterministic CBOR encode/decode options |
| `StrictJsonCodec` | `serialization/json` | Secondary JSON decode/encode; duplicate-key rejection is required |
| `MajikKeyProvider` | `adapters/majik-key` | Resolve public subject key bindings and sign through local key handles; never exports recovery secrets |
| `RecipientKeyProvisioningProvider` (planned) | Dedicated issuer provisioning boundary | Explicit recipient key generation and one-time recovery-material handle; not part of the standard MajikKeyProvider contract |
| `MajikSignatureAdapter` | `adapters/majik-signature` | Resolve registered algorithms, sign/append/verify, seal, and sign finalization statements |
| `MajikLicenseIssuerPort` | `issuer` | Issue, verify/merge recipient responses, and finalize |
| `MajikLicenseRecipientPort` | `recipient` | Verify issuer authorization and eligibility, then sign acceptance locally |
| `MajikLicenseVerifierPort` | `verifier` | Evaluate issuer trust, signatures, acceptance, validity, finalization and policy |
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
  device/
  factory/
  format/
    mjklic/
  issuer/
  protocol/
    v1/
  recipient/
  revocation/
  runtime/
  serialization/
    json/
  verifier/
  majik-license.ts
  index.ts
```

The public root entry exports the classes, types, errors, validators, CBOR and protocol contracts, MJKLIC format, factory, service facades, runtime, device/revocation ports, and Majik adapters. The CLI is exported through its dedicated subpath so importing the main SDK does not execute Commander.

## Phase boundaries

| Phase | Responsibility |
|---|---|
| Phase 1 | Types, models, validators, error hierarchy, service/adapter ports, source layout, Commander command contracts, initial Vitest suites |
| Phase 2 | Concrete cbor-x adapter, strict JSON parser, exact CBOR wire mapping, `.mjklic` parser/serializer and independent vectors |
| Phase 3 | Majik Signature/Majik Key adapter implementations, issue/accept/collect/finalize cryptographic orchestration |
| Phase 4 | Complete verifier, trust resolution, expiry, seal/attestation validation, revocation and entitlement enforcement |
| Phase 5 onward | Activation receipt/service integration, device proof, app integration, adversarial hardening, release readiness |

