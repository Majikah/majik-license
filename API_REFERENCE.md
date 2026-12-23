# API reference

This page describes the public API exported from the `@majikah/majik-license` package root and its supported subpath exports. The installed TypeScript declarations are the definitive source for exact signatures and generic types.

## Package entry points

| Import | Purpose |
|---|---|
| `@majikah/majik-license` | Main SDK, types, factory, issuer, recipient, verifier, runtime, codecs, adapters, and protocol exports. |
| `@majikah/majik-license/cli` | CLI entry point, provider contract, program helpers, and CLI handler factories. |
| `@majikah/majik-license/protocol` | Protocol dispatcher and handler contracts. |
| `@majikah/majik-license/protocol/v1` | MJKLIC V1 protocol-specific utilities and types. |
| `@majikah/majik-license/utils` | Validated document helpers, encoding, digests, inspection, serialization, and version helpers. |
| `@majikah/majik-license/cbor` | Deterministic-CBOR codec contracts and implementation. |

## Typical publisher setup

```ts
import {
  CborXDeterministicCodec,
  StrictJsonCodecV1,
  MajikLicenseFactory,
  MajikLicense,
  MajikLicenseIssuer,
  MajikLicenseIssuerV1Service,
  MajikSignatureV2Adapter,
} from "@majikah/majik-license";

const cbor = new CborXDeterministicCodec();
const json = new StrictJsonCodecV1();
const codecs = { cbor, json };
const factory = new MajikLicenseFactory(codecs);

// Obtain this handle from the publisher's own Majik Key integration.
const issuerKey = await loadPublisherMajikKey();

const signatureAdapter = new MajikSignatureV2Adapter({
  signingKey: issuerKey,
  cbor,
});
const issuerService = new MajikLicenseIssuerV1Service({
  issuerId: "publisher.example",
  issuerKeyId: "publisher-signing-key",
  signingKey: issuerKey,
  factory,
  cbor,
  signatureAdapter,
});
const issuer = new MajikLicenseIssuer(issuerService);
const sdk = new MajikLicense({ codecs, issuer });
```

## Main classes

### `MajikLicense`

The version-aware root orchestrator. It owns codec configuration, protocol registration, version detection, parsing, draft helpers, and optional one-call issue methods.

- `new MajikLicense(options)` — create the SDK. Required: `codecs`; optional: an `issuer`, size limits, additional protocol handlers, and a V1 payload canonicalizer.
- `getProtocolDescriptor(input)` — read the declared protocol, payload schema, and container versions without fully validating the document.
- `getProtocolVersion(input)` — return the declared protocol version.
- `resolveProtocol(input)` — find the exact registered handler for the document's version tuple. Unsupported versions fail closed.
- `fromJSON(input)` — validate and materialize a document object.
- `parseJSON(text)` — strict-parse JSON text, reject duplicate/prototype-sensitive keys, then dispatch by version.
- `fromCBOR(bytes)` — decode one deterministic-CBOR document, then dispatch by its version tuple.
- `deserialize(input)` — accept a document object, JSON string, or `Uint8Array` CBOR input.
- `createDraft(input)` — create a validated V1 draft.
- `createSingleUserLicenseDraft(input)`, `createMultiUserLicenseDraft(input)`, `createPerpetualLicenseDraft(input)` — create common license profiles.
- `issue(draft, options?)` — issue a validated draft using the configured issuer.
- `issueSingleUserLicense(input, options?)`, `issueMultiUserLicense(input, options?)`, `issuePerpetualLicense(input, options?)` — create and issue in one call.

The root class requires injected codecs. A ready-made setup is available through `CborXDeterministicCodec` and `StrictJsonCodecV1`.

### `MajikLicenseV1Api`

The explicit V1 surface available from `sdk.v1`. Provides V1 draft creation and V1 JSON/CBOR parsing for code that intentionally targets that protocol generation.

### `MajikLicenseFactory`

The validated construction and parsing boundary.

- `new MajikLicenseFactory(codecs, options?)`
- `MajikLicenseFactory.createDraft(input, options?)`
- `createSingleUserLicenseDraft(input)`
- `createMultiUserLicenseDraft(input)`
- `createPerpetualLicenseDraft(input)`
- `fromJSON(input)` and `toDocument(input)`
- `parseJSON(text)`, `parseCBOR(bytes)`, and `parse(bytes, options)`

The profile helpers create unsigned drafts. They do not invent issuer, audience, entitlement, validity, acceptance, or activation policy.

### `MajikLicenseIssuer`

Issuer lifecycle facade around a `MajikLicenseIssuerPort`.

- `issue(draft, options?)` — sign and issue a validated draft.
- `createSubjectEnrollmentChallenge(draft, options)` — create a short-lived challenge for an issuer-controlled enrollment flow when the configured port supports it.
- `issueWithGeneratedRecipientKey(draft, options)` — optional host-provider workflow for generating a recipient key and issuing its license. The returned recovery-material handle is sensitive, one-time, and separate from the license.
- `collectAcceptance(currentPending, recipientResponse)` — verify and merge one recipient acceptance response into the current pending license.
- `finalize(pending)` — seal and attest a pending license after its signed acceptance policy is satisfied.

### `MajikLicenseRecipient`

Recipient-side acceptance facade.

- `accept(pending, options)` — verify the pending grant and issuer trust, then append the authenticated subject's designated acceptance signature through its local key provider.

### `MajikLicenseVerifier`

Verification facade around a configured verifier port.

- `verifyDetailed(input, options?)` — return the individual checks, issues, finalization state, activation status, and usability.
- `verify(input, options?)` — convenience boolean indicating whether verification passed.
- `verifyOrThrow(input, options?)` — throw `MajikLicenseVerificationError` when verification fails.
- `createSubjectSessionChallenge(input, options)` — prepare a fresh subject-session proof challenge when supported.
- `createDeviceProofChallenge(input, options)` — prepare a registered-device proof challenge when supported.
- `createRequiredProofChallenges(input, options)` — prepare both required proofs in one operation.

### `MajikLicenseRuntime`

Optional feature authorization helper.

- `MajikLicenseRuntime.create(options)` — configure the license, verifier, and static or per-check verification context.
- `verifyDetailed()`, `verify()`, `verifyOrThrow()` — run verification.
- `hasEntitlement(requirement)` — return false unless the license is valid, finalized, usable, and grants the requested entitlement.
- `assertEntitlement(requirement)` — throw when the requested right is not usable.
- `protect(callback, requirement)` — return an async callback that checks the entitlement before invoking the original function.

`protect()` is a client-side helper, not a security boundary against a modified client. Protect valuable server operations independently.

### Concrete V1 services

The SDK also exports concrete lifecycle services for advanced integrations:

| Class | Purpose |
|---|---|
| `MajikLicenseIssuerV1Service` | Signs the canonical payload, manages issuer-side acceptance collection, seals the envelope, and creates the finalization attestation. |
| `MajikLicenseRecipientV1Service` | Validates issuer trust and the pending envelope, then adds one recipient acceptance record. |
| `MajikLicenseVerifierV1Service` | Verifies issuer trust, signatures, algorithms, acceptance, validity, audience, subject, activation, revocation, device proofs, and extensions. |
| `MajikLicenseActivationReceiptVerifierV1` | Verifies detached activation receipts against independent activation-authority trust and durable single-use challenge/seat state. |

These services require host-supplied providers where appropriate. See the [installation guide](INSTALLATION_GUIDE.md) and [provider contracts](docs/ARCHITECTURE.md).

## Codecs and cryptographic adapters

| Export | Use |
|---|---|
| `CborXDeterministicCodec` | Deterministic CBOR encoding/decoding with MJKLIC-specific preflight and bounds. |
| `StrictJsonCodecV1` | Strict JSON decoding for draft input and inspection; rejects duplicate object keys. |
| `MjklicContainerCodec` | Encodes/decodes the MJKLIC V1 CBOR document container. |
| `MajikKeyProviderAdapter` | Maps authenticated subject IDs to local Majik Key handles and signs through those handles. |
| `MajikSignatureV2Adapter` | Signs, appends, verifies, seals, and attests MJKLIC V1 using Majik Signature V2. |

The key provider exposes public key descriptors and signing operations; it must not export private key bytes into the license SDK. A verifier adapter can be created without a signing key.

## Core data types

Commonly used exported contracts include:

| Type | Meaning |
|---|---|
| `LicensePayloadV1` | Signed V1 license claims. |
| `MjklicDocumentV1` | Outer V1 document containing payload, proofs, and optional display metadata. |
| `LicenseSubject` / `SubjectContext` | Subject identity and authenticated request context. |
| `IssuerDescriptor` / `TrustedIssuerKey` / `IssuerTrustProvider` | Issuer identity and independently provisioned trust. |
| `EntitlementGrant` / `EntitlementRequirement` | Granted capability and runtime requirement. |
| `LicenseValidity` | Issue, not-before, and optional expiry times. |
| `RecipientAcceptancePolicy` | `none`, `all`, or `threshold` acceptance choices. |
| `LicenseActivationPolicyV1` / `ActivationReceiptV1` | Signed activation requirement and detached receipt. |
| `VerificationOptions` | Authenticated audience, subject, time, device, revocation, and proof context. |
| `VerificationResult` | Separate validity, finalization, activation, usability, checks, and issues. |
| `LicenseMetadata` | Unsigned, replaceable display-only metadata. |
| `LicenseLimits` | Configurable parser and model bounds subject to protocol hard ceilings. |
| `MajikLicenseDocumentModel` / `ProtocolHandler` | Protocol-neutral versioned document-model contracts. |

The SDK also exports typed contracts for subject enrollment, subject-session proofs, device registration and proofs, revocation, critical extensions, provisioning, serialization, codecs, and structured errors. Their detailed descriptions are included in the generated TypeScript declaration comments and the source modules under `src/core/types`.

## CLI API

Import from `@majikah/majik-license/cli`:

- `createProgram(options?)` — create an injectable Commander program.
- `runProgram(program, argv)` — execute a Commander program with consistent exit handling.
- `main(argv?, options?)` — production CLI entry point.
- `loadCliHandlers(providerModulePath?)` — load a host ESM provider module.
- `createLifecycleCliHandlers(dependencies)` — build lifecycle handlers from a factory and host-owned issuer, recipient, and optional verifier resolvers.

See [CLI_README.md](CLI_README.md) for all commands and the provider module interface.

## Errors and security-sensitive behavior

The public API exports structured `MajikLicenseError` subclasses for input, configuration, schema, parsing, policy, trust, cryptographic, validity, authorization, and verification failures. Prefer handling the documented error code and safe message; do not expose private provider errors or secret context to an end user.

Parsing and inspection do not establish trust. A finalized file is not necessarily usable: verify against an independent issuer trust source and enforce every required activation/runtime gate.
