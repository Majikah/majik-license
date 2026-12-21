# MajikLicense Architecture and API Design

**Status:** Proposed architecture — not yet implemented.

## 1. Layered architecture

```text
Publisher application / game / service
             |
             v
      MajikLicenseRuntime (optional)
      - create / verify / protect
      - audience and entitlement policy
      - account and device context
             |
             v
       MajikLicenseVerifier
       - structural validation
       - issuer trust resolution
       - signature-policy checks
       - subject / audience / validity checks
       - revocation and device-policy adapters
             |
             v
        MajikLicense document
        - normalized immutable payload
        - signature envelope/proofs
        - JSON / CBOR / .mjklic
             |
             v
       MajikLicenseFactory
       - create validated drafts
       - parse JSON / CBOR / .mjklic
       - share canonicalization and codec logic
             |
             v
      Cryptographic ports/adapters
       - SignatureProvider -> Majik Signature
       - KeyIdentityProvider -> Majik Key
       - optional trust / clock / revocation / device providers
```

Issuer-side issuance is a separate path:

```text
Publisher's trusted issuance service
             |
       MajikLicenseIssuer
             |
       MajikLicenseFactory
             |
       SignatureProvider (Majik Signature)
             |
       signed .mjklic document
```

The issuer private key must never be bundled in a client SDK configuration or distributed with the published application.

## 2. Core module responsibilities

| Area | Responsibility | Must not own |
|---|---|---|
| `core/model` | Normalized immutable document, draft and value types | Crypto implementation |
| `core/schema` | Schema versions and structural contracts | Parsing side effects |
| `core/validation` | Shared field, relationship, and semantic validation | Duplicate validators per entry point |
| `core/canonical` | Deterministic signed-payload bytes and domain separation | Transport formatting |
| `core/errors` | Error taxonomy, codes, safe metadata | Secret/raw-payload logging |
| `factory` | Validated construction and parser dispatch | Issuer private-key operations |
| `protocol/v1` | V1 wire mapping and protocol-specific rules | Cross-version silent fallback |
| `serialization/json` | Strict JSON decode/encode | Signature policy decisions |
| `serialization/cbor` | Bounded CBOR decode/deterministic encode | Issuer trust decisions |
| `format/mjklic` | File/container framing and version dispatch | Business entitlement policy |
| `issuer` | Issuance workflow and issuer signing | Client-side license enforcement |
| `verifier` | Trust, signature, policy and validity evaluation | Trusting embedded keys by default |
| `device` | Device-key proof and attestation interfaces | Treating hardware serials as cryptographic identity |
| `revocation` | Revocation evidence/check interfaces | Assuming network reachability |
| `runtime` | Runtime integration, entitlement gating and `protect` | Claiming local code is unpatchable |
| `adapters/majik-signature` | Map domain operations to Majik Signature | Reimplementing signature primitives |
| `adapters/majik-key` | Map key identity and public-key descriptors to Majik Key | Persisting private key material in license files |

## 3. Proposed public classes

### MajikLicenseDraft

A validated, unsigned issuance input. It contains the normalized claims that an issuer intends to grant, but has no issuer proof and must never be treated as an issued or authorized license. Draft construction should be exposed through MajikLicenseFactory.createDraft(input).

### MajikLicense

An immutable issued-document model carrying the normalized payload and its proof bundle. Construction must go through validation; avoid public constructors that allow invalid internal state. A parsed instance may contain a purported issuer proof, but authenticity is established only after a configured verifier successfully checks it.

Proposed document operations:

- toJSON(): return a JSON-compatible object, not a JSON string.
- stringifyJSON(): return the JSON representation as text.
- toCBOR(): encode the deterministic CBOR document representation.
- toBytes(): encode the complete .mjklic container, including versioned framing defined by the format specification.

The final container design must keep the meaning of toCBOR() and toBytes() distinct. If the final format defines the .mjklic file as a bare CBOR item, the two encodings may be byte-identical, but the public API names still describe their respective contracts.

### MajikLicenseFactory

The single validated construction and parsing boundary. It should avoid becoming a second implementation of the same model/codec methods.

Proposed methods:

- createDraft(input): MajikLicenseDraft — validate publisher-supplied claims without signing them.
- fromJSON(input, options?): MajikLicense — normalize an already-decoded JSON-compatible object.
- parseJSON(text, options?): MajikLicense — strictly parse JSON text, including duplicate-key detection.
- parseCBOR(bytes, options?): MajikLicense — bounded CBOR parsing.
- parse(bytes, { format, ...options }): MajikLicense — parse a binary representation with an explicit "cbor" or "mjklic" format when detection is not unambiguous.

All methods must delegate to one schema validator, normalized model, and codec implementation. The factory must not imply that a parsed document has passed cryptographic verification.

### MajikLicenseIssuer

An issuer-facing service that accepts a MajikLicenseDraft and a narrow issuer-signing capability, then returns Promise<MajikLicense>. It may optionally collect or attach recipient acceptances after issuance, according to the document's signed acceptance policy. Raw private-key bytes should not be exposed through the public issuance API.

### MajikLicenseVerifier

A reusable verifier configured with trusted issuer keys/identities and policy adapters. It must return a structured result. Its convenience APIs should share one verification implementation:

- verifyDetailed(input): Promise<LicenseVerificationResult> — ordinary invalidity is represented in the result.
- verify(input): Promise<boolean> — convenience wrapper returning result.valid.
- verifyOrThrow(input): Promise<void> — throws a typed MajikLicenseVerificationError on invalidity.

### MajikLicenseRuntime

An optional application-side facade that composes the factory and verifier. It should provide an ergonomic integration surface without reimplementing parsing, signature checks, issuer trust resolution, or policy evaluation.

Proposed initialization shape:

    const runtime = MajikLicenseRuntime.create({
      license: licenseBytes,
      trustedIssuers: [publisherTrustedIssuer],
      audience: "com.publisher.product",
      subjectProvider: accountSubjectProvider,
      deviceProofProvider,
      revocationChecker,
    });

    const valid = await runtime.verify();
    const details = await runtime.verifyDetailed();
    await runtime.verifyOrThrow();

    const runPremiumEffect = runtime.protect(
      async (input: EffectInput) => runPremiumEffectImpl(input),
      { entitlement: "effects.premium" },
    );

create() should construct the runtime/configuration object; it should not silently conflate construction with verification. Verification remains explicit and asynchronous. The runtime should also expose hasEntitlement(name) and assertEntitlement(name) for direct entitlement checks.

subjectProvider and deviceProofProvider should return current proof/context. Caller-provided end-user JSON is untrusted input and must not be treated as verified identity merely because the caller passed it to create().

### Error classes

Use a base MajikLicenseError with stable code, category, and safe context. Public typed subclasses should include at least MajikLicenseVerificationError for failed verification and MajikLicenseAuthorizationError for a denied entitlement/protected operation.

## 4. protect() contract and limitations

protect(callback, requirement) should return a wrapper that checks the requested entitlement and applicable verification freshness before invoking the callback. The wrapper should preserve callback argument types and normalize its return to a promise:

    protect<TArgs extends unknown[], TResult>(
      callback: (...args: TArgs) => TResult | Promise<TResult>,
      requirement: LicenseRequirement,
    ): (...args: TArgs) => Promise<Awaited<TResult>>;

The wrapper should throw a typed MajikLicenseAuthorizationError (or return a separately documented result type) when access is denied. The API must define:

- Whether license verification is performed once, cached, or refreshed for every call.
- How freshness windows and offline leases are bounded.
- Whether a feature requires an entitlement string, quantity/seat check, or custom policy.
- How revocation/network errors are handled (fail closed, fail open within an explicit lease, or caller policy).
- How synchronous callbacks are supported without falsely promising a synchronous cryptographic verification path.

A wrapper is not tamper-proof. An attacker controlling the executable or process may remove the wrapper, patch the result, hook the function, or call an unwrapped implementation. protect() is a developer-ergonomics and defense-in-depth mechanism, not a secure sandbox. Sensitive operations should be authorized by a backend that the client cannot modify.

Avoid placing expensive full validation in every render frame or inner-loop operation. Gate feature entry points and sensitive operations; cache only immutable cryptographic results under a documented freshness policy.

## 5. Provider-neutral trust model

The core SDK should accept trusted issuer descriptors supplied by the application or a trust resolver. A descriptor may include:

- Stable issuer ID.
- Key ID/fingerprint.
- Algorithm IDs and public verification material.
- Validity period and status (if supplied by a trusted registry).
- Optional issuer certificate/delegation chain.

A license may carry issuer metadata and public-key hints, but those values must be compared to independently trusted configuration. Embedded keys alone must never make an unknown issuer trusted.

Majik Key and Majik Signature adapters should be the default first-party integration. Define narrow ports so future providers or externally managed key stores can integrate without changing the license schema.

## 6. Multiple subjects

The payload should contain a bounded, deterministically ordered `subjects` collection. Each subject has a stable opaque `subjectId`, an identity descriptor, optional subject-scoped entitlements/constraints, and optional account-key binding.

The schema must define whether entitlements apply to all subjects or may be scoped per subject. It must also define uniqueness rules for subject IDs and identity descriptors.

Recipient acceptance policy is independent:

- `none`: issuer signature alone authorizes the grant; no recipient signature is required.
- `all`: every configured subject must supply the required acceptance proof.
- `threshold`: at least `n` of the configured subjects must accept.

This policy must be included in the issuer-signed payload. A verifier must count only valid signatures from the expected subject keys and must not infer acceptance from signer count alone.

## 7. DRY and dependency rules

- One normalized model per schema version; avoid separate subtly different JSON and CBOR domain models.
- One canonical payload encoder used by issue and verify paths.
- One semantic validator called from factory, parser and issuer boundaries.
- Shared bounded-input utilities for byte length, string length, array count, nesting depth, duplicate detection and plain-object validation.
- Shared signer/issuer resolution and policy evaluation; no duplicate implementations in `MajikLicenseRuntime`.
- Adapters are thin. They map typed licensing operations to Majik Signature/Majik Key and translate dependency errors into stable SDK errors.
- Avoid circular imports; core domain types must not import application facades.
- Keep protocol-specific behavior under versioned directories.

## 8. Error handling

Use a base `MajikLicenseError` with stable `code`, `category`, and safe context. Expected categories include:

- `INPUT`: invalid argument or malformed object.
- `PARSE`: invalid JSON/CBOR/container framing.
- `LIMIT`: configured or protocol input bound exceeded.
- `SCHEMA`: unsupported or invalid schema.
- `CRYPTO`: unsupported algorithm or cryptographic operation failure.
- `TRUST`: unknown, untrusted, expired, or revoked issuer key.
- `SIGNATURE`: missing or invalid issuer/subject signature.
- `POLICY`: audience, recipient, entitlement, or constraint failure.
- `VALIDITY`: not-yet-valid, expired, or invalid time window.
- `DEVICE`: missing or invalid device proof.
- `REVOCATION`: revoked, stale, or unavailable revocation evidence.

Malformed untrusted data should not leak raw secret material, enormous input fragments, or sensitive subject data into messages/logging. Verification APIs should distinguish expected invalidity from unexpected programmer/runtime failures.

## 9. Suggested source layout (future implementation)

```text
src/
  core/
    model/
    schema/
    validation/
    canonical/
    errors/
    limits/
  protocol/
    v1/
  serialization/
    json/
    cbor/
  format/
    mjklic/
  factory/
  issuer/
  verifier/
  device/
  revocation/
  runtime/
  adapters/
    majik-key/
    majik-signature/
  index.ts

test/
  unit/
  protocol/
  serialization/
  security/
  adversarial/
  fixtures/
```

This is an initial logical layout, not a requirement to create empty implementation directories in the documentation PR.
