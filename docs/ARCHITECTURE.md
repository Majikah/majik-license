# MajikLicense Architecture and API Design

**Status:** Phase 1 source/API scaffold complete; Phase 2 strict serialization is integrated across root/factory/model/container; Phase 3 crypto adapters and concrete issuer/recipient V1 lifecycle services are implemented. Phase 4 includes the concrete V1 verifier, independent issuer/activation-authority trust, finalization/seal/attestation checks, stateful activation challenge consumption contracts, revocation freshness policy, critical-extension evaluation, provider-backed CLI verification, and runtime entitlement gating. Local validation remains pending. Application trust-store implementation, production durable activation/revocation storage, delegated authority chains, authenticated enrollment, secure generated-key provider/delivery, and session/device proof remain host/follow-on work.

## 1. Layered architecture

```text
Publisher application / game / service
             |
             v
       MajikLicense (root SDK orchestrator)
       - detect declared protocol/schema/container versions
       - dispatch once to the matching version handler
       - parse JSON / deterministic CBOR
       - expose current and explicit version APIs (v1)
             |
       +------------------------------+
       |                              |
       v                              v
  MajikLicenseIssuer          MajikLicenseRuntime (optional)
  - issue / collect           - verify / protect
  - finalize                  - audience and entitlement policy
       |                      - account and device context
       |                              |
       +--------------+---------------+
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
             Version-specific document model
             - immutable normalized payload and proof bundle
             - version-owned JSON / CBOR / .mjklic mapping
                      |
                      v
             Protocol handler and shared codec ports
             - strict JSON / deterministic-CBOR codecs
             - Majik Signature / Majik Key adapters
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

The issuer private key must never be bundled in a client SDK configuration or distributed with the published application. The same exclusion applies to end-user private keys: protocol handlers and adapters receive key handles/providers and must never serialize secret bytes into a license document. The ordinary SDK and adapter APIs remain secret-free. The sole planned exception is the dedicated issueWithGeneratedRecipientKey() result, which may return recipient recovery material outside the license for separately authenticated delivery; that result is sensitive publisher-custodial data and must never be serialized with the license.

## 2. Core module responsibilities

| Area | Responsibility | Must not own |
|---|---|---|
| `core/model` | Protocol-neutral immutable document-model contract, V1 document model, draft and value types | Crypto implementation |
| `core/utils` | Pure shared encoding, collection, stable comparison, signer/digest/version helpers; validated builders, parsers and unverified inspection facade | Protocol-specific policy, cryptographic verification, automatic mutation of signed documents |
| `core/schema` | Schema versions and structural contracts | Parsing side effects |
| `core/validation` | Shared field, relationship, and semantic validation | Duplicate validators per entry point |
| `core/canonical` | Deterministic signed-payload bytes and domain separation | Transport formatting |
| `core/errors` | Error taxonomy, codes, safe metadata | Secret/raw-payload logging |
| `majik-license.ts` | Public root orchestrator: version detection, exact handler dispatch, JSON/CBOR parsing, current protocol and explicit version API | Version-specific schema/proof semantics or cryptographic trust decisions |
| `factory` | V1 validated construction and parsing primitives, used by the explicit `v1` API | Root version detection or issuer private-key operations |
| `protocol/protocol-handler.ts` | Version-neutral typed handler contract and shared named-input interfaces | Version-specific payload/wire semantics |
| `protocol/dispatch.ts` | Inspect declared versions and select exactly one supported handler | Parser retries or downgrade fallback |
| `protocol/vN` | Version-owned payload types, handler, validator, canonicalization rules, proofs, and wire mapping | Rewriting historical protocol semantics in shared core |
| `serialization/json` | Strict JSON codec port plus concrete duplicate-key-aware JSON implementation for secondary interchange/inspection | Signed binary representation; JSON is never the canonical signed form |
| `core/cbor` | RFC 8949 core-deterministic codec port, strict preflight scanner, and concrete cbor-x-backed implementation | Version-specific wire-field mapping or trust decisions |
| `format/mjklic` | V1 single-item document boundary and container codec integration point | Root/factory wiring of the V1 byte-field mapper and complete container conformance (next Phase 2 batch) |
| `format/mjklic` | File/container framing and version dispatch | Business entitlement policy |
| `issuer` | Issuance workflow, issuer-first algorithm selection, recipient-signature workflow, finalization and sealing | Client-side license enforcement or private-key export |
| `verifier` | Trust, exact algorithm-set/signature verification, signed expiry, envelope-seal integrity, policy and validity evaluation | Trusting embedded keys by default or treating a seal as a signer signature |
| `device` | Device-key proof and attestation interfaces | Treating hardware serials as cryptographic identity |
| `activation` | Detached receipt, authority trust, and durable challenge/seat-state provider contracts; verify signed receipts and consume one-time activation state | Shipping a publisher database adapter, trusting receipt-supplied seat limits, or treating local flags as activation |
| `provisioning` (issuer-side operation) | Coordinate explicit recipient-key provisioning and return a dedicated sensitive issuance result | Mixing recovery secrets into V1 document models, generic adapters, or `.mjklic` serialization |
| `revocation` | Trusted revocation-status provider interface and verifier-enforced reference binding, status age, and expiry | Treating provider output as self-authenticating or assuming offline freshness |
| `runtime` | Runtime integration, entitlement gating and `protect` | Claiming local code is unpatchable |
| `adapters/majik-signature` | Map domain operations to Majik Signature V2; resolve registered signature algorithms; apply issuer algorithm policy, `validUntil`, and V2 envelope seal operations | Reimplementing signature primitives or silently substituting algorithms |
| `adapters/majik-key` | Resolve public-key sets/fingerprints and request in-place signing through a user-unlocked key handle | Exporting or persisting private key material |
| `adapters/majik-envelope` (optional) | Future encrypted challenge transport only when decryption-key possession is explicitly required | Mandatory dependency for ordinary signing-key proof-of-possession |

### Developer utilities and DRY boundary

The `src/core/utils` directory owns small, deterministic helpers reused by multiple layers. Internal modules import the focused helper file they need; the public `src/core/utils/index.ts` barrel is for SDK consumers and the `majik-license/utils` package subpath.

The public utility surface includes `buildLicensePayloadV1`, `createLicenseDraft`, `createLicenseDocumentV1`, `parseLicensePayloadV1`, `parseLicenseDocumentV1`, and `inspectLicenseDocumentV1`. These delegate to the existing V1 validators and immutable models rather than maintaining a second schema implementation. Pure helpers provide canonical Base64url conversion, duplicate-aware set comparison, signer-set normalization, stable JSON comparison text, digest mapping/comparison, and dotted numeric-version comparison.

The stable JSON helper is never used as the signed representation. MJKLIC V1 signatures continue to use the V1 domain-separated deterministic-CBOR canonicalizer. The utilities parser and inspector are structural only: inspection always reports `verificationStatus: "unverified"`, and cryptographic trust, finalization, activation, revocation and entitlement usability remain verifier/runtime responsibilities.

There is deliberately no generic migration/upgrade helper yet. No later protocol or payload-schema version is defined; changing a signed V1 payload invalidates its issuer signature and finalization attestation. A future migration must specify the source/target versions, field mapping, compatibility rules, and whether the result requires issuer re-issuance before an API is added.

### Protocol-versioned implementation model

MajikLicense follows the protocol-handler architecture used by the [Majik Signature SDK](https://github.com/Majikah/majik-signature). The reference implementation separates the shared [ProtocolHandler contract](https://github.com/Majikah/majik-signature/blob/main/src/protocol/protocol-handler.ts), version-specific handlers such as [V2](https://github.com/Majikah/majik-signature/blob/main/src/protocol/v2/handler.ts), and the root [version-dispatching facade](https://github.com/Majikah/majik-signature/blob/main/src/majik-signature.ts).

The MajikLicense implementation now provides a corresponding root orchestrator in `src/majik-license.ts`. It registers V1 automatically, accepts additional version handlers, detects the exact `protocolVersion` + `payload.schemaVersion` + `containerVersion` tuple, and delegates validation/model creation to the selected handler. For CBOR, the root first decodes the generic CBOR value, reads the stable top-level version tuple, then invokes the selected handler's optional `decodeWireDocument()` hook to normalize version-owned byte fields before validation/model creation. It does not retry another protocol after a failure.

```text
src/protocol/
  protocol-handler.ts    # version-neutral handler contract
  dispatch.ts            # strict declared-version dispatch
  v1/
    handler.ts           # V1 public operations
    types.ts             # V1-only public/wire types
    payload.ts           # V1 normalized payload model
    validator.ts         # V1 structural and semantic rules
    canonical.ts         # V1 domain-separated canonical bytes
    proofs.ts            # V1 issuer, recipient and subject proof rules
    wire.ts              # V1 JSON/CBOR/container mapping
  v2/                    # added only when a distinct V2 protocol is designed
```

The root `MajikLicense` facade exposes the current protocol for ordinary use and the explicit `v1` API for version-specific workflows. It is configured with injected strict JSON and deterministic-CBOR codecs. `MajikLicense.getProtocolVersion()` and `getProtocolDescriptor()` inspect parsed document metadata or the immutable descriptor carried by a versioned model. A protocol handler uses version-specific types and returns its own immutable, branded document model through `createModel()`. Every model exposes a frozen `protocolDescriptor`; the root confirms it matches the exact source tuple. Handler functions and supported-version arrays are snapshotted when registered, so mutation of a caller-owned handler cannot change the active registry. New protocol generations must not mutate old handlers or reinterpret old signed bytes.

Version dispatch must use the declared protocol/container metadata. Once a version is selected, a parse or verification failure is final. Unknown versions, unsupported schema versions, and unsupported signature profiles fail closed; the SDK must never retry the same data under an older version. Shared core code may provide stable primitives (bounded byte readers, deterministic-CBOR helpers, error utilities), but each protocol directory owns its security semantics and canonicalization contract.

The initial implementation only needs V1. The directory shape is an extension boundary, not a requirement to create empty future-version directories before they are designed.

## 3. Proposed public classes

### MajikLicenseDraft

A validated, unsigned issuance input. It contains the normalized claims that an issuer intends to grant, but has no issuer proof and must never be treated as an issued or authorized license. Draft construction is exposed through the root `MajikLicense.createDraft(input)` (current protocol) or the explicit `sdk.v1.createDraft(input)`; the underlying `MajikLicenseFactory.createDraft(input)` remains a low-level V1 construction primitive.

### MajikLicense

The public, configured root orchestrator. It owns the protocol registry and selects a handler from the explicit version tuple before parsing or materializing a document. It exposes `currentProtocolVersion`, `getProtocolVersion()`, `getProtocolDescriptor()`, `fromJSON()`, `parseJSON()`, `fromCBOR()`, `deserialize()`, `createDraft()`, and the explicit `v1` API. The root requires injected strict JSON and deterministic-CBOR codecs and never infers a protocol by trying parsers in sequence.

### MajikLicenseDocumentV1

The immutable V1 issued-document model carrying the normalized payload and its proof bundle. Construction must go through validation; avoid public constructors that allow invalid internal state. A parsed instance may contain a purported issuer proof, but authenticity is established only after a configured verifier successfully checks it. The package exports it explicitly as `MajikLicenseDocumentV1` / `MajikLicenseRecordV1`; the root orchestrator owns the unqualified `MajikLicense` name.

Proposed document operations:

- toJSON(): return a JSON-compatible object, not a JSON string.
- stringifyJSON(): return the JSON representation as text.
- toCBOR(): encode the deterministic CBOR document representation.
- toBytes(): encode the complete .mjklic container, including versioned framing defined by the format specification.

The final container design must keep the meaning of toCBOR() and toBytes() distinct. If the final format defines the .mjklic file as a bare CBOR item, the two encodings may be byte-identical, but the public API names still describe their respective contracts.

### MajikLicenseFactory

The V1 validated construction and parsing primitive used behind the root orchestrator and the explicit `v1` API. The package root should generally be the consumer entry point. The factory remains available for advanced, explicitly V1-specific construction. It is not the version-neutral protocol dispatcher. It is the single validated construction and parsing boundary for V1. It should avoid becoming a second implementation of the same model/codec methods.

Proposed methods:

- createDraft(input): MajikLicenseDraft — validate publisher-supplied claims without signing them.
- fromJSON(input, options?): MajikLicenseDocumentV1 — normalize an already-decoded JSON-compatible V1 object.
- parseJSON(text, options?): MajikLicenseDocumentV1 — strictly parse JSON text, including duplicate-key detection.
- parseCBOR(bytes, options?): MajikLicenseDocumentV1 — bounded CBOR parsing.
- parse(bytes, { format, ...options }): MajikLicenseDocumentV1 — parse a binary representation with an explicit "cbor" or "mjklic" format when detection is not unambiguous.

All methods must delegate to one schema validator, normalized model, and codec implementation. The factory must not imply that a parsed document has passed cryptographic verification.


### MajikLicenseIssuer

The issuer-facing service owns the authorization and finalization boundary. `MajikLicenseIssuerV1Service` is the concrete V1 implementation of `MajikLicenseIssuerPort`. Its implemented operations are:

- `issue(draft, options?)`: validate the draft, establish the V2 signer allowlist and issuer-controlled algorithm policy, sign the canonical license payload, and return a pending license when acceptance is required. With acceptance mode `none`, it may finalize immediately.
- `collectAcceptance(currentPending, recipientResponse)`: parse/validate an untrusted response and merge exactly one new valid recipient acceptance record into the issuer's current pending state. It MUST verify that the response is bound to the same license ID, canonical payload digest, issuer signature, issuer key ID, envelope policy, and required algorithm set. It MUST reject changed claims, replaced or conflicting existing signatures, unknown signers, duplicate subjects, and responses containing more than one new acceptance record. It must preserve signatures already collected by the issuer.
- `finalize(pendingLicense)`: independently revalidate the issuer signature, envelope policy, every recipient acceptance statement/signature, signer eligibility, exact algorithm set, time policy, and acceptance threshold. Only then may it apply the envelope seal and create the issuer-signed finalization attestation. It MUST reject a sealed or already-finalized input rather than mutate it.
- `issueWithGeneratedRecipientKey(draft, options)`: an explicit, opt-in operation restricted to one subject, acceptance mode `none`, and subject proof omitted/`none`; the issuer service asks a separate `RecipientKeyProvisioningProvider` for a public binding and one-time recovery handle, adds only that binding to the draft, then uses the same signing/finalization path. The facade validates the returned finalized document and guards one mnemonic reveal/idempotent disposal. A concrete provider and authenticated delivery remain application/provider responsibilities.

The service revalidates the issuer record, exact issuer-committed signer descriptors, algorithm set, expiry, and every recipient acceptance statement before each collection and again before finalization. `collectAcceptance()` merges exactly one new eligible record into the issuer's current pending envelope, preserving previously collected records when a response was based on an older pending copy. For acceptance `none`, `issue()` seals and attests immediately; for `all`/`threshold`, it returns a pending model until the policy is met. The finalization statement hashes the exact deterministic-CBOR V2 envelope wire map after sealing. This concrete service uses a configured local issuer identity. Recipients and verifiers resolve trusted issuer keys independently through the IssuerTrustProvider; the trust store, rotation policy and distribution of trusted descriptors remain application responsibilities.

The issuer MUST treat every returned file/document as untrusted input, even if it was previously generated by this SDK. It MUST NOT rely solely on a prior `collectAcceptance()` result or in-memory validation flag. Finalization repeats the security-critical verification against the exact input state.

### Revocation and critical-extension policy

A license with a signed revocation reference requires a configured `RevocationProvider`. The verifier checks that the returned status is for the exact revocation ID, license, and issuer; that `checkedAt` is not in the future or older than `maximumRevocationStatusAgeSeconds` (five-minute default, capped at 24 hours); and that `expiresAt` remains valid. Revoked, unknown, stale, mismatched, or unavailable status blocks usability. The host provider is the trust boundary for the status source; no built-in signed-list or offline-lease transport is claimed.

Critical extensions require the trusted `CriticalExtensionEvaluator` injected into the concrete verifier. The evaluator must recognize the namespace and evaluate the exact signed extension value against verifier-derived context. Unknown non-critical extensions remain ignorable; missing evaluators, unsupported namespaces, exceptions, malformed results, and policy denials fail closed.

### Activation and recipient-key provisioning

Activation is a separate verifier/runtime boundary. The signed V1 payload requires an explicit activationPolicy of none or required. With none, no receipt is required. With required, a cryptographically verified finalized license remains unusable until a detached receipt verifies for the current subject. The receipt binds the exact finalized license digest, issuer, subject, recipient key fingerprint, activation authority, challenge/activation IDs, and time. The concrete verifier checks the authority signature and independent authority trust, then requires `ActivationStateProvider.consumeChallenge()` to atomically bind and consume the one-time challenge and commit its seat reservation. The same still-active receipt may be verified repeatedly without consuming another seat; altered/replayed activations fail. The SDK defines `issueChallenge()` / `consumeChallenge()` contracts but does not ship a publisher database adapter. Seat limits and scopes are held in trusted activation-service configuration, not receipt-supplied policy. The provider must use shared durable state across service instances. Transfer/reactivation, first-time enrollment, revocation state, and issuer-delegation chains remain separate work. See [activation state and seat policy](ACTIVATION_STATE_AND_SEATS.md).

The recommended key-custody flow is recipient-side key generation, with only the public key sent to the issuer. A publisher may opt into issueWithGeneratedRecipientKey() with a separate RecipientKeyProvisioningProvider for a zero-setup workflow. That method returns a dedicated GeneratedRecipientKeyIssueResult containing the finalized `MajikLicenseDocumentV1`, the exact public SubjectKeyBinding inserted in the selected subject, and a one-time recipient-provisioning secret handle. The facade enforces a single mnemonic reveal and idempotent disposal. The mnemonic is intentionally outside the license and must be delivered separately over a recipient-authenticated channel. This is a publisher-custodial bootstrap: the publisher's provisioning process temporarily has access to the recovery secret. It must not be the default high-assurance mode.

The Phase 1 source tree includes a dedicated `RecipientKeyProvisioningProvider`, `OneTimeRecipientProvisioningMaterial`, and `GeneratedRecipientKeyIssueResult` contract. Only that explicitly sensitive result may expose recovery material. Ordinary issue results, `MajikLicense`, `MajikKeyProvider`, adapters, serializers, CLI arguments, and `.mjklic` files remain secret-free. The activation-receipt verifier is independently configured and consumes detached receipt evidence through `VerificationOptions`; it never changes the finalized license. See [activation and key provisioning](ACTIVATION_AND_KEY_PROVISIONING.md) for the lifecycle, delivery requirements, and threat trade-offs.

### MajikLicenseRecipient

A recipient-facing service that holds no issuer authority. MajikLicenseRecipientV1Service implements the accept(pendingLicense, options) port. The caller provides the authenticated subject ID and required application audience, a local public-binding provider, a recipient-bound Majik Signature adapter, and an independent IssuerTrustProvider. The operation MUST:

1. Strictly parse and validate the pending document.
2. Verify the issuer signature and issuer trust using independently configured publisher trust; keys embedded in the document are not self-trusting.
3. Verify the requested audience, license ID, validity window, subject identity expected by the client, and the issuer-authenticated acceptance key binding.
4. Confirm the envelope is pending, unsealed, and permits this exact signer and complete key set.
5. Build the canonical `MJKLIC:RECIPIENT-ACCEPTANCE:V1` statement for the selected subject and exact payload digest.
6. Use a local Majik Signature adapter backed by the recipient's Majik Key handle to sign with every issuer-required algorithm, without exporting private key bytes.
7. Verify the returned record, timestamp, expiry, algorithms and preservation of prior signatures; append exactly one record for the requested subject and return a new immutable pending MajikLicenseDocumentV1.

The recipient MUST refuse to sign if the issuer authorization is invalid, the subject does not match, the acceptance key binding is missing/ambiguous, the document is expired or not yet valid, the envelope is sealed, or the required keypair set is incomplete. A repeated acceptance from the same signer MUST NOT create a second distinct acceptance; conflicting replacements are rejected. The concrete service requires a currently active issuer trust key and checks its configured validity interval. The application remains responsible for authenticating the subject context and supplying the trust store; signing does not itself establish a real-world identity.

### MajikLicenseVerifier

A reusable verifier configured with trusted issuer keys/identities and policy adapters. It must return a structured result. Its convenience APIs should share one verification implementation. The result keeps four concerns separate: `valid` (issuer/document cryptographic verification), `finalized` (seal and finalization state), `activationStatus` (`not-required`, `required`, `activated`, or `invalid`), and `usable` (all applicable entitlement/runtime gates passed). `verify()` returns document validity, not entitlement usability; runtime gates always require `usable === true`.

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

### Concrete first-party cryptographic adapters

The first-party `MajikKeyProviderAdapter` and `MajikSignatureV2Adapter` implement the provider boundaries without putting key material in the license model.

- `MajikKeyProviderAdapter` resolves an authenticated subject ID to a local `MajikKey`, publishes the complete configured public signing-key descriptors, checks the account fingerprint before local signing, and returns only raw signature components for detached proof requests. It never exports private-key bytes or recovery material.
- `MajikSignatureV2Adapter` is bound to one local `MajikKey` for signing operations and to the deterministic-CBOR codec for finalization-statement canonicalization. It resolves algorithm support dynamically, creates the V2 issuer policy/allowlist, appends role-specific records over NUL-domain-prefixed inputs, applies/verifies the envelope seal, and signs the detached finalization statement.
- A verification-only `MajikSignatureV2Adapter` can be constructed without a `MajikKey`. Its `verify()` method requires an expected public signer descriptor obtained from independent issuer trust or an issuer-authenticated subject binding. It compares that descriptor with the V2 policy allowlist before checking the selected record; it never treats a key copied from an untrusted signature record as trusted.
- `verify()` checks one record at a time. Issuer and recipient records sign different canonical messages and domains; a verifier must independently verify the issuer payload record and each required recipient acceptance record.

These adapters are cryptographic building blocks, not the complete issuer/recipient lifecycle. They do not resolve issuer trust, authenticate subject accounts, determine acceptance eligibility, run the issue/collect/finalize state machine, evaluate activation, or enforce revocation/entitlements. The envelope seal is a hash-based integrity commitment, not a new digital signature or physical write protection. See [first-party cryptographic adapters](CRYPTO_ADAPTERS.md).

### Issuer-controlled algorithm policy and signature expiration

MajikLicense must use Majik Signature's live signature-handler registry as the source of truth for supported signature algorithms. Do not duplicate the algorithm list in MajikLicense. The default issuance profile is Majik Signature's Hybrid Standard (Ed25519 + ML-DSA-87). Issuers may explicitly select any non-empty set of supported signature-purpose algorithms available to their key and the installed SDK. Experimental algorithms require an explicit opt-in.

For each license, configure the Majik Signature V2 envelope policy with `algorithms: { mode: "issuer" }`. The issuer must sign first. The exact algorithm IDs used by that first signature become the required set for every later signer in the envelope and are bound by the V2 policy commitment. The verifier compares exact sets and requires every algorithm-specific signature to pass. This is AND semantics, not a choice among alternatives. If a signer lacks any required Majik Key keypair, the operation fails without reducing the algorithm set.

Every MJKLIC V1 envelope must also use `signers: { mode: "allowlist", allowedSigners: [...] }`. The allowlist always contains the issuer; with recipient acceptance disabled it contains only the issuer, and with acceptance enabled it contains only the eligible, issuer-enrolled subject key descriptors. This prevents an unknown signer from being appended while a pending license is being assembled.

The default Hybrid Standard set is used when the issuer supplies no override. Profile names are convenience labels; canonical algorithm IDs are authoritative. Do not hard-code the current list of algorithms or assume that every supported algorithm has the same security level. The issuer is responsible for choosing an appropriate combination and explicitly accepting experimental status where applicable.

MJKLIC's optional `validity.expiresAt` is mapped exactly to Majik Signature V2's signed `validUntil` on the issuer signature and every required signer record. If `expiresAt` is absent, omit `validUntil` entirely and the signature has no time expiry. If present, the timestamps must be the same canonical instant. Majik Signature V2 verifies this expiration as part of signature verification; MJKLIC still independently evaluates `notBefore` and its overall validity policy.

### Subject public-key binding and proof of possession

MJKLIC V1 embeds the complete public-key descriptors and public-key bytes for every declared subject key binding in the issuer-signed payload. A resolver cannot substitute missing public bytes in a V1 document. External providers may locate the corresponding local signing key handle and cross-check its fingerprint against the embedded binding, but the public bytes remain in the license. These values are public data, never secrets; they become an authenticated subject binding only because the issuer signs the payload after validating the binding. Enrollment/session subjectProofPolicy requires exactly one embedded SubjectKeyBinding per subject; that binding carries the complete algorithm public-key set, avoiding ambiguity about which key signs the proof. The special issuer-generated recipient-key issuance facade is limited to omitted/none subjectProofPolicy; it does not claim enrollment/session proof before the recipient has received and controlled the generated key.

**Enrollment flow:**

1. The recipient authenticates to the publisher's account/enrollment system. This is the identity-association step; possession of a key alone does not prove a person's legal identity.
2. The client unlocks the Majik Key locally. The SDK receives a key handle/provider, not exported private-key bytes or a serialized unlocked account.
3. The issuer creates a fresh, high-entropy, single-use challenge bound to the authenticated subject/account, audience, key fingerprint, requested key IDs/algorithms, purpose, and expiry.
4. The client signs the domain-separated canonical challenge using the required private signing keys. With a hybrid profile, every required signature component must be present and valid.
5. The issuer verifies the proof against the submitted public-key set, validates that the key fingerprint matches that set, and only then issues a license whose issuer-signed payload binds those public keys to the subject.

When activationPolicy is required, the activation authority requests a fresh license- and subject-bound proof of possession from the key being enrolled or used, and issues a receipt binding that key fingerprint to the exact finalized license. It may validate an existing issuer-authenticated key binding or perform authenticated first-time key enrollment according to publisher policy. Separately, subjectProofPolicy may require a new challenge for each session or within a configured freshness window. Online verifiers must expire and consume challenges server-side to prevent replay. A proof establishes current control of the corresponding private signing key; it does not independently establish legal identity or prevent a key owner from relaying a challenge.

The challenge response is ephemeral protocol evidence and does not need to be stored as private data in the license. The durable license stores only the issuer-authenticated public-key binding and the signed policy describing when proof is required. Recipient acceptance (agreeing to a license or terms) remains separate from possession proof.

**Majik Envelope:** do not make Majik Envelope a mandatory dependency for ordinary proof-of-possession. A signed nonce challenge through Majik Signature is the simpler proof that the subject can access the required signing key. An MJKMSG challenge may be considered as an optional, separate check only when a publisher specifically needs to prove access to ML-KEM/X25519 decryption private keys as well. Encryption of a nonce is not itself proof to the issuer: the recipient must return an authenticated, challenge-bound response, and the verifier must enforce single-use/expiry. MJKMSG is an encryption envelope, not the default identity or signature-proof protocol.


### Issuance, recipient collection, and mandatory finalization

The intended lifecycle is issuer-first and recipient-second:

1. The publisher creates a local unsigned `MajikLicenseDraft`. It is only an issuance request and is not a license.
2. `issuer.issue(draft)` creates the immutable payload, establishes the complete V2 allowlist/algorithm policy, and adds the issuer's mandatory license-payload signature. If acceptance is `all` or `threshold`, the returned document is pending and unsealed.
3. The publisher sends the pending `.mjklic` (or an equivalent strict JSON/CBOR representation) to the recipient. The recipient verifies the issuer authorization and its own subject/key eligibility before signing.
4. The recipient signs a domain-separated acceptance statement that commits to the exact issuer-signed payload, subject, audience, issuer, license ID, and algorithm set. The recipient returns the updated pending document; it does not send private keys or a reusable signing secret.
5. `issuer.collectAcceptance(currentPending, recipientResponse)` verifies and merges the recipient proof into the issuer's current pending document. This is the merge boundary for independently produced responses: a response may be based on an earlier copy of the same pending license, but it must carry the same immutable issuer authorization and may contribute exactly one new eligible proof. The issuer never replaces its current document with the recipient's entire response.
6. After collecting enough distinct subjects, `issuer.finalize(pending)` independently verifies the issuer record and every recipient acceptance statement and signature, rechecks the signed acceptance policy and validity, and only then seals the envelope and signs the separate finalization attestation.
7. The issuer returns the finalized `.mjklic` to the recipient. The recipient/application parses it and performs normal trust, audience, time, revocation, acceptance, seal, and attestation verification before treating it as valid.

The acceptance policy is evaluated by subject identity, not signature count. `all` requires every subject. `threshold` requires the configured number of distinct subjects. Each subject has one designated acceptance signer binding. A multi-subject publisher may send the same pending base to recipients in parallel; it must collect each returned response sequentially through `collectAcceptance()`, which merges one newly verified proof into the current state without dropping previously collected proofs. For threshold acceptance, finalization may proceed once the threshold is met.

For `acceptancePolicy.mode === "none"`, no recipient acceptance signer is allowed or required. The issuer may issue, seal, attest, and return the finalized license in one issuer-side operation. There is no recipient round trip in this case.

Finalization is a separate security transition, not a cosmetic serialization step. The issuer MUST reject incomplete acceptance, invalid/expired acceptance records, a missing or invalid issuer signature, changed payloads, changed envelope policies, or a non-issuer sealer. It then applies Majik Signature V2's envelope-level `withSeal()` / `verifySeal()` operations; the `.mjklic` container is custom and implementations MUST NOT assume the generic `sealFile()` embedded-file helper understands it. The issuer signs a separate, domain-separated finalization statement that commits to the exact sealed-envelope digest and relevant license context. The attestation is stored beside, not inside, the envelope it commits to.

A finalized license is immutable at the protocol/API level. The V2 envelope refuses further signature appends and the issuer-signed finalization attestation authenticates the exact sealed-envelope state. Any amendment creates a new license ID and explicit supersession/revocation relationship. The seal is a hash-based integrity commitment, not a new digital signature or physical filesystem lock; the separate issuer-signed attestation provides authenticated tamper evidence.

Lifecycle states are logical states, not independent authorization claims:

- **Draft:** issuer-local, unsigned issuance input.
- **Pending:** issuer-signed, unsealed document; acceptance may be incomplete or complete.
- **Ready to finalize:** derived condition where the acceptance policy is satisfied; the document remains pending until issuer finalization.
- **Finalized:** envelope seal and issuer-signed finalization attestation are present and cryptographically valid.
- **Verified:** a verifier has independently established issuer trust, signatures, finalization, audience, time, subject, and document policy. The `ActivationStatus` records whether activation is not required, still required, or completed/invalid.
- **Usable:** a verified license whose activation gate and all other applicable runtime, revocation, device, and entitlement policies pass. `VerificationResult.usable` is the only status runtime entitlement helpers and `protect()` may use to grant access.

Parsing never changes a lifecycle state and never implies authenticity. See [docs/ISSUANCE_LIFECYCLE.md](ISSUANCE_LIFECYCLE.md) for the full expected application flow and code examples.

## 6. Multiple subjects

The payload should contain a bounded, deterministically ordered `subjects` collection. Each subject has a stable opaque `subjectId`, an identity descriptor, optional subject-scoped entitlements/constraints, and optional account-key binding.

License-scoped entitlements apply to every subject; subject-scoped entitlements apply only to their named subject. A subject's effective set is the additive union of common and subject-scoped grants. Names must be unique within each collection and cannot overlap between license and subject scopes. V1 does not permit override, last-write-wins, deep merge, or quantity-combination semantics.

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

## 9. Phase 1 source layout

This is the implemented Phase 1 scaffold. Protocol-specific validation and canonicalization remain isolated within their version handler. The directories below are real source boundaries; a file marked as a port is an explicit dependency-injection contract, not a claim that its external implementation is already present.

```text
src/
  adapters/
    majik-key/                 # public key identity and local key-handle signing port
    majik-signature/           # algorithm resolution, sign/append/verify/seal port
  cli-core/                    # Commander program, injectable handlers, safe I/O/output
  cli.ts                       # executable bootstrap for both package binaries
  core/
    cbor/                      # RFC 8949 core-deterministic codec contract/options
    errors/                    # base SDK error and typed subclasses
    limits.ts                  # protocol hard ceilings and stricter caller limits
    model/                     # immutable draft/document and lifecycle models
    schema/                    # version descriptors and V1 schema constants
    types/                     # issuer, subject, entitlement, proof, policy and document types
    validation/                # safe object guards and V1 payload/document validators
  device/                      # device proof provider/verifier contracts
  factory/                     # shared validated draft/document construction and parse facade
  format/
    mjklic/                    # V1 CBOR document/container boundary
  issuer/                      # issuer issue/collect/finalize facade and operation port
  protocol/
    protocol-handler.ts        # version-neutral protocol contract
    dispatch.ts                # strict version dispatcher; no fallback
    v1/
      canonical.ts             # V1 canonicalizer port and domain identifiers
      handler.ts               # V1 handler
      payload.ts
      proofs.ts
      types.ts
      validator.ts
      wire.ts                  # V1 wire mapping contract
  provisioning/                # recipient key provisioning provider and one-time recovery-result contracts
  recipient/                   # recipient acceptance facade and local key provider port
  revocation/                  # revocation status/check provider contracts
  runtime/                     # verifier-backed entitlement/protected-callback facade
  serialization/
    json/                      # strict secondary JSON codec contract
  verifier/                    # detailed/boolean/throwing verification facade
  majik-license.ts             # protocol-aware public root orchestrator
  index.ts                     # package root exports

test/
  cli/                         # Commander command-routing tests
  fixtures/                    # reusable V1 documents and injected test codecs
  unit/                        # validator, bounds, errors, facade, CBOR-port tests
  type-contracts.test.ts       # compile-time public API assertions
```

The scaffold intentionally does not create empty V2 protocol directories. V2 must be added only when its security semantics are designed. The V1 protocol directory owns its historical canonicalization and proof rules.

## 10. CLI architecture and command surface

The CLI is a first-class package interface implemented with Commander. It uses the same factory, issuer/recipient/verifier/runtime facades, protocol handlers, and adapters as programmatic consumers; it must not implement a second licensing stack.

Package binaries:

- `mjklic`
- `majik-license`

The command surface is:

| Command | Current scaffold status | Owning implementation phase |
|---|---|---|
| `draft validate <input>` | Operational; validates unsigned JSON draft claims | Phase 1 |
| `issue <draft> --issuer-key <ref> --output <file>` | Operational with a host-resolved local issuer/key provider | Phase 3 |
| `accept <pending> --subject <id> --key <ref> --output <file>` | Operational with authenticated local subject/key and independent issuer trust providers | Phase 3 |
| `collect <current-pending> <response> --output <file>` | Operational with a host-resolved issuer provider | Phase 3 |
| `finalize <pending> --issuer-key <ref> --output <file>` | Operational with a host-resolved issuer provider | Phase 3 |
| `inspect <file>` | Operational; parses a `.mjklic` file and displays bounded unverified claims | Phase 2 |
| `verify <file> --trust-store <path>` | Operational with a host-resolved independent issuer trust/verifier provider; reports validity and usability separately | Phase 4 |
| `entitlements <file> --trust-store <path>` | Operational with the verifier/runtime provider; lists grants only when the license is verified and usable | Phase 4 |

`createProgram()` builds an injectable Commander tree for testing. `runProgram()` centralizes argument parsing and exit handling. The `inspect` handler reads the binary file and delegates parsing to `MajikLicenseFactory`; it marks its summary as unverified and does not perform signature/trust checks. The `verify` and `entitlements` handlers resolve a verifier from the host provider's independent trust-store reference; entitlement output is gated by `MajikLicenseRuntime` and `VerificationResult.usable`. Without a configured verifier provider they fail with `CLI_VERIFIER_NOT_CONFIGURED`.

CLI security requirements:

- The CLI delegates to library services; it must not duplicate schema validation, trust decisions, signature policy, or entitlement logic.
- `.mjklic` input/output is deterministic CBOR. JSON is a secondary representation and is currently used as the unsigned-draft input format.
- `inspect` may display untrusted parsed claims but must clearly distinguish inspection from verification.
- `verify` and `entitlements` require independently provisioned issuer public-key trust; the license file cannot establish its own trust anchor.
- Key options identify a local Majik Key provider/key handle or encrypted local key reference. Passphrases, raw private-key bytes, seeds, and recovery phrases must never be command-line arguments. The planned provisioning result is programmatic only and must not be printed by default or exposed as CLI output.
- CLI JSON output is machine-readable only; it must not imply validity, activation, or successful verification unless those operations actually completed.
- CLI tests route commands through injected handlers without spawning subprocesses or requiring real signing credentials.

See the root [CLI guide](../CLI_README.md) for commands, provider setup, and implementation boundaries.
