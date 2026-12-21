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

The issuer private key must never be bundled in a client SDK configuration or distributed with the published application. The same exclusion applies to end-user private keys: protocol handlers and adapters receive key handles/providers and must never serialize secret bytes into a license document.

## 2. Core module responsibilities

| Area | Responsibility | Must not own |
|---|---|---|
| `core/model` | Normalized immutable document, draft and value types | Crypto implementation |
| `core/schema` | Schema versions and structural contracts | Parsing side effects |
| `core/validation` | Shared field, relationship, and semantic validation | Duplicate validators per entry point |
| `core/canonical` | Deterministic signed-payload bytes and domain separation | Transport formatting |
| `core/errors` | Error taxonomy, codes, safe metadata | Secret/raw-payload logging |
| `factory` | Validated construction and parser dispatch | Issuer private-key operations |
| `protocol/protocol-handler.ts` | Version-neutral typed handler contract and shared named-input interfaces | Version-specific payload/wire semantics |
| `protocol/dispatch.ts` | Inspect declared versions and select exactly one supported handler | Parser retries or downgrade fallback |
| `protocol/vN` | Version-owned payload types, handler, validator, canonicalization rules, proofs, and wire mapping | Rewriting historical protocol semantics in shared core |
| `serialization/json` | Strict JSON decode/encode | Signature policy decisions |
| `serialization/cbor` | Bounded CBOR decode/deterministic encode | Issuer trust decisions |
| `format/mjklic` | File/container framing and version dispatch | Business entitlement policy |
| `issuer` | Issuance workflow, issuer-first algorithm selection, recipient-signature workflow, finalization and sealing | Client-side license enforcement or private-key export |
| `verifier` | Trust, exact algorithm-set/signature verification, signed expiry, envelope-seal integrity, policy and validity evaluation | Trusting embedded keys by default or treating a seal as a signer signature |
| `device` | Device-key proof and attestation interfaces | Treating hardware serials as cryptographic identity |
| `revocation` | Revocation evidence/check interfaces | Assuming network reachability |
| `runtime` | Runtime integration, entitlement gating and `protect` | Claiming local code is unpatchable |
| `adapters/majik-signature` | Map domain operations to Majik Signature V2; resolve registered signature algorithms; apply issuer algorithm policy, `validUntil`, and V2 envelope seal operations | Reimplementing signature primitives or silently substituting algorithms |
| `adapters/majik-key` | Resolve public-key sets/fingerprints and request in-place signing through a user-unlocked key handle | Exporting or persisting private key material |
| `adapters/majik-envelope` (optional) | Future encrypted challenge transport only when decryption-key possession is explicitly required | Mandatory dependency for ordinary signing-key proof-of-possession |

### Protocol-versioned implementation model

MajikLicense should follow the protocol-handler architecture used by the [Majik Signature SDK](https://github.com/Majikah/majik-signature). The reference implementation separates the shared [ProtocolHandler contract](https://github.com/Majikah/majik-signature/blob/main/src/protocol/protocol-handler.ts), version-specific handlers such as [V2](https://github.com/Majikah/majik-signature/blob/main/src/protocol/v2/handler.ts), and the root [version-dispatching facade](https://github.com/Majikah/majik-signature/blob/main/src/majik-signature.ts).

The planned MajikLicense equivalent is:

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

The root `MajikLicense` facade should expose the current protocol for ordinary use and explicit version namespaces/handlers for compatibility and advanced workflows (for example, `MajikLicense.v1`). A protocol handler should use named input objects and typed version-specific results. New protocol generations must not mutate old handlers or reinterpret old signed bytes.

Version dispatch must use the declared protocol/container metadata. Once a version is selected, a parse or verification failure is final. Unknown versions, unsupported schema versions, and unsupported signature profiles fail closed; the SDK must never retry the same data under an older version. Shared core code may provide stable primitives (bounded byte readers, deterministic-CBOR helpers, error utilities), but each protocol directory owns its security semantics and canonicalization contract.

The initial implementation only needs V1. The directory shape is an extension boundary, not a requirement to create empty future-version directories before they are designed.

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

The issuer-facing service owns the authorization and finalization boundary. Its proposed operations are:

- `issue(draft, options?)`: validate the draft, establish the V2 signer allowlist and issuer-controlled algorithm policy, sign the canonical license payload, and return a pending license when acceptance is required. With acceptance mode `none`, it may finalize immediately.
- `collectAcceptance(currentPending, recipientResponse)`: parse/validate an untrusted response and merge exactly one new valid recipient acceptance record into the issuer's current pending state. It MUST verify that the response is bound to the same license ID, canonical payload digest, issuer signature, issuer key ID, envelope policy, and required algorithm set. It MUST reject changed claims, replaced or conflicting existing signatures, unknown signers, duplicate subjects, and responses containing more than one new acceptance record. It must preserve signatures already collected by the issuer.
- `finalize(pendingLicense)`: independently revalidate the issuer signature, envelope policy, every recipient acceptance statement/signature, signer eligibility, exact algorithm set, time policy, and acceptance threshold. Only then may it apply the envelope seal and create the issuer-signed finalization attestation. It MUST reject a sealed or already-finalized input rather than mutate it.

The issuer MUST treat every returned file/document as untrusted input, even if it was previously generated by this SDK. It MUST NOT rely solely on a prior `collectAcceptance()` result or in-memory validation flag. Finalization repeats the security-critical verification against the exact input state.

### MajikLicenseRecipient

A recipient-facing service that holds no issuer authority. Its proposed `accept(pendingLicense, options)` operation MUST:

1. Strictly parse and validate the pending document.
2. Verify the issuer signature and issuer trust using independently configured publisher trust; keys embedded in the document are not self-trusting.
3. Verify the requested audience, license ID, validity window, subject identity expected by the client, and the issuer-authenticated acceptance key binding.
4. Confirm the envelope is pending, unsealed, and permits this exact signer and complete key set.
5. Build the canonical `MJKLIC:RECIPIENT-ACCEPTANCE:V1` statement for the selected subject and exact payload digest.
6. Ask the local Majik Key provider to sign the statement with every issuer-required algorithm, without exporting private key bytes.
7. Append the resulting signature record to the V2 envelope and return a new immutable pending `MajikLicense`.

The recipient MUST refuse to sign if the issuer authorization is invalid, the subject does not match, the acceptance key binding is missing/ambiguous, the document is expired or not yet valid, the envelope is sealed, or the required keypair set is incomplete. A repeated acceptance from the same signer MUST NOT create a second distinct acceptance; conflicting replacements are rejected.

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

### Issuer-controlled algorithm policy and signature expiration

MajikLicense must use Majik Signature's live signature-handler registry as the source of truth for supported signature algorithms. Do not duplicate the algorithm list in MajikLicense. The default issuance profile is Majik Signature's Hybrid Standard (Ed25519 + ML-DSA-87). Issuers may explicitly select any non-empty set of supported signature-purpose algorithms available to their key and the installed SDK. Experimental algorithms require an explicit opt-in.

For each license, configure the Majik Signature V2 envelope policy with `algorithms: { mode: "issuer" }`. The issuer must sign first. The exact algorithm IDs used by that first signature become the required set for every later signer in the envelope and are bound by the V2 policy commitment. The verifier compares exact sets and requires every algorithm-specific signature to pass. This is AND semantics, not a choice among alternatives. If a signer lacks any required Majik Key keypair, the operation fails without reducing the algorithm set.

Every MJKLIC V1 envelope must also use `signers: { mode: "allowlist", allowedSigners: [...] }`. The allowlist always contains the issuer; with recipient acceptance disabled it contains only the issuer, and with acceptance enabled it contains only the eligible, issuer-enrolled subject key descriptors. This prevents an unknown signer from being appended while a pending license is being assembled.

The default Hybrid Standard set is used when the issuer supplies no override. Profile names are convenience labels; canonical algorithm IDs are authoritative. Do not hard-code the current list of algorithms or assume that every supported algorithm has the same security level. The issuer is responsible for choosing an appropriate combination and explicitly accepting experimental status where applicable.

MJKLIC's optional `validity.expiresAt` is mapped exactly to Majik Signature V2's signed `validUntil` on the issuer signature and every required signer record. If `expiresAt` is absent, omit `validUntil` entirely and the signature has no time expiry. If present, the timestamps must be the same canonical instant. Majik Signature V2 verifies this expiration as part of signature verification; MJKLIC still independently evaluates `notBefore` and its overall validity policy.

### Subject public-key binding and proof of possession

A license may carry public-key descriptors (and, where offline verification requires them, the public-key bytes) for each subject. These values are public data, never secrets. They become an authenticated subject binding only because the issuer signs the payload after validating the binding.

**Enrollment flow:**

1. The recipient authenticates to the publisher's account/enrollment system. This is the identity-association step; possession of a key alone does not prove a person's legal identity.
2. The client unlocks the Majik Key locally. The SDK receives a key handle/provider, not exported private-key bytes or a serialized unlocked account.
3. The issuer creates a fresh, high-entropy, single-use challenge bound to the authenticated subject/account, audience, key fingerprint, requested key IDs/algorithms, purpose, and expiry.
4. The client signs the domain-separated canonical challenge using the required private signing keys. With a hybrid profile, every required signature component must be present and valid.
5. The issuer verifies the proof against the submitted public-key set, validates that the key fingerprint matches that set, and only then issues a license whose issuer-signed payload binds those public keys to the subject.

For activation or each-session policies, the runtime requests a new challenge and obtains a new signature proof. Online verifiers must expire and consume challenges server-side to prevent replay. The proof establishes current control of the corresponding private signing key; it does not independently establish legal identity or prevent a key owner from relaying a challenge to another device.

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
- **Verified/usable:** a verifier has independently established issuer trust, signatures, finalization, audience, time, revocation, subject, and runtime policy. A finalized file is not automatically currently valid or usable.

Parsing never changes a lifecycle state and never implies authenticity. See [docs/ISSUANCE_LIFECYCLE.md](ISSUANCE_LIFECYCLE.md) for the full expected application flow and code examples.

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
    cbor/
    json/
  protocol/
    protocol-handler.ts
    dispatch.ts
    v1/
      handler.ts
      types.ts
      payload.ts
      validator.ts
      canonical.ts
      proofs.ts
      wire.ts
    # v2/ is introduced only with a separately specified protocol generation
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
    # majik-envelope/ is optional and only for a future decryption-possession policy
  index.ts

test/
  unit/
  protocol/
    v1/
  serialization/
  security/
  adversarial/
  fixtures/
```

This is an initial logical layout, not a requirement to create empty implementation directories in the documentation PR.
