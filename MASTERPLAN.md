# MajikLicense Master Plan

**Status:** Phase 0 design baseline complete — Phase 1 API/domain contracts next; not yet implemented  
**Canonical extension:** `.mjklic`  
**Proposed package:** `@majikah/majik-license`

## 1. Vision

Build a reusable TypeScript/JavaScript software-licensing SDK that lets any software provider define license grants, issue them to one or many end users, serialize them into portable `.mjklic` files, and verify their authenticity and applicable licensing rules.

The long-term cryptographic foundation is Majik Key plus Majik Signature, using the latter's hybrid classical/post-quantum signing capabilities. Majikah is the SDK maintainer and may operate an issuer, but it is not a privileged or hard-coded licensing authority. Any provider must be able to operate its own issuer identity and trust configuration.

## 2. Product principles

- **Provider-neutral:** no hard-coded Majikah issuer, product catalog, API endpoint, account system, or entitlement vocabulary.
- **Issuer-authenticated:** every issued license must be authenticated by an issuer key accepted by the verifier's trust policy.
- **Subject-flexible:** a license can address one subject or multiple subjects, with optional account-key binding and recipient acceptance policies.
- **Payload integrity:** all security-relevant license claims are included in the canonical signed payload or are separately authenticated evidence.
- **Explicit trust:** embedded public keys are data, not trust anchors. Expected issuer keys must be provided through a trusted application configuration, key registry, or verified delegation chain.
- **Portable and protocol-versioned:** every `.mjklic` declares its MJKLIC protocol version, payload schema version, and container version independently. JSON is suitable for inspection/interchange; deterministic CBOR is the preferred binary representation.
- **Strict and bounded:** parsers reject malformed, ambiguous, oversized, deeply nested, duplicate, or unsupported structures before expensive cryptographic work.
- **DRY:** one schema/validation source, shared canonicalization, shared bounds, shared signature adapters, and consistent error mapping.
- **Test-first security:** every protocol and verification feature receives unit, negative, adversarial, and security-focused tests.
- **Honest enforcement:** client-side checks deter casual sharing and detect tampering; they do not promise impossible protection from an attacker who controls the process or executable.

## 3. Core domain concepts

### Issuer

An issuer is a software provider or other authority permitted to grant licenses. Its descriptor includes a stable issuer identifier and a key identifier/fingerprint. The verifier supplies the issuer's trusted public-key material independently of the license file. Issuer key rotation and delegation must be designed into the trust model.

### Audience

The audience identifies the application, product, service, plugin, game, or product family for which the license is valid. Audience matching is an explicit verifier policy. It is not a substitute for issuer identity.

### Subject

A subject is a recipient of license rights. The model must support a single subject and multiple subjects. A subject may be represented through a publisher-defined opaque subject ID, a Majik Key fingerprint, or a provider-specific identity descriptor. A subject may also have one or more issuer-authenticated public-key bindings. Personal information should be minimized; display names and email addresses must not be required for cryptographic verification.

### Entitlements and constraints

Entitlements express what is granted (features, tiers, quantities, usage allowances, seats, modules, or capabilities). Constraints express limits and conditions (validity interval, seat/device counts, region or deployment constraints, offline lease requirements, and product/version scope). The core schema should remain generic and support namespaced extensions.

### Recipient acceptance

Recipient signatures are distinct from issuer authorization. The protocol should support policies such as `none`, `all`, or `threshold` acceptance. This avoids incorrectly requiring every end user to sign every license while still supporting dual-party or multi-party workflows when a publisher needs them.

### Subject key binding and proof of possession

A license may bind a subject to one or more public-key sets, including Majik Key signing keys. The issuer must validate possession of the corresponding private signing key before asserting that binding: issue a fresh, single-use challenge scoped to the authenticated subject/account, audience, requested key fingerprint, purpose, and expiry; have the unlocked Majik Key sign the canonical challenge; then verify the proof against the proposed public keys. The issued license records the public-key binding and the issuer-authenticated result of that enrollment check.

At activation or session time, a verifier may require another fresh challenge signature from the subject key. This establishes current control of the private signing key, not legal identity or exclusive ownership. Identity association still depends on the publisher's authenticated account/enrollment process. Recipient acceptance (agreement to a grant or terms) remains a separate policy and must not be conflated with proof of possession.

### Device binding

Device binding should primarily use a device-specific keypair and proof of possession. Hardware/OS characteristics and attestation evidence may be optional risk signals, but serial numbers and hardware fingerprints are spoofable and must not be treated as a standalone, unforgeable identity.

## 4. Proposed public surface

The following names are design targets, not frozen API contracts. The public API should distinguish an unsigned issuance draft, an issued license document, issuer-side operations, standalone verification, and application-side runtime integration.

- **MajikLicenseDraft:** validated but unsigned issuance input. It is not an issued license and must not be treated as authorization.
- **MajikLicense:** immutable issued-document model carrying the license payload and proof bundle. Parsing it does not establish authenticity; verification remains a separate operation.
- **MajikLicenseFactory:** the single validated construction and parsing boundary for drafts and serialized documents.
- **MajikLicenseIssuer:** issuer-side service that signs drafts, validates and collects recipient acceptance responses, and finalizes eligible pending licenses. Issuer private keys belong only in trusted publisher infrastructure.
- **MajikLicenseRecipient:** recipient-side service that verifies the issuer authorization and signs the recipient-acceptance statement through a local key provider; it never exports private-key bytes.
- **MajikLicenseVerifier:** standalone trust, signature, and policy evaluator configured with trusted issuers and runtime context.
- **MajikLicenseRuntime:** optional application-side facade that composes the factory/verifier and exposes license status, entitlement checks, and protected callback wrappers. It must not duplicate verifier logic.
- **MajikLicenseError** and typed subclasses, including **MajikLicenseVerificationError** and **MajikLicenseAuthorizationError**.

### Factory and document operations

    const draft = MajikLicenseFactory.createDraft(input);
    const license = await issuer.issue(draft);

    // An already-decoded JSON object, JSON text, CBOR bytes, or .mjklic bytes:
    const fromObject = MajikLicenseFactory.fromJSON(jsonObject);
    const fromText = MajikLicenseFactory.parseJSON(jsonText);
    const fromCbor = MajikLicenseFactory.parseCBOR(cborBytes);
    const fromFile = MajikLicenseFactory.parse(fileBytes, { format: "mjklic" });

    const jsonObject = license.toJSON();
    const jsonText = license.stringifyJSON();
    const cborBytes = license.toCBOR();
    const fileBytes = license.toBytes(); // complete .mjklic container

Method semantics must remain explicit:

- fromJSON() accepts an already-decoded JSON-compatible object; parseJSON() accepts JSON text.
- parseCBOR() accepts CBOR bytes. Generic parse() requires an explicit format when the bytes are not self-describing and unambiguous.
- toJSON() returns a JSON-compatible object; stringifyJSON() returns JSON text.
- toCBOR() returns the deterministic CBOR document representation. toBytes() returns the complete versioned .mjklic file/container representation, including any framing defined by the final format specification.
- These entry points must delegate to shared codec/model logic. Do not maintain parallel parsing or serialization implementations.


### Issuance, recipient acceptance, and verification operations

The public API should expose three distinct trust boundaries:

- `MajikLicenseIssuer.issue(draft, options?)` returns `Promise<MajikLicense>`. The issuer signs the canonical payload and establishes the complete V2 signer/algorithm policy. It returns a pending license when acceptance is required; for `acceptancePolicy.mode === "none"`, it may finalize immediately.
- `MajikLicenseRecipient.accept(pendingLicense, options)` returns a new immutable pending `MajikLicense`. The recipient first verifies the issuer authorization and its own eligibility, then signs the purpose-specific acceptance statement through a local key provider.
- `MajikLicenseIssuer.collectAcceptance(currentPending, recipientResponse)` verifies and merges exactly one new eligible recipient acceptance record into the issuer's current pending document. It preserves the current state and does not trust or replace it with the untrusted response document.
- `MajikLicenseIssuer.finalize(pendingLicense)` revalidates the original issuer authorization and every collected acceptance proof, enforces the complete signed policy, then applies the mandatory envelope seal and signs the finalization attestation.
- `MajikLicenseVerifier.verify(input)` returns `Promise<boolean>` and succeeds only for a fully verified finalized license. `verifyDetailed()` returns a structured result, and `verifyOrThrow()` throws a typed verification error on invalidity.

Recipient acceptance is not a substitute for enrollment proof of possession, activation/session proof, or issuer authorization. Recipient-side signing must never receive or export private-key bytes. The complete expected round trip, including multi-recipient response collection, is specified in [docs/ISSUANCE_LIFECYCLE.md](docs/ISSUANCE_LIFECYCLE.md).

### Runtime integration operations

- MajikLicenseRuntime.create(options) constructs the runtime/configuration facade; it does not imply that the supplied license has been verified.
- verify(), verifyDetailed(), and verifyOrThrow() expose the configured verification operation.
- hasEntitlement(name) and assertEntitlement(name) provide explicit entitlement queries.
- protect(callback, requirement) creates a typed callback wrapper for a feature/action boundary.

Use create() for object construction and keep verification explicit. Reserve parse for decoding serialized input, fromX for constructing from an already-decoded representation, and verifyOrThrow for the throwing verification form. Prefer precise method names that clearly communicate construction, parsing, and verification.

## 5. Runtime integration direction

A publisher application should provide a license document, trusted issuer configuration, and the expected application audience. It may also provide trusted account and device-proof providers. MajikLicenseRuntime is an optional developer-facing facade; applications that need only parsing or verification can use the factory and verifier directly.

Illustrative direction:

    const licenseRuntime = MajikLicenseRuntime.create({
      license: licenseBytes,
      trustedIssuers: [publisherTrustedIssuer],
      audience: "com.publisher.product",
      subjectProvider: accountSubjectProvider,
      deviceProofProvider,
      revocationChecker,
    });

    const valid = await licenseRuntime.verify();
    const details = await licenseRuntime.verifyDetailed();
    await licenseRuntime.verifyOrThrow();

    const allowed = await licenseRuntime.hasEntitlement("effects.premium.render");
    await licenseRuntime.assertEntitlement("effects.premium.render");

    const renderPremiumEffect = licenseRuntime.protect(
      async (image: ImageInput) => renderPremiumEffectImpl(image),
      { entitlement: "effects.premium.render" },
    );

create() should construct the runtime and its configuration without silently performing verification; verification remains an explicit asynchronous operation. If future adapter loading requires asynchronous setup, that lifecycle should be documented separately rather than conflated with license validity.

protect() may check a required entitlement and run a callback only when the local validation policy passes. The wrapper should preserve callback argument types and return a promise, and should use bounded verification caching/leases so expensive signature verification or attestation is not repeated unnecessarily. The SDK must explicitly warn that callers can patch out a local guard or call an unwrapped implementation directly. High-value server operations need server-side authorization.

## 6. Cryptographic and payload baseline

- Use Majik Signature V2 as the signature engine through an adapter; do not duplicate signature algorithms, signature verification, expiry handling, or envelope sealing.
- Resolve selectable signature algorithms dynamically from Majik Signature's signature-handler registry. Default to Hybrid Standard (Ed25519 + ML-DSA-87); allow issuer-selected non-empty combinations of supported signature-purpose algorithms, with explicit opt-in for experimental algorithms.
- Use the Majik Signature V2 issuer algorithm policy so the issuer's first signature fixes the exact mandatory algorithm set for all signatures in that license. Every component is required; never apply OR semantics or silently fall back.
- Map `validity.expiresAt` to Majik Signature's signed `validUntil` for the issuer and every required signer record. When unset, omit `validUntil` (no signature expiration).
- Every finalized license must have a verified Majik Signature V2 envelope seal applied by the issuer after acceptance requirements are satisfied. Unsealed licenses remain pending and cannot be activated.
- Every finalized license must also carry a separate issuer-signed finalization attestation over the exact sealed-envelope digest and finalization context. This authenticates the seal timestamp/state and prevents unauthorized seal recomputation.
- Verify the seal separately from the issuer/recipient signatures, then verify the finalization attestation using the trusted issuer key. The seal is a hash-based integrity commitment, not another digital signature or physical write protection; the attestation and license signatures provide authenticated integrity.
- Never serialize, export, embed, or distribute issuer or end-user private keys in a `.mjklic` file. The format may carry public keys, public-key fingerprints, algorithm/key identifiers, and public signature proofs only.
- Majik Key private material must remain inside the user's unlocked key-management boundary. The SDK should request signing operations through a narrow provider/adapter and must not ask callers to place a private key, seed, mnemonic, recovery phrase, or passphrase into a license object.
- Use Majik Key for Majik identity/key material through an adapter; do not couple domain objects to a concrete unlocked key instance.
- Require issuer authorization for every issued license.
- Bind issuer identity, audience, subjects, entitlements, limits, validity, and policy-relevant fields into the canonical payload.
- If recipient acceptance is enabled, bind each acceptance to the license ID, canonical payload digest, subject identity, and acceptance role/context.
- Use explicit domain separation for license payload signatures and subject proof-of-possession challenges to prevent cross-protocol and cross-purpose signature reuse.
- Use fresh, high-entropy, one-time nonces for enrollment and runtime proof challenges; bind challenge ID, subject ID, license ID where available, audience, key fingerprint, purpose, and expiry. Online verifiers must track challenge consumption.
- Enforce the issuer's exact required algorithms and signer roles; never silently fall back to weaker algorithms or older protocol versions.
- Configure every MJKLIC V1 envelope with an explicit Majik Signature V2 signer allowlist: issuer only when recipient acceptance is `none`, otherwise issuer plus the exact eligible subject keys.
- Finalize licenses only after acceptance policy satisfaction, seal the proof envelope, sign the separate finalization statement with the issuer, and require both a valid seal and valid finalization attestation before treating a license as final.
- Define offline verification and revocation freshness as explicit policy choices, not implicit booleans.

## 7. Serialization baseline

- JSON representation: readable, versioned, strictly parsed, and safe to round-trip.
- Keep MJKLIC protocol version, payload schema version, container version, and Majik Signature envelope/profile version as separate fields with separate compatibility rules.
- Dispatch to exactly one version-specific parser/handler from declared version information; reject unknown versions and never retry a failed parse or verification as another protocol.
- CBOR representation: deterministic/canonical CBOR; preferred `.mjklic` binary representation.
- JSON and CBOR must map to the same normalized payload and the same canonical signed bytes.
- The signature must authenticate the canonical payload, not the incidental whitespace or property order of an outer JSON rendering.
- Duplicate keys, invalid encodings, trailing bytes, unrecognized critical fields, and unsupported container versions must be rejected.
- Binary fields in JSON must use one defined canonical encoding (for example, canonical Base64url without padding) and be validated strictly.

## 8. Quality and security baseline

- TypeScript strict mode and public API types.
- Vitest as the mandatory unit-test framework.
- Unit tests for all public APIs and protocol primitives.
- JSON/CBOR round-trip and cross-representation equivalence tests.
- Positive and negative signature tests, including wrong issuer, wrong subject, altered payload, missing signatures, duplicate signatures, and algorithm downgrade attempts.
- Adversarial tests for malformed inputs, resource-exhaustion bounds, parser ambiguity, prototype/accessor hazards, replay, stale validity, and policy bypass attempts.
- Fuzz/property-based testing to be evaluated for parser and canonicalization hardening.
- Security review of trust assumptions, secret handling, algorithm agility/experimental opt-in, expiry, sealing/finalization, key rotation, revocation, device binding, and local enforcement limitations before stable release.

## 9. Scope boundaries

The core SDK should not operate an account database, payment system, activation backend, telemetry service, identity provider, hardware-attestation backend, or global revocation service. It may define interfaces/adapters for these services. Reference server components may be considered separately after the core protocol stabilizes.

## 10. Definition of done for the design phase

**Phase 0 result:** Complete. See [the Phase 0 design decisions](docs/PHASE_0_DECISIONS.md) and [contributor guide](CONTRIBUTING.md). This closes the repository/design-baseline phase only; the MJKLIC V1 draft and proposed API remain subject to Phase 1 contract work, Phase 2 wire/conformance work, and the later implementation/security gates.


- Architecture, API responsibilities, trust model, and threat model are documented.
- `MJKLIC_SPEC.md` defines the draft payload, signature semantics, JSON/CBOR representation, extension behavior, versioning, bounds, and verification requirements.
- Open decisions are tracked explicitly rather than silently assumed.
- Roadmap and development/security checklist are established.
- PR template requires tests, security considerations, and compatibility review.
- No runtime implementation or CI workflow is introduced in this initial documentation-only phase.
