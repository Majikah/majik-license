# MajikLicense Master Plan

**Status:** Phase 1 API/domain scaffold complete — Phase 2 deterministic-CBOR implementation next; cryptographic runtime operations remain unimplemented  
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
- **Portable and protocol-versioned:** every `.mjklic` is one normative RFC 8949 core-deterministic CBOR data item. Protocol, payload schema, and container versions are independent. JSON is a secondary inspection/interchange representation, not the binary license format.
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

MJKLIC V1 embeds the complete public-key descriptors and public-key bytes for every declared subject key binding in the issuer-signed payload; a resolver cannot replace missing public bytes. External providers may locate the corresponding local private-key handle and cross-check it against the embedded fingerprint. For enrollment proof, the issuer authenticates the publisher account, sends a fresh subject/audience/key/purpose-bound challenge, verifies the required signature components, and then signs the key-to-subject binding into the license. `subjectProofPolicy` modes `enrollment` and `session` require exactly one embedded binding for every subject; that binding contains the complete required algorithm public-key set. Mode `none` does not require a binding.

When activationPolicy is required, the activation authority validates a fresh challenge signature from the recipient key and returns a separate receipt bound to the license and subject. It may use an existing issuer-authenticated binding or perform authenticated first-time key enrollment under publisher policy. Independently, subjectProofPolicy may require new proofs for ongoing sessions. A proof establishes current key control, not legal identity or exclusive ownership; identity association still depends on the publisher's authenticated account/enrollment process. Recipient acceptance (agreement to a grant or terms) remains a separate policy and must not be conflated with proof of possession.

### Activation policy

The issuer explicitly chooses activationPolicy: { mode: "none" } or { mode: "required" } in the signed V1 payload. None means no activation receipt is needed. Required means the finalized license cannot grant entitlements until a separate issuer- or delegated-authority-signed activation receipt is verified for the current subject. Activation does not imply acceptance, and acceptance does not imply activation. The final license remains immutable; the receipt is a separate artifact.

### Recipient key provisioning

Recipient-side Majik Key generation is the recommended default: the publisher receives only the public key. An opt-in issueWithGeneratedRecipientKey() path uses a separate trusted provisioning provider and returns a dedicated GeneratedRecipientKeyIssueResult containing the finalized license, the exact new public key binding, and a guarded one-time recovery-material handle. The public facade enforces one successful mnemonic reveal and idempotent disposal. The mnemonic is not part of .mjklic and must be delivered through a separately authenticated one-time reveal; email may carry a claim link, not the phrase. This mode temporarily gives the publisher custody of the recipient key and must be clearly treated as a high-trust convenience mode.

### Device binding

Device binding should primarily use a device-specific keypair and proof of possession. Hardware/OS characteristics and attestation evidence may be optional risk signals, but serial numbers and hardware fingerprints are spoofable and must not be treated as a standalone, unforgeable identity.

## 4. Proposed public surface

The following Phase 1 classes and TypeScript contracts are scaffolded and exported. Their public signatures are the implementation baseline; protocol behavior and concrete crypto/codec operations remain gated by later phases. The public API distinguishes unsigned drafts, issued documents, issuer/recipient operations, standalone verification, and application-side runtime integration.

- **MajikLicenseDraft:** validated but unsigned issuance input. It is not an issued license and must not be treated as authorization.
- **MajikLicense:** immutable issued-document model carrying the license payload and proof bundle. Parsing it does not establish authenticity; verification remains a separate operation.
- **MajikLicenseFactory:** the single validated construction and parsing boundary for drafts and serialized documents.
- **MajikLicenseIssuer:** issuer-side service that signs drafts, validates and collects recipient acceptance responses, and finalizes eligible pending licenses. Its explicit opt-in `issueWithGeneratedRecipientKey()` contract accepts a single-subject, acceptance-none draft and a separate `RecipientKeyProvisioningProvider`, returning a finalized license, its exact new public `SubjectKeyBinding`, and a guarded one-time recovery-material handle. It does not alter ordinary `issue()` or license serialization; concrete key generation/orchestration remains Phase 3. Issuer private keys belong only in trusted publisher infrastructure.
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
- `MajikLicenseVerifier.verify(input)` returns `Promise<boolean>` for cryptographic/document verification of the finalized license. `verifyDetailed()` returns a structured result with `valid`, `finalized`, `activationStatus`, and `usable`; `verifyOrThrow()` throws when the document verification itself is invalid.
- Runtime entitlement helpers and `protect()` require `usable === true`. A cryptographically valid license with required activation outstanding may report `valid: true` while `activationStatus === "required"` and `usable === false`.

Recipient acceptance is not a substitute for enrollment proof of possession, activation, session proof, or issuer authorization. Recipient-side signing must never export private-key bytes. The complete expected round trip is specified in [docs/ISSUANCE_LIFECYCLE.md](docs/ISSUANCE_LIFECYCLE.md); activation receipts and recovery-secret handling are specified in [docs/ACTIVATION_AND_KEY_PROVISIONING.md](docs/ACTIVATION_AND_KEY_PROVISIONING.md).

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

## 6. CLI integration

MajikLicense ships a Commander-based CLI using the same service facades, factories, protocol handlers, and adapters as the TypeScript library. The CLI is an alternate interface to the SDK, not a second licensing implementation.

Package binaries:

- `mjklic`
- `majik-license`

The command surface is:

| Command | Purpose | Delivery phase |
|---|---|---|
| `mjklic draft validate <input>` | Validate an unsigned JSON draft without issuing it | Phase 1 scaffold |
| `mjklic issue <draft> --issuer-key <path> --output <file>` | Create an issuer-signed pending license | Phase 3 |
| `mjklic accept <pending> --subject <id> --key <path> --output <file>` | Locally sign recipient acceptance | Phase 3 |
| `mjklic collect <current-pending> <response> --output <file>` | Validate and merge a recipient response | Phase 3 |
| `mjklic finalize <pending> --issuer-key <path> --output <file>` | Revalidate, seal, and attest | Phase 3 |
| `mjklic inspect <file>` | Parse and display CBOR-based license data | Phase 2 |
| `mjklic verify <file> --trust-store <path>` | Verify issuer trust, signatures, validity, and policy | Phase 4 |
| `mjklic entitlements <file> --trust-store <path> [--subject <id>]` | Display effective entitlements after verification against independent issuer trust | Phase 4 |

The Phase 1 scaffold implements `draft validate` and registers the other commands with injectable handlers. Commands whose underlying operation belongs to a later phase return a typed `PHASE_NOT_IMPLEMENTED` result instead of implying that the operation succeeded.

Security requirements:

- CLI handlers call the same SDK facades as programmatic consumers.
- `.mjklic` file input/output is CBOR-based; JSON is used for draft input and human-readable output only.
- Private-key bytes, mnemonics, recovery phrases, and passphrases MUST NOT be accepted as command-line arguments.
- Issuer trust stores contain independently provisioned public trust data; a license file never establishes its own issuer trust.
- Local key operations use Majik Key key handles/providers. The CLI must not export private-key bytes to pass them between commands.
- CLI output must not claim verification or activation unless the corresponding verifier has completed successfully.

The intended CLI workflow and implementation status are documented in [docs/CLI.md](docs/CLI.md).
## 7. Cryptographic and payload baseline

- Use Majik Signature V2 as the signature engine through an adapter; do not duplicate signature algorithms, signature verification, expiry handling, or envelope sealing.
- Resolve selectable signature algorithms dynamically from Majik Signature's signature-handler registry. Default to Hybrid Standard (Ed25519 + ML-DSA-87); allow issuer-selected non-empty combinations of supported signature-purpose algorithms, with explicit opt-in for experimental algorithms.
- Use the Majik Signature V2 issuer algorithm policy so the issuer's first signature fixes the exact mandatory algorithm set for all signatures in that license. Every component is required; never apply OR semantics or silently fall back.
- Map `validity.expiresAt` to Majik Signature's signed `validUntil` for the issuer and every required signer record. When unset, omit `validUntil` (no signature expiration).
- Every finalized license must have a verified Majik Signature V2 envelope seal applied by the issuer after acceptance requirements are satisfied. Unsealed licenses remain pending and cannot be activated.
- Every finalized license must also carry a separate issuer-signed finalization attestation over the exact sealed-envelope digest and finalization context. This authenticates the seal timestamp/state and prevents unauthorized seal recomputation.
- Verify the seal separately from the issuer/recipient signatures, then verify the finalization attestation using the trusted issuer key. The seal is a hash-based integrity commitment, not another digital signature or physical write protection; the attestation and license signatures provide authenticated integrity.
- Never serialize, export, embed, or distribute issuer or end-user private keys, seeds, mnemonics, or recovery phrases in a `.mjklic` file. The format may carry public keys, public-key fingerprints, algorithm/key identifiers, signed activation policy, and public signature proofs only.
- The standard SDK and adapter contracts remain secret-free. The sole planned exception is the dedicated sensitive result returned by issueWithGeneratedRecipientKey(), which carries the recovery phrase separately from the license. It is publisher-custodial data, must not be serialized or logged, and requires authenticated out-of-band delivery.
- Recipient-side key generation remains the recommended high-assurance mode; the issuer-generated path is an explicit convenience trade-off.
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

## 8. Serialization baseline

- **Normative binary format:** V1 `.mjklic` is exactly one top-level CBOR document item. It has no ZIP wrapper, JSON-text wrapper, external magic prefix, or additional container framing.
- **Deterministic profile:** use RFC 8949 core deterministic encoding requirements: preferred serialization, definite-length items, and map-key ordering by bytewise lexicographic order of deterministic key encodings.
- **Map keys and data model:** map keys are text strings only. MJKLIC V1 numeric claims are safe integers; floating-point values are not part of the license data model. Tags are not used.
- **Strict decoding:** reject duplicate map keys, tags, indefinite-length items, malformed encodings, trailing bytes, unsupported versions, and unrecognized critical fields.
- Keep MJKLIC protocol version, payload schema version, container version, and Majik Signature envelope/profile version as separate declarations.
- Include explicit activationPolicy in the issuer-signed V1 payload; no activation mode is inferred from omission.
- JSON is a secondary strict interchange/inspection representation. It must normalize to the same model and signed payload bytes, but JSON text is never embedded in a `.mjklic` file.
- `toCBOR()` and `toBytes()` return the same bytes for V1; `parseCBOR()` and `parse(..., { format: "mjklic" })` read the same top-level item.
- Binary key/signature fields use CBOR byte strings in the wire mapping and canonical unpadded Base64url in JSON-facing normalized values; the exact Majik Signature V2 field mapping is a Phase 2 codec task.
- The concrete `cbor-x` integration must be proven against independent RFC 8949 core-deterministic vectors. The package encoder is an implementation detail, not the normative definition.

## 9. Quality and security baseline

- TypeScript strict mode and public API types.
- Vitest as the mandatory unit-test framework.
- Unit tests for all public APIs and protocol primitives.
- JSON/CBOR round-trip and cross-representation equivalence tests.
- Positive and negative signature tests, including wrong issuer, wrong subject, altered payload, missing signatures, duplicate signatures, and algorithm downgrade attempts.
- Adversarial tests for malformed inputs, resource-exhaustion bounds, parser ambiguity, prototype/accessor hazards, replay, stale validity, and policy bypass attempts.
- Fuzz/property-based testing to be evaluated for parser and canonicalization hardening.
- Security review of trust assumptions, secret handling, algorithm agility/experimental opt-in, expiry, sealing/finalization, key rotation, revocation, device binding, and local enforcement limitations before stable release.

## 10. Scope boundaries

The core SDK should not operate an account database, payment system, activation backend, telemetry service, identity provider, hardware-attestation backend, or global revocation service. It may define activation-policy and receipt-verification interfaces; publishers remain responsible for their activation service, account/seat database, recipient delivery channel, and operational controls. Reference server components may be considered separately after the core protocol stabilizes.

## 11. Definition of done for the Phase 1 scaffold

**Phase 0 result:** Complete. See [the Phase 0 design decisions](docs/PHASE_0_DECISIONS.md) and [contributor guide](CONTRIBUTING.md). This closes the repository/design-baseline phase only; the MJKLIC V1 draft and proposed API remain subject to Phase 1 contract work, Phase 2 wire/conformance work, and the later implementation/security gates.


- Domain and protocol types, immutable document/draft models, factory boundaries, error taxonomy, hard input limits, and validation contracts are scaffolded under `src/`.
- Issuer, recipient, verifier, runtime, Majik Key, Majik Signature, device, and revocation responsibilities have explicit classes or typed ports.
- The V1 protocol handler, strict dispatcher, payload/document validators, proof types, and wire interfaces are present.
- The normative V1 `.mjklic` representation is one RFC 8949 core-deterministic CBOR item; the concrete codec and interoperability vectors remain Phase 2.
- Commander CLI entrypoints, injectable command handlers, package binaries, CLI type contracts, and Vitest command tests are present. Only draft validation is operational in this scaffold.
- Vitest unit, facade, type-contract, and CLI test suites are added. Actual execution results must be recorded by the contributor running them; this PR does not claim they passed.
- Package metadata, exports, scripts, Node runtime baseline, and CLI binaries are defined.
- No CI workflow is introduced.
