# MajikLicense Roadmap

This roadmap is intentionally phase-gated. The project begins with design and specification, not implementation. Dates are not committed; each phase advances when its exit criteria are met.

## Phase 0 — Repository and design baseline

**Goal:** establish and record the provider-neutral product scope, terminology, architecture, threat model, protocol direction, and contributor workflow.

**Status:** Complete as a documentation/design baseline. Runtime implementation, final wire details, and frozen public TypeScript contracts remain later-phase work.

- [x] Merge the initial documentation-only PR.
- [x] Review provider-neutral product scope and terminology.
- [x] Approve the separation between issuer authorization and recipient acceptance; keep enrollment and activation proof-of-possession separate.
- [x] Review the single/multiple-subject model, including unique subject identity and distinct-subject acceptance counting.
- [x] Review MajikLicenseDraft, MajikLicense, factory, issuer, recipient, verifier, and runtime responsibilities.
- [x] Review and disposition the MJKLIC_SPEC.md open decisions with explicit downstream phase gates.
- [x] Review the protocol-handler layout against the Majik Signature SDK.
- [x] Approve private-key exclusion and subject proof-of-possession policy boundaries.
- [x] Document the contributor workflow.
- [x] Confirm no CI workflow is introduced in this phase.

**Exit:** the first protocol and public API proposal is recorded with clear security boundaries and explicit deferred decisions. Exact TypeScript contracts are approved in Phase 1; canonical wire/codec decisions are approved in Phase 2.

**Phase 0 records:** [Phase 0 design decisions](docs/PHASE_0_DECISIONS.md), [contributor guide](CONTRIBUTING.md), and [issuance lifecycle](docs/ISSUANCE_LIFECYCLE.md).

## Phase 1 — API contracts and domain model

**Goal:** define stable TypeScript contracts before implementing cryptography or file I/O.

- [ ] Define issuer, audience, subject, entitlement, constraint, acceptance, device, validity, and revocation types.
- [ ] Define `MajikLicense` immutable model semantics.
- [ ] Define `MajikLicenseFactory` create/parse boundaries.
- [ ] Define issuer, verifier, and `MajikLicenseRuntime` integration contracts.
- [ ] Define typed error taxonomy and `Result`/throwing behavior.
- [ ] Define hard input bounds and configurable stricter limits.
- [ ] Define the version-neutral protocol handler contract and explicit dispatcher.
- [ ] Separate MJKLIC protocol, payload schema, container, and Majik Signature profile versioning.
- [ ] Define version-specific V1 types, handler, validator, canonicalization, proof semantics, and wire mapping.
- [ ] Define public-key binding and subject proof-of-possession provider contracts; explicitly prohibit private-key export/serialization.
- [ ] Define issuer-controlled multi-algorithm policy, Hybrid Standard default, and exact required-algorithm semantics.
- [ ] Define signature-expiration mapping from `validity.expiresAt` to Majik Signature `validUntil`, including the unset/no-expiration case.
- [ ] Define pending/finalized license states, mandatory issuer-seal finalization, and the issuer-signed finalization attestation over the exact sealed-envelope digest.
- [ ] Define how a finalized license is superseded/revoked rather than edited.
- [ ] Add API contract tests and type-level usage tests.

**Exit:** public API review is complete and domain model decisions are recorded.

## Phase 2 — Canonical payload and serialization

**Goal:** produce deterministic, bounded and interoperable document bytes.

- [ ] Implement normalized schema validation.
- [ ] Implement canonical CBOR encoding for signed payloads.
- [ ] Implement strict JSON parser/serializer.
- [ ] Implement deterministic CBOR document parser/serializer.
- [ ] Implement `.mjklic` framing and explicit protocol/schema/container version dispatch.
- [ ] Ensure selected-version parse failures never fall back to another version.
- [ ] Serialize and parse the Majik Signature V2 multi-signature policy, selected algorithm IDs, `validUntil`, envelope seal, and separate finalization attestation in deterministic CBOR.
- [ ] Add a serializer/parser secret-material exclusion test suite for JSON, CBOR, and binary output.
- [ ] Add JSON/CBOR round-trip and cross-representation equivalence tests.
- [ ] Publish first canonicalization and serialization vectors.

**Exit:** equivalent JSON and CBOR documents resolve to identical signed payload bytes and pass parser hardening tests.

## Phase 3 — Issuer signing and license creation

- [ ] Implement issuer-side `MajikLicenseIssuer.issue()`, including pending output for `all`/`threshold` and immediate finalization for `none`.
- [ ] Implement recipient-side `MajikLicenseRecipient.accept()` with issuer-trust verification and purpose-specific acceptance statements.
- [ ] Implement `MajikLicenseIssuer.collectAcceptance()` to verify and merge one new proof without replacing the current pending state.

**Goal:** create issuer-authenticated license grants using Majik cryptographic adapters.

- [ ] Implement Majik Signature adapter.
- [ ] Implement Majik Key identity adapter.
- [ ] Implement issuer descriptor and trusted-key resolution interfaces.
- [ ] Implement issuer signing and mandatory issuer proof.
- [ ] Resolve issuer-selected algorithms from the installed Majik Signature registry; default to Hybrid Standard and require explicit opt-in for experimental algorithms.
- [ ] Establish the V2 envelope policy with `algorithms.mode: "issuer"`; bind the exact algorithm set chosen by the issuer's first signature.
- [ ] Establish an explicit V2 signer allowlist for every license: issuer only for acceptance `none`, otherwise issuer plus the exact eligible subject key descriptors.
- [ ] Require every selected algorithm component for issuer and recipient signatures; fail when any required Majik Key keypair is unavailable.
- [ ] Map license `validity.expiresAt` to the signed `validUntil` field on every required signature; omit it when no expiration is configured.
- [ ] Implement authenticated subject enrollment and nonce-based proof of possession before issuing any key-bound license.
- [ ] Bind only verified public-key descriptors/fingerprints into the issuer-signed payload; never export subject private keys.
- [ ] Define issuer key rotation/delegation baseline.
- [ ] Implement optional recipient acceptance policies and keep the license pending until required signatures are collected.
- [ ] Finalize by applying the Majik Signature V2 envelope seal with the trusted issuer signer ID, then sign a separate domain-separated finalization statement with the issuer; automatically finalize when recipient acceptance is `none`.
- [ ] Prohibit signature appends or in-place claim changes after finalization; amendments create a new license ID.
- [ ] Test missing/wrong issuer, invalid signatures, role mismatches, and algorithm downgrade attempts.

**Exit:** valid issued licenses verify only against independently configured issuer trust and required signer policy.

## Phase 4 — Verification and entitlement evaluation

- [ ] Verify every recipient acceptance statement against its domain-separated canonical bytes, expected subject, signer binding, and exact algorithm set.
- [ ] Revalidate all issuer and recipient proofs inside `finalize()`; never trust only an earlier collection result.
- [ ] Count acceptance by distinct subjects rather than raw signature records.

**Goal:** provide deterministic, explainable verification results.

- [ ] Implement detailed verification result model.
- [ ] Implement `MajikLicenseVerifier.verify()` and throwing `verifyOrThrow()` convenience APIs.
- [ ] Enforce audience, subject, validity, entitlements, and constraints.
- [ ] Verify the issuer-selected exact algorithm set and every algorithm-specific signature.
- [ ] Enforce `validUntil` expiration and payload/record expiration consistency, while treating an omitted expiry as no signature expiration.
- [ ] Require a present, valid envelope seal and verify `sealedBy` against the trusted issuer.
- [ ] Verify the issuer-signed finalization attestation and match its payload/envelope/seal digests to the parsed document.
- [ ] Separately verify all license signatures and policy.
- [ ] Reject unsealed pending licenses as inactive.
- [ ] Implement account-key binding checks.
- [ ] Implement activation/session proof-of-possession checks according to the signed subject proof policy.
- [ ] Enforce nonce freshness, purpose/context binding, expiry, and single-use challenge tracking for online verification.
- [ ] Define clock and offline validity policy.
- [ ] Define revocation adapter and freshness semantics.
- [ ] Add full positive/negative verification matrix.

**Exit:** every verification outcome has stable reason codes and policy decisions are reproducible.

## Phase 5 — Device binding and app integration

**Goal:** support optional device possession checks and practical publisher integration.

- [ ] Define device key provider and challenge-response contracts.
- [ ] Add platform secure-storage integration examples/adapters where supportable.
- [ ] Define attestation adapter semantics and trust requirements.
- [ ] Decide whether any publisher requires an optional Majik Envelope challenge for ML-KEM/X25519 decryption-key possession; this is not a default V1 dependency.
- [ ] Implement `MajikLicenseRuntime.create()`.
- [ ] Expose `verify()`, `verifyDetailed()`, and `verifyOrThrow()` through the runtime, delegating to `MajikLicenseVerifier`.
- [ ] Implement typed entitlement checks and `protect()` wrapper.
- [ ] Document wrapper limitations and backend enforcement requirements.
- [ ] Test device re-registration, cloned metadata, replay, and stale challenges.

**Exit:** reference app integration works without making unsupported tamper-proof claims.

## Phase 6 — Adversarial hardening and interoperability

- [ ] Test recipient responses based on stale but otherwise identical pending copies, parallel multi-recipient responses, merge preservation, duplicate response rejection, and conflicting signature substitution.

**Goal:** challenge the protocol and parsers before release.

- [ ] Complete malformed JSON/CBOR and duplicate-key test suites.
- [ ] Complete resource-boundary and deep-nesting tests.
- [ ] Run property-based/fuzz tests on parsers and canonicalization.
- [ ] Run signature stripping, substitution, replay, downgrade, and cross-domain tests.
- [ ] Run differential JSON/CBOR and independent-vector checks.
- [ ] Perform security review of key trust, rotation, revocation, device binding, offline use, and `protect()`.
- [ ] Address findings and document residual risks.

**Exit:** security review findings are triaged and release-blocking issues are closed.

## Phase 7 — Documentation, packaging, and release readiness

**Goal:** prepare a stable public SDK and format.

- [ ] Complete API reference and migration policy.
- [ ] Finalize `MJKLIC_SPEC.md` and conformance vectors.
- [ ] Complete README, examples, security policy, and support guidance.
- [ ] Define package exports and supported runtime matrix.
- [ ] Add CI only after the project is ready to define and review its workflow requirements.
- [ ] Complete package smoke tests and dependency/security review.
- [ ] Publish a release candidate for interoperability feedback.

**Exit:** protocol, package, tests, docs, and release process are approved.

## Phase 8 — Stable release and future extensions

Potential follow-on work:

- [ ] Issuer delegation/certificate infrastructure.
- [ ] Signed revocation lists and short-lived offline leases.
- [ ] Reference activation service (separate from the core SDK).
- [ ] Additional runtimes/language implementations.
- [ ] License renewal, transfer, reassignment, and seat management workflows.
- [ ] Additional platform device-attestation adapters.
