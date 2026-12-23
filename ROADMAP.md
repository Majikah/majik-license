# MajikLicense Roadmap

This roadmap is intentionally phase-gated. The project begins with design and specification, not implementation. Dates are not committed; each phase advances when its exit criteria are met.

## Cross-cutting engineering workstreams

### Repository-wide TypeScript type-safety audit — active

Tracked separately in [Issue #23](https://github.com/Majikah/majik-license/issues/23). This audit spans the complete SDK source tree and public contracts rather than being folded into a single feature phase.

- [x] Enumerate the 103 current TypeScript source files under `src/` and record the initial lexical baseline in [docs/TYPE_SAFETY_AUDIT.md](docs/TYPE_SAFETY_AUDIT.md). This first pass is not AST-backed and does not close the audit.
- [x] Capture and review the maintainer-supplied pre-remediation AST inventory (106 source files, 0 compiler diagnostics, 293 review signals; no explicit `any`).
- [ ] Regenerate and review the post-remediation AST inventory with `npm run audit:types -- --write`, then commit `docs/TYPE_SAFETY_AUDIT_AST.md`.
- [x] Batch 1 — validated domain construction: rewrite payload/document/activation-receipt validation to build immutable typed domain values and add focused regression tests. Merged in PR #31 after maintainer validation.
- [x] Batch 2 — serialization and protocol wire mappings: checked V1 CBOR payload/document conversion and strict JSON traversal. Merged in PR #32.
- [x] Batch 3 — cryptographic adapter boundaries: checked SDK JSON/CBOR conversion, explicit V2 envelope/version validation, and typed signer algorithm mapping. Merged in PR #33.
- [x] Batch 4 — issuer, recipient, activation, and verifier lifecycle service contracts. Merged in PR #34.
- [x] Batch 5 — CLI/provider and public API contracts, detached receipt input validation, and Issue #20 CLI coverage gaps (merged in PR #35).
- [x] Batch 6 — remediate the supplied inferred-`any`, non-null, and double-assertion findings; add a manual audit check and preserve runtime validation (this consolidated PR).
- [ ] Batch 6 close-out — regenerate/review the AST report, justify remaining assertions and dynamic-boundary types, and record maintainer-run typecheck/test/build results before closing Issues #20 and #23.
- Strengthen exported API inputs, options, provider/adapter contracts, callbacks, and return types with named interfaces, generics, and discriminated unions.
- Keep runtime validation at untrusted JSON, CBOR, CLI, filesystem, and provider boundaries. Use `unknown` only where appropriate for data that must be narrowed before entering domain logic.
- Remove avoidable `any`, double assertions, and unchecked casts; isolate and document unavoidable third-party boundary assertions.
- Add compile-time type-contract regression tests and record justified exceptions in a type-safety report.
- Deliver the audit in small, manually validated PRs. This workstream does not add CI or GitHub Actions.

### Display-only LicenseMetadata V1

**Status:** Implementation is in draft PR [#46](https://github.com/Majikah/majik-license/pull/46); maintainer-run validation is pending.

Add optional `metadata` to the outer `MjklicDocumentV1`, following MajikTicket's unsigned, replaceable `TicketMetadata` pattern. The property carries presentational software, issuer-display, application, and optional platform information plus publisher-defined required/optional TypeScript fields. It is not part of `LicensePayloadV1`, the issuer signature, envelope seal, finalization attestation, or any authenticated digest scope.

- [x] Add generic `LicenseMetadata` core types with required software/issuer/application names and optional versions, identifiers, URLs, build/channel, and platform information.
- [x] Support publisher-defined required and optional custom fields through TypeScript generic parameters; validate custom runtime values as bounded safe JSON.
- [x] Add strict outer-document validation, deep clone/freeze snapshots, immutable `withMetadata()` replacement/removal, reserved-field handling, and bounded metadata values.
- [x] Preserve metadata through draft, issuance, recipient acceptance, collection, generated-key issuance, finalization, and JSON/CBOR serialization.
- [x] Prove metadata changes/removal do not alter payload signatures/digests, envelope seals, finalization attestations, or authorization outcomes.
- [x] Document that metadata is untrusted display data and MUST NOT drive issuer trust, audience matching, entitlement, or authorization decisions.
- [ ] Complete maintainer-run typecheck, type-safety audit, test suite, and build validation before marking the PR ready to merge.

See [LicenseMetadata V1 design proposal](docs/superpowers/specs/2026-12-23-license-metadata-v1-design.md) and [implementation plan](docs/superpowers/plans/2026-12-23-license-metadata-v1.md). The field is optional on the outer document; existing MJKLIC V1 documents without metadata remain valid. Strict older readers may reject a document containing the new outer field.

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

**Goal:** establish the complete, typed library scaffold and public API/domain contracts before implementing cryptographic operations or the concrete wire codec.

**Status:** Scaffold complete. Concrete deterministic-CBOR encoding/parsing and signing/verification operations remain in later phases.

- [x] Define issuer, audience, subject, entitlement, constraint, acceptance, device, validity, revocation, extension, and license-relationship types.
- [x] Define immutable `MajikLicenseDraft` and `MajikLicense` model semantics, including pending/finalized structural states.
- [x] Define V1 entitlement inheritance as license-wide grants plus subject-scoped grants, additive union only, with duplicate names rejected and no override/merge semantics.
- [x] Define `MajikLicenseFactory` draft construction, JSON normalization, CBOR parsing, and binary format boundaries.
- [x] Define issuer, recipient, verifier, and `MajikLicenseRuntime` classes with explicit dependency-injected ports.
- [x] Define typed error subclasses, stable error codes/categories, detailed verification results, `Result`, boolean, and throwing behaviors.
- [x] Define protocol hard ceilings and application-configurable stricter limits.
- [x] Define the version-neutral protocol-handler contract and strict dispatcher.
- [x] Separate MJKLIC protocol, payload schema, container, and Majik Signature profile versioning.
- [x] Define version-specific V1 types, handler, validator, canonicalization port, proof semantics, and wire interfaces.
- [x] Define public-key binding and subject proof-of-possession provider contracts; V1 bindings embed full public-key bytes, and enrollment/session modes require exactly one complete key binding per subject; explicitly prohibit private-key export/serialization.
- [x] Define issuer-controlled algorithm policy, Hybrid Standard default, exact required-algorithm semantics, and explicit experimental opt-in.
- [x] Define the signed `validity.expiresAt` to Majik Signature `validUntil` mapping and omitted-expiry behavior in the adapter contract.
- [x] Define pending/finalized states, V2 seal/finalization-attestation types, and issuer-owned lifecycle ports.
- [x] Add the explicit issuer-signed activation policy (`none` / `required`) as a required V1 payload type and validator contract.
- [x] Add the dedicated `issueWithGeneratedRecipientKey()` facade/port, `RecipientKeyProvisioningProvider`, one-time recovery handle, and `GeneratedRecipientKeyIssueResult` public contracts; restrict the facade to one subject, acceptance mode none, and subjectProofPolicy omitted/none.
- [x] Add detached `ActivationReceiptV1`, `ActivationReceiptVerifier`, and `ActivationStatus` contracts.
- [x] Extend `VerificationResult` to separate `valid`, `finalized`, `activationStatus`, and `usable`; runtime entitlement helpers require `usable`.
- [x] Remove activation from the subject proof policy; keep session proof semantics separate.
- [x] Define signed `supersedes` / `revokes` license relationships; prior finalized files are never edited in place.
- [x] Scaffold device-proof and revocation-check ports.
- [x] Add API facade, type-contract, validator, bounds, and CLI unit-test suites.
- [x] Define the Node.js CLI runtime baseline and package exports/binaries.
- [x] Scaffold Commander commands with injectable operation handlers:
  - [x] `draft validate` — operational Phase 1 validation command.
  - [x] `issue`, `accept`, `collect`, and `finalize` — command contracts for Phase 3.
  - [x] `inspect` — command contract for Phase 2.
  - [x] `verify` and `entitlements` — command contracts for Phase 4.
- [x] Update package description, search keywords, repository URL, executable aliases, exports, and npm scripts.

**Exit:** met for API/domain scaffolding, including the required V1 activation-policy contract and the dedicated generated-recipient-key provisioning/result contracts. Concrete key generation and cryptographic issue orchestration, activation receipt verification/service integration, deterministic-CBOR codec implementation, and later CLI command execution follow their roadmap phases.

## Phase 2 — Canonical payload and CBOR serialization

**Goal:** implement the normative CBOR data model and interoperable, bounded `.mjklic` files. JSON remains secondary.

- [x] Implement the concrete RFC 8949 core-deterministic CBOR encoder and decoder (`CborXDeterministicCodec`), wrapped by a strict preflight scanner.
- [x] Implement enforcement and focused tests for preferred serialization, definite lengths, bytewise lexicographic map-key ordering, text-only map keys, no tags, and rejection of indefinite-length items (test execution still pending).
- [x] Reject duplicate map keys, trailing bytes, malformed encodings, unsupported CBOR values, and invalid document/version tuples before cryptographic work.
- [x] Implement V1 `.mjklic` as exactly one top-level CBOR document item; do not add ZIP, JSON wrapping, an external magic prefix, or unapproved framing.
- [x] Implement the duplicate-aware strict JSON parser/serializer as a secondary interchange form, including prototype-key rejection, safe-integer-only numbers, and canonical Unicode handling.
- [x] Implement V1 public-key byte-string mapping and Majik Signature V2 envelope/record/finalization digest wire conversion; integrate the same wire codec into root dispatch, factory parsing, model serialization, and container encoding/decoding.
- [x] Ensure selected-version parse failures never fall back to another version; CBOR version dispatch precedes the selected handler's wire normalization.
- [x] Add secret-bearing-document rejection coverage before model serialization and CBOR wire encoding.
- [x] Add JSON/CBOR round-trip and cross-representation equivalence tests, including root, factory, model, and container paths.
- [x] Add independent RFC 8949 core-deterministic examples for preferred integer, byte/text string, array, and map encodings.
- [x] Implement CLI `inspect` using the same factory and CBOR parser as the library; identify the output as structurally parsed and unverified.

**Implementation status:** The Phase 2 serialization and public-document integration items are implemented, with focused tests for wire round trips, canonical-payload equivalence, secret-bearing input rejection, and independent RFC 8949 examples. The full local typecheck, test suite, and build remain required before merge; passing results have not yet been recorded for this batch.

## Phase 3 — Issuer signing and license creation

- [x] Implement CLI `issue`, `accept`, `collect`, and `finalize` by calling the same issuer/recipient facades; host-supplied provider modules resolve local Majik Key and independent issuer-trust integrations.

- [x] Implement issuer-side `MajikLicenseIssuer.issue()`, including pending output for `all`/`threshold` and immediate finalization for `none`.
- [x] Implement recipient-side `MajikLicenseRecipient.accept()` with independent issuer-trust-provider resolution, application-audience/subject checks, full pending-envelope revalidation, and purpose-specific acceptance statements.
- [x] Implement `MajikLicenseIssuer.collectAcceptance()` to verify and merge one new proof without replacing the current pending state.

**Goal:** create issuer-authenticated license grants using Majik cryptographic adapters.

**Implementation status:** First-party crypto adapters, concrete issuer/recipient V1 lifecycle services, and provider-backed CLI `issue`, `accept`, `collect`, and `finalize` handlers are implemented. Recipient acceptance and CLI host integration consume independently configured issuer trust; the application owns the trust store, local key unlocking, secure generated-key provider/delivery, authenticated account-to-subject mapping, and production durable/shared challenge storage. Local validation is still required. See [first-party cryptographic adapters](docs/CRYPTO_ADAPTERS.md), [issuance lifecycle](docs/ISSUANCE_LIFECYCLE.md), and the [CLI guide](docs/CLI.md).

The pre-issuance subject-key enrollment protocol is implemented in the SDK: challenge preparation, canonical detached signing helper, full-algorithm issuer verification, challenge-state consumption, and issuer-generated binding provenance. Publishers still provide account authentication and durable, shared challenge storage. See [the V1 enrollment design](docs/superpowers/specs/2026-12-23-subject-enrollment-proof-v1-design.md) and [implementation plan](docs/superpowers/plans/2026-12-23-subject-enrollment-proof-v1.md).

- [x] Implement the concrete Majik Signature V2 adapter, including issuer policy creation, role-specific record append/verify, envelope sealing, and finalization-statement signing.
- [x] Implement the concrete Majik Key provider adapter for public subject key bindings and local raw proof signatures.
- [x] Define issuer descriptors, trusted-key records, and the independent `IssuerTrustProvider` resolution port.
- [x] Implement issuer signing and mandatory issuer proof in the V1 issuer service.
- [x] Resolve issuer-selected algorithms from the installed Majik Signature registry; default to Hybrid Standard and require explicit opt-in for experimental algorithms.
- [x] Establish the V2 envelope policy with `algorithms.mode: "issuer"`; bind the exact algorithm set chosen by the issuer's first signature.
- [x] Provide explicit V2 signer allowlists using complete public-key descriptors; higher-level lifecycle orchestration must still construct the eligible set for each license.
- [x] Require every selected algorithm component for issuer and recipient signatures; fail when any required Majik Key keypair is unavailable.
- [x] Map license `validity.expiresAt` to the signed `validUntil` field on issuer and recipient signature operations; omit it when no expiration is configured.
- [x] Specify the V1 authenticated subject-key enrollment challenge, detached proof, issuer enforcement boundary, and host responsibilities (design-only PR #42).
- [x] Implement authenticated subject-key proof-of-possession before issuing any key-bound license; verify one proof for every embedded binding and write issuer-generated enrollment provenance. Production account authentication and durable shared challenge storage remain host responsibilities.
- [x] Implement issuer-side opt-in `issueWithGeneratedRecipientKey()` orchestration with a dedicated sensitive result; preserve draft claims, keep recovery material outside the license, and dispose it if any post-generation issuance stage fails. A concrete secure provider and authenticated delivery remain provider/application responsibilities.
- [x] Define and enforce that this initial convenience operation cannot bypass `all` or `threshold` recipient acceptance; use it for immediate finalization only when acceptance is `none`.
- [x] Define the versioned Majik Key recovery-profile identifier and secure recipient key-generation contract (design PR #49). The proposed V1 profile identifier is `urn:majikah:majik-key:recovery:1`; Majik Key registration and the MajikLicense provider implementation remain separate follow-up work. See [the recovery-profile design](docs/superpowers/specs/2026-12-23-majik-key-recovery-profile-design.md) and [implementation plan](docs/superpowers/plans/2026-12-23-majik-key-recovery-profile.md).
- [x] Implement generic recovery-profile request/descriptor metadata on the dedicated provisioning contract (PR #50): forward the opaque profile selection, validate language/entropy/word-count consistency, and reject request/output mismatches. This does not register or certify a Majik Key profile.
- [ ] Register and export the canonical V1 recovery profile identifier/descriptor in Majik Key; reconcile `urn:majikah:majik-key:recovery:1` with the upstream implementation before claiming conformance.
- [ ] Implement a concrete Majik Key provisioning provider with exact-algorithm key generation and recovery round-trip tests. Authenticated recovery delivery, durable secret custody, and account authentication remain host/application responsibilities.
- [x] Bind only proof-verified public-key descriptors/fingerprints into the issuer-signed payload; never export subject private keys.
- [ ] Define issuer key rotation/delegation baseline.
- [x] Implement issuer-side `none` / `all` / `threshold` acceptance policy handling; keep `all` / `threshold` licenses pending until the required distinct-subject signatures have been collected.
- [x] Finalize by applying the Majik Signature V2 envelope seal with the configured issuer signer ID, then sign a separate domain-separated finalization statement with the issuer; automatically finalize when recipient acceptance is `none`.
- [x] Prohibit signature appends or in-place claim changes after finalization; amendments create a new license ID.
- [ ] Test missing/wrong issuer, invalid signatures, role mismatches, and algorithm downgrade attempts.

**Exit:** valid issued licenses verify only against independently configured issuer trust and required signer policy.

## Phase 4 — Verification and entitlement evaluation

**Subject session proof-of-possession:** the approved design and implementation plan are recorded in `docs/superpowers/`. This batch adds the detached session statement, signing support, verifier enforcement, and replay-state provider contract. Maintainer-run validation is required before merge; production shared state remains host-owned.

- [x] Implement CLI `verify` and `entitlements` using the verifier/runtime APIs and independently configured public trust stores through the host provider's independent trust-store resolver.

- [x] Verify every recipient acceptance statement against its domain-separated canonical bytes, expected subject, issuer-signed signer binding, and exact algorithm set.
- [x] Revalidate all issuer and recipient proofs inside `finalize()`; never trust only an earlier collection result.
- [x] Count acceptance by distinct subjects rather than raw signature records.

**Goal:** provide deterministic, explainable verification results.

- [x] Implement detailed verification result model with stable check names and reason codes.
- [x] Implement `MajikLicenseVerifier.verify()` and throwing `verifyOrThrow()` convenience APIs.
- [x] Enforce audience, subject, validity, and standard entitlement constraints; custom constraints fail closed without an application evaluator.
- [x] Verify the issuer-selected exact algorithm set and every algorithm-specific issuer/recipient signature.
- [x] Enforce `validUntil` expiration and payload/record expiration consistency, while treating an omitted expiry as no signature expiration.
- [x] Require a present, valid envelope seal and verify `sealedBy` against the independently trusted issuer.
- [x] Verify the issuer-signed finalization attestation and match its payload/envelope/seal digests to the parsed document.
- [x] Separately verify the issuer payload signature and every purpose-specific recipient acceptance signature under the signed V2 policy.
- [x] Reject unsealed pending licenses as inactive.
- [x] Enforce `activationPolicy.mode === "none"` without requiring an activation receipt; reject an unexpected receipt.
- [x] Enforce `activationPolicy.mode === "required"` by requiring a separately supplied and host-verified activation receipt before entitlement use.
- [x] Verify receipt signature against independently provisioned activation-authority keys and bind receipt to the exact finalized license digest, issuer, pre-enrolled subject key, and validity window.
- [ ] Support issuer-delegated activation-authority trust chains.
- [x] Integrate the `ActivationReceiptVerifier` port with the concrete verifier implementation; derive `activationStatus` and `usable` from receipt-verification results and signed policy, never a local status flag.
- [x] Implement authenticated first-time recipient key enrollment during activation (merged in PR #48). The SDK provides the proof helper, verifier eligibility rules, first-time state-consumption bindings, and focused unit/integration coverage. The activation host still authenticates the account/subject, verifies the transient proof before receipt signing, and supplies production durable shared storage.

  Design and implementation plan: [activation-time first-key enrollment design](docs/superpowers/specs/2026-12-23-activation-time-first-key-enrollment-design.md) and [implementation plan](docs/superpowers/plans/2026-12-23-activation-time-first-key-enrollment.md). Production identity authentication and durable shared activation storage remain host responsibilities.
- [x] Distinguish finalized, cryptographically verified, activated, and usable states in detailed verification/runtime results.
- [ ] Implement account-key binding checks.
- [x] Implement concrete V1 detached activation-receipt signature verification and integrate it with `activationPolicy` for directly trusted authorities.
- [x] Implement V1 subject session proof-of-possession checks according to `subjectProofPolicy`, using a detached purpose-domain signature verified against the unique issuer-authenticated subject binding and exact algorithm set.
- [x] Require online activation verification to consume a durable, single-use challenge and fail closed on replay or unavailable state storage.
- [x] Enforce the configured total V2 signature-record ceiling, including the mandatory issuer record, at document validation before cryptographic verification.
- [x] Require a trusted `CriticalExtensionEvaluator` to recognize and actually evaluate each critical V1 extension in verifier-derived context; missing, unsupported, failed, or malformed evaluation fails closed. Unknown non-critical extensions remain ignorable.
- [x] Enforce subject-session nonce length, challenge/proof freshness, exact-proof idempotency, and replay rejection through the `SubjectSessionProofStateProvider` contract. The SDK ships the contract and verifier integration; publishers still supply durable shared storage.
- [ ] Define clock and offline validity policy.
- [x] Define the trusted `RevocationProvider` boundary and enforce exact reference/license/issuer binding, status age (five-minute default, 24-hour hard cap), status expiry, and fail-closed revoked/unknown/stale outcomes; the provider's authenticated data source remains host-owned.
- [x] Define the activation-state provider contract for challenge issuance/consumption, idempotent re-verification, replay outcomes, and atomic seat reservation/commit.
- [ ] Provide a production durable provider implementation and define transfer/reactivation plus bounded offline behavior.
- [ ] Add full positive/negative verification matrix.

**Exit:** every verification outcome has stable reason codes and policy decisions are reproducible.

## Phase 5 — Device binding and app integration

**Current boundary:** subject session proof-of-possession is implemented in Phase 4. The approved [V1 device-proof design](docs/superpowers/specs/2026-12-23-device-proof-v1-design.md) now has an SDK implementation in this batch: typed registry/state/signing contracts, deterministic device statement and detached signing helper, registered-key verifier enforcement, one-purpose and combined challenge preparation, and per-operation runtime evidence refresh. Phase 5 remains open for authenticated device enrollment/registration, production durable registry and replay providers, platform secure storage, attestation, and publisher application integration.

**Goal:** support optional device possession checks and practical publisher integration.

- [x] Verify registered-device session proofs against the independently resolved subject-scoped public key, exact registry algorithm set, signed allowlist, dedicated purpose domain, five-minute challenge ceiling, and post-signature atomic state-provider contract; combine challenge preparation with subject-session policy when both apply.
- [x] Refresh contextual verification/proof evidence on each runtime verification call so `protect()` and entitlement checks do not reuse a cached `usable` result.

- [x] Define device key signing, trusted registry, challenge issue/consume, and registered-device challenge-response contracts; add the V1 device-session verifier and canonical detached proof helper.
- [ ] Add platform secure-storage integration examples/adapters where supportable.
- [ ] Define attestation adapter semantics and trust requirements.
- [ ] Decide whether any publisher requires an optional Majik Envelope challenge for ML-KEM/X25519 decryption-key possession; this is not a default V1 dependency.
- [x] Implement `MajikLicenseRuntime.create()`.
- [x] Expose `verify()`, `verifyDetailed()`, and `verifyOrThrow()` through the runtime, delegating to `MajikLicenseVerifier`.
- [x] Implement typed entitlement checks and `protect()` wrapper; runtime checks reverify through the verifier and remain defense in depth.
- [x] Document wrapper limitations and backend enforcement requirements in the threat model.
- [ ] Test production device re-registration, cloned metadata, registry concurrency, replay-state atomicity, and stale challenges against host providers.
- [ ] Integrate the activation receipt flow in publisher applications without moving mnemonic delivery into the core SDK.
- [ ] Document the authenticated one-time recovery-phrase reveal process; email must only send a notification/claim link.

**Exit:** reference app integration works without making unsupported tamper-proof claims.

## Phase 6 — Adversarial hardening and interoperability

- [x] Test recipient responses based on stale but otherwise identical pending copies, parallel multi-recipient response merging/preservation, duplicate response rejection, conflicting signature substitution, mismatched acceptance context, and unexpected signers; see `test/unit/recipient-lifecycle-v1.test.ts` and `test/unit/issuer-lifecycle-v1.test.ts`.

**Goal:** challenge the protocol and parsers before release.

- [x] Expand malformed JSON/CBOR and duplicate-key regression coverage; strict parser suites plus the deterministic seeded mutation corpus cover accepted-value invariants and hostile-input rejection.
- [x] Add real-container tests for truncated/corrupted `.mjklic` inputs, duplicate keys, invalid UTF-8, tags, indefinite items, trailing data, and concatenated documents; see `test/unit/cbor-container.test.ts`.
- [x] Exercise exact configured byte, string, node, and nesting ceilings for JSON and CBOR; see `test/unit/phase6-parser-hardening.test.ts`.
- [x] Add a deterministic, seeded parser mutation/property regression corpus and JSON/CBOR shared-value differential round trips; this is bounded regression fuzzing, not a sustained coverage-guided fuzz campaign.
- [x] Cover payload-claim mutation including subject identity/proof policy, issuer/key/public-key substitution, raw issuer/recipient signature corruption, stripping, duplicate/unexpected/role-confused records, threshold-policy substitution, exact algorithm-set enforcement, partial hybrid signatures, expiry, seal/finalization tampering, and stale-response replay; see `test/unit/verifier-v1.test.ts`, `test/unit/crypto-adapters.test.ts`, and issuer/recipient lifecycle tests.
- [x] Add real-key cross-purpose signature-domain tests for issuer payload, recipient acceptance, finalization-attestation, and activation-receipt signatures; see `test/unit/crypto-adapters.test.ts`.
- [x] Reject a real-key signature created under a synthetic foreign protocol domain when verified under the MJKLIC license-payload domain; this checks domain rejection without claiming validation against an external protocol implementation; see `test/unit/crypto-adapters.test.ts`.
- [x] Test activation-required gating, receipt replay/idempotency, seat exhaustion, multi-subject receipt isolation, and license/issuer/subject/key context mix-ups; see `test/unit/activation-receipt-verifier-v1.test.ts` and `test/unit/verifier-activation.integration.test.ts`. The in-memory provider is not evidence of production multi-process seat atomicity.
- [x] Expand the threat model and record the publisher-custody, secure-delivery, memory/log/telemetry, offline/time, device/session, and recovery limitations; see `docs/THREAT_MODEL.md` and `docs/PHASE_6_SECURITY_REVIEW.md`.
- [x] Review issuer trust/key lifecycle, revocation, activation state, device assumptions, offline limitations, and `protect()` boundaries at repository level; record the evidence and release blockers in `docs/PHASE_6_SECURITY_REVIEW.md`.
- [x] Exercise not-before, future-issued, malformed caller time, and registered-device fail-closed behavior; device/session proof remains a host integration boundary; see `test/unit/verifier-v1.test.ts`.
- [x] Publish versioned deterministic-CBOR and MJKLIC V1 purpose-domain known-answer vectors in `test/vectors/phase6-v1-conformance-vectors.json` and execute them through `test/unit/phase6-conformance-vectors.test.ts`.
- [x] Triage repository-owned findings and document residual risks with responsible host/release follow-up.

- [ ] Validate the published byte vectors against a distinct independently implemented MJKLIC/protocol implementation and extend them to full canonical V1 payload, statement, and signature vectors.
- [ ] Run a sustained coverage-guided fuzzing campaign and obtain an independent cryptographic/security review before stable release.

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
