# MajikLicense Development and Security Checklist

Use this checklist to track work across the design, implementation, hardening, and release phases. Checked items record reviewed baseline decisions; unchecked items remain open or are gated by a later roadmap phase.

## Cross-cutting — Repository-wide SDK TypeScript type-safety audit

**Status: Complete.** Issue #23 was closed through merged PR #36. PR #50 then corrected the final inferred-`any` site in metadata-array traversal and refreshed the AST report; keep runtime validation at every untrusted-data boundary.

- [x] Enumerate the TypeScript source files and retain the initial lexical baseline in `docs/TYPE_SAFETY_AUDIT.md`.
- [x] Review the pre-remediation compiler-backed inventory (106 files, 0 compiler diagnostics, 293 review signals).
- [x] Complete remediation batches 1–6 across PRs #31–#36.
- [x] Commit and refresh `docs/TYPE_SAFETY_AUDIT_AST.md` (latest report: 129 files, 0 compiler diagnostics, 0 explicit/inferred `any`, 0 double assertions, and 0 non-null assertions).
- [x] Run `npm run audit:types:check`; the latest report has no blocking findings.
- [x] Preserve `unknown` at untrusted boundaries and document justified assertions/index signatures/broad records rather than replacing them with `any`.
- [x] Record maintainer-run typecheck, audit, test, and build validation in the merged implementation batches.

The latest 296 AST findings are review signals, not a count of defects. Validation remains a manual maintainer responsibility; no CI/GitHub Actions were added.

## Cross-cutting — Positive and negative lifecycle test coverage

**Status: Issue #20 close-out complete.** PR #36 merged the remaining repository-owned lifecycle/CLI coverage and closed Issue #20. See [test/SCENARIO_MATRIX.md](test/SCENARIO_MATRIX.md) for scenario IDs, test files, and phase/checklist mapping.

- [x] Maintain the scenario matrix across draft/document validation, issuance, acceptance, collection, finalization, wire formats, verification/validity/revocation, activation state, runtime entitlements, and CLI/filesystem behavior.
- [x] Maintain end-to-end lifecycle scenarios using real SDK serialization and cryptographic adapters where feasible.
- [x] Keep host-owned production activation/session storage, authenticated enrollment, device proof, and external interoperability limitations explicit.
- [x] Add negative CLI/provider tests for malformed provider exports, incomplete lifecycle resolver facades, detached activation receipt input, missing/malformed files, and in-memory activation reservation/consumption.
- [x] Record maintainer-run typecheck, typecheck:test, phase6, CLI, contracts, full test, and build results for the merged lifecycle work.
- [ ] Obtain independent interoperability, sustained fuzzing, and independent security-review evidence before stable release.

**Validation policy:** tests are run manually by the maintainer. Do not add CI/GitHub Actions as part of Issues #20 or #23.

## Phase 0 — Repository and design foundation

- [x] Confirm provider-neutral scope and public terminology.
- [x] Confirm .mjklic as the canonical extension.
- [x] Review MJKLIC_SPEC.md as the V1 design baseline; wire details and conformance vectors remain provisional.
- [x] Review the architecture and module boundaries.
- [x] Review the threat model and residual-risk statements.
- [x] Define the versioning and deprecation baseline; publish a stable support/deprecation schedule before stable release.
- [x] Separate MJKLIC protocol, payload schema, container, and Majik Signature profile versions.
- [x] Define the version-neutral protocol handler contract, strict dispatcher, and per-version source layout.
- [x] Confirm that unknown versions fail closed and parse/verification failures never fall back to older versions.
- [x] Define the initial Node.js CLI/test baseline (Node >=22.12.0); the broader multi-runtime support matrix remains a Phase 7 release decision.
- [x] Record unresolved design decisions and their downstream phase gates.
- [x] Document the contributor workflow.
- [x] Confirm that no CI workflow is introduced in Phase 0.

See [Phase 0 design decisions](docs/PHASE_0_DECISIONS.md) for the reviewed baseline and deferred decisions.

## Phase 1 — Domain model and API contracts

- [x] Issuer model and issuer key identifiers are explicit.
- [x] Audience/product identifier is distinct from issuer identity.
- [x] Single-subject licenses are supported.
- [x] Multi-subject licenses are supported with deterministic ordering and unique subject identifiers.
- [x] License-scoped entitlements apply to every subject; subject-scoped grants apply only to their named subject; effective grants are an additive union with unique names and no override/deep-merge behavior.
- [x] Entitlements and constraints are generic and provider-neutral.
- [x] Recipient acceptance policy supports `none`, `all`, and threshold semantics.
- [x] Add explicit issuer-signed activation policy with `none` and `required` modes; validation rejects a missing or unsupported mode.
- [x] Remove the conflated `activation` variant from `SubjectProofPolicy`; retain `none`, `enrollment`, and `session` as the independent subject proof modes.
- [x] Keep activation policy independent from acceptance, subject key binding, session proof, and device binding.
- [x] Require every V1 subject public-key binding to embed its full public-key byte set; `enrollment` and `session` subject proof modes require exactly one binding per subject. External resolvers may locate/cross-check local key handles but cannot replace missing document public bytes.
- [x] Define detached `ActivationReceiptV1`, its issuer/delegated-authority verifier port, and `ActivationStatus` result values.
- [x] Distinguish cryptographic `valid`, `finalized`, `activationStatus`, and entitlement `usable` in `VerificationResult`.
- [x] Require `usable === true` for runtime entitlement helpers and `protect()`; a valid but activation-pending license cannot grant entitlements.
- [x] `MajikLicenseDraft` is a validated unsigned input; `MajikLicense` is an immutable issued-document model.
- [x] `MajikLicenseFactory` has one validated construction and document-parsing responsibility.
- [x] Issuer, recipient, verifier, and runtime facades expose separate dependency-injected operation ports.
- [x] `MajikLicenseRecipient.accept()` rejects finalized/non-acceptance/unknown-subject cases before delegation to the local signing port.
- [x] `MajikLicenseIssuer.collectAcceptance()` rejects finalized states and mismatched license IDs before delegation to issuer-side response verification/merge.
- [x] `MajikLicenseIssuer.finalize()` exposes a separate issuer-controlled finalization boundary; full cryptographic revalidation belongs to the concrete issuer service implementation.
- [x] Scaffold `issueWithGeneratedRecipientKey()` with an explicit `RecipientKeyProvisioningProvider`, one-subject/acceptance-none/subject-proof-none guard, exact public-key binding response, and `GeneratedRecipientKeyIssueResult` response type.
- [x] Validate the provisioning result is finalized, retains the draft license/issuer/activation policy, and contains the provisioned public-key fingerprint for the selected subject.
- [x] Keep provider-defined recovery material behind `takeRecoveryMaterial()` and exclude additional enumerable handle properties/serialization; the issuer facade enforces one reveal, idempotent disposal, and cleanup on failed result validation.
- [x] Async operations have accurately typed Promise-based APIs.
- [x] Detailed, boolean, and throwing verification behaviors are scaffolded.
- [x] `protect()` preserves callback argument/result types and delegates authorization to verifier/entitlement checks.
- [x] Typed error subclasses, stable codes/categories, verification issues, and result contracts are scaffolded.
- [x] Version-neutral protocol handler, strict dispatcher, and V1 handler contracts are scaffolded.
- [x] Protocol hard limits and stricter application-level overrides are scaffolded.
- [x] Device proof and revocation-check ports are scaffolded.
- [x] Signed `supersedes` / `revokes` relationship metadata is modeled and validated.
- [x] Vitest validator, bounds, errors, document, dispatcher, CBOR-port, facade, CLI, and public type-contract test files are added.
- [x] Add activation-policy validation tests, reject the old subject-proof `activation` mode, and test generated-key issuer-facade guards/secret-handle disposal.

**Phase 1 implementation boundary:** checked items originally recorded the Phase 1 scaffold. Subsequent merged phases have implemented the concrete wire codecs, cryptographic adapters, lifecycle services, verifier, activation receipts, and activation-time first-key enrollment. Production key provisioning, authenticated recovery delivery, durable host storage, and other host integrations remain separate responsibilities.

## Cryptography and trust

- [x] All security-relevant license claims are inside the canonical signed payload or authenticated evidence; contextual/device/revocation policy values come from explicitly trusted host inputs.
- [x] Issuer signature is mandatory for issued licenses.
- [x] Trusted issuer keys are resolved independently of the license file.
- [x] Embedded public keys cannot self-establish trust.
- [x] Specify the V1 subject-key enrollment purpose, challenge/state boundary, complete key-set binding, and issuer-side gate (design-only PR #42).
- [x] Implement and enforce authenticated subject-key enrollment before issuing any license containing a public subject key binding; proof covers every binding, independent of ongoing session policy. Production account authentication and durable shared challenge storage remain host responsibilities.
- [x] Subject-session proof challenges bind protocol, purpose, exact license/payload, issuer, subject, one audience, enrolled key fingerprint, exact algorithm set, expiry, and a 32-byte nonce.
- [x] Subject-session challenges are consumed through the `SubjectSessionProofStateProvider`; expired, context-mismatched, and replayed proofs fail, with exact-proof idempotency only while fresh.
- [x] Activation/session proof-of-possession policy is modeled separately from recipient acceptance policy; V1 session proofs are verified independently from activation receipts and recipient acceptance.
- [x] Required activation blocks entitlement use until a separate, trusted activation receipt is verified for the exact license and subject.
- [x] Activation mode none requires no activation receipt and does not disable independent revocation, subject-session proof, or device checks.
- [x] Activation receipts bind the exact finalized-license digest, license ID, issuer, subject, complete pre-enrolled public SubjectKeyBinding and fingerprint, independently trusted activation authority, exact required algorithms, unique challenge/activation IDs, and time; verifier tests cover these bindings.
- [x] When no subject key binding exists at issuance, activation supports authenticated first-time public-key enrollment and includes the verified fingerprint in the activation receipt (design PR #47; implementation PR #48). The host still authenticates the account and verifies the transient proof before signing the existing receipt shape.
- [x] Direct activation-authority trust is configured independently through ActivationAuthorityTrustProvider; issuer-authorized delegation remains future work.
- [x] Multi-subject activation is evaluated independently per subject; one subject's receipt cannot activate another subject.
- [x] The concrete V1 receipt verifier requires a state provider and fails closed unless that provider confirms one-time challenge consumption or the exact same still-active activation.
- [ ] Production online activation enforces replay, seat, device-count, transfer, and reactivation limits with durable trusted state; offline limitations are explicit.
- [x] Issuer collection/finalization counts recipient signatures by distinct subject identity and designated acceptance role, not raw signature count.
- [x] Each acceptance-enabled subject has one issuer-authenticated acceptance key binding; selected fingerprints are unique across subjects.
- [x] Issuer-side acceptance verification reconstructs the separate `MJKLIC:RECIPIENT-ACCEPTANCE:V1` statement bound to license ID, payload digest, issuer, audience, subject, and exact algorithm set.
- [x] Recipient acceptance resolves issuer trust independently and requires the trusted issuer identity/key to match the signed payload and envelope policy.
- [x] Recipient acceptance checks its required application audience and authenticated subject's designated local key binding before signing.
- [x] Recipient acceptance verifies existing recipient proofs, then appends exactly one purpose-specific signature and verifies the returned signature, timestamp, expiry, and complete algorithm set.
- [x] Recipient acceptance preserves all existing envelope signatures and rejects duplicate subject acceptance.
- [x] Acceptance verification requires `acceptedAt` to match the signature record timestamp and every required record to match payload `expiresAt` / `validUntil`.
- [x] License payload, recipient acceptance, finalization, and activation receipt signatures use distinct explicit domain-separated identifiers.
- [x] Required algorithms are enforced by the concrete signing adapter; no silent downgrade/fallback is permitted.
- [x] Default issuer signature profile is Majik Signature Hybrid Standard (Ed25519 + ML-DSA-87).
- [x] Issuers can select supported, registered signature-purpose algorithm sets dynamically from Majik Signature, not from a duplicated MajikLicense registry.
- [x] Experimental algorithms require explicit issuer opt-in when signing.
- [x] Majik Signature V2 envelope policy uses `algorithms.mode: "issuer"`; the issuer's first signature fixes the exact required algorithm set for every later signer.
- [x] The V2 signing adapter requires an explicit signer allowlist containing complete public-key descriptors; per-license eligible-signer selection remains an issuer-service responsibility.
- [x] Every selected algorithm component is required (AND semantics); no subset, OR, fallback, or silent downgrade can satisfy the policy.
- [x] Issuer and recipient Majik Keys are checked for every required keypair before signing; missing keypairs fail without reducing the set.
- [x] MJKLIC `validity.expiresAt` is mapped exactly to signed Majik Signature `validUntil` on issuer and recipient signature operations; if unset, `validUntil` is omitted.
- [x] Issuer lifecycle validation requires payload expiry and every signature record's `validUntil` to match; mismatch fails closed.
- [x] Every license returned as finalized by the issuer service has a Majik Signature V2 envelope seal applied after required acceptance is complete.
- [x] Every license returned as finalized by the issuer service has a separate issuer-signed finalization attestation over the exact sealed-envelope digest and license context.
- [x] The issuer finalization attestation uses the dedicated MJKLIC finalization domain, exact issuer-required algorithm set, and the same `validUntil` as the license signature.
- [x] The verifier checks seal presence/integrity, verifies the finalization attestation against trusted issuer keys, matches payload/envelope/seal digests, and then independently verifies issuer/recipient signatures, policy, and payload.
- [x] `sealedBy` matches the independently trusted issuer signer; seal metadata alone is not accepted as identity proof.
- [x] Sealed envelopes reject further signature appends; amendments are new license IDs, not in-place edits.
- [x] Documentation states that the V2 seal is a hash-based integrity commitment, not physical write protection or a new digital signature.
- [x] Majik Signature is used through a narrow adapter; cryptographic primitives are not duplicated.
- [x] Majik Key is used through a narrow identity/key adapter; private key material never enters a license file.
- [x] `.mjklic` files reject issuer or subject private keys, KEM/key-agreement secret keys, seeds, mnemonics, recovery phrases, passphrases, unlocked account exports, symmetric keys, and derived secrets.
- [x] Public-key descriptors embedded in a license are covered by the issuer signature; embedding a public key alone never establishes subject or issuer trust.
- [x] Majik Key private material is accessed through local key handles/providers and is never exported just to sign a challenge.
- [x] Recipient-side local key generation is documented as the recommended default; only the public key is sent to the issuer.
- [x] Define the dedicated `issueWithGeneratedRecipientKey()` facade/port, `RecipientKeyProvisioningProvider`, `GeneratedRecipientKeyIssueResult`, and one-time recovery handle contracts; restrict the initial contract to one subject, acceptance mode none, and subjectProofPolicy omitted/none.
- [x] Keep provider-defined recovery material outside `MajikLicense`, `.mjklic`, generic issue results, adapter results, serializers, and activation receipts.
- [x] Implement issuer-side cryptographic issue/collect/finalize orchestration and disposal of the generated-recipient recovery handle on failure. A concrete secure key-generation provider and authenticated delivery remain application/provider work.
- [x] Keep `@majikah/majik-key` as a direct dependency for first-party adapters while leaving account creation, recovery-format metadata, unlocking, storage, and derivation policy to Majik Key and the host application (PR #52).
- [x] Keep `RecipientKeyProvisioningProvider` provider-neutral: the SDK request carries only license ID, authenticated subject ID, and exact required algorithms; the one-time handle exposes only a matching fingerprint and opaque recovery-material access/disposal (PR #52).
- [ ] Implement host/application-specific key provisioning and recovery round-trip tests using the selected key-management library's own public API.
- [ ] Deliver provider-defined recovery material separately through a recipient-authenticated, preferably one-time reveal channel; email may send a claim link but never the plaintext secret. This remains host/application work after the SDK provider is implemented.
- [ ] Verify real publisher integrations do not log, persist in ordinary databases, put in URLs, shell arguments, analytics, crash reports, or support tickets any provider-defined provisioning recovery material. This is a host/application release gate.
- [x] Explicitly disclose publisher custody and weaker separation compared with recipient-side generation; document that JavaScript cannot guarantee zeroization.
- [ ] Issuer key rotation, delegation, compromise, and revocation are specified.
- [ ] Hybrid/post-quantum profile and dependency versions are recorded in test vectors and documentation.

## CLI and package scaffold

- [x] Use Commander with exported, injectable `createProgram()` and `runProgram()`.
- [x] Provide `mjklic` and `majik-license` executable aliases.
- [x] Register draft validation, issue, accept, collect, finalize, inspect, verify, and entitlements commands.
- [x] Implement Phase 1 `draft validate` through the shared library draft validator.
- [x] Define typed, injectable command handlers so each command delegates to the same SDK service layer.
- [x] Keep passphrases, private-key bytes, seeds, and recovery material out of CLI arguments.
- [x] Require future key operations to use local Majik Key providers/key handles.
- [x] Update package description, keywords, repository URL, exports, binary aliases, and npm scripts.
- [x] Set the initial Node.js CLI/test baseline to Node >=22.12.0.
- [x] Implement CBOR document inspection (`inspect`) through the shared factory; output remains explicitly unverified.
- [x] Implement `issue`, `accept`, `collect`, and `finalize` (Phase 3) through the existing SDK facades and a trusted host provider module. `accept` requires an exact audience and independent trust-store reference; `collect` resolves the issuer context.
- [x] Implement `verify` and `entitlements` (Phase 4) through the concrete verifier/runtime APIs and host-resolved independent trust.

## JSON, CBOR, and `.mjklic` serialization

- [x] Select RFC 8949 core deterministic CBOR as the normative V1 binary profile.
- [x] Define V1 `.mjklic` as exactly one top-level CBOR data item with no ZIP, JSON wrapper, external magic prefix, or extra framing.
- [x] Define text-only CBOR map keys and bytewise lexicographic ordering of deterministic key encodings.
- [x] Define rejection of tags, indefinite-length items, duplicate map keys, and trailing bytes.
- [x] Define safe-integer-only numeric claims (no floating-point values in the MJKLIC V1 claim model).
- [x] Define `toCBOR()` and `toBytes()` as identical bytes for V1.
- [x] Define JSON as secondary interchange/inspection; JSON is not embedded in `.mjklic`.
- [x] Require explicit encoder/decoder port options for the selected deterministic-CBOR profile.
- [x] Require the strict JSON decoder port to reject duplicate object keys and prototype-sensitive keys.
- [x] Implement the concrete `cbor-x` deterministic codec and focused tests; RFC 8949 example-vector coverage is added, with local test execution still pending (Phase 2).
- [x] Implement the concrete strict JSON duplicate-key parser/serializer and JSON/CBOR normalized-payload equivalence coverage; local test execution remains pending (Phase 2).
- [x] Verify JSON and object payload inputs map to identical canonical signed payload bytes (Phase 2).
- [x] Implement schema-defined public-key, V2 signature/envelope, and finalization digest byte-string mapping; reject secret-bearing document data before model/CBOR serialization (Phase 2).
- [x] Keep MJKLIC protocol, payload schema, container, and Majik Signature envelope/profile versions independent and explicit.
- [x] Unknown schema fields are rejected; critical extensions require a trusted evaluator to recognize and actually evaluate the signed value in verifier-derived context; unknown non-critical extensions may be ignored. Independent conformance vectors remain a release task.
- [x] Test .mjklic encoding/decoding through root, factory, model and container APIs, plus strict single-item parser behavior.
- [x] Exercise malformed `.mjklic` container inputs through the real deterministic-CBOR path, including every truncated prefix, concatenated documents, duplicate keys, invalid UTF-8, tags, indefinite lengths, and invalid document roots; maintainer execution was confirmed for the merged SDK implementation; repeat before release.
- [x] Keep parsing distinct from authenticity and active-license status.

## Bounded input and graceful errors

- [x] Total input byte limit is enforced before document normalization/parsing.
- [x] Canonical payload byte limit is enforced.
- [x] Subject count limit is enforced.
- [x] Total V2 signature-record count (including the mandatory issuer record) is bounded during structural document validation before cryptographic verification.
- [x] Entitlement and constraint collection limits are enforced.
- [x] String, metadata, and extension size limits are enforced.
- [x] Nesting/depth limits are enforced.
- [x] Duplicate IDs, duplicate subjects, duplicate key fingerprints, and duplicate/unexpected signer proofs are rejected.
- [x] Date/time formats and validity intervals are strictly checked.
- [x] Typed errors have stable codes and categories.
- [ ] Error messages do not expose keys, recovery phrases, raw sensitive subject data, or unbounded hostile input.
- [x] Expected invalidity is represented in detailed verification results and distinct from unexpected service/runtime failures.

## Device, account, and runtime enforcement

**Phase 5 implementation:** [V1 device proof-of-possession design](docs/superpowers/specs/2026-12-23-device-proof-v1-design.md) and [implementation plan](docs/superpowers/plans/2026-12-23-device-proof-v1.md) define the SDK boundary implemented in this PR. Source and test coverage is added; maintainer typecheck/test/build validation is still required. Production device registration, replay storage, secure storage, and attestation remain host/platform gates.


- [x] Device binding resolves a complete public key from a trusted registry scoped to the authenticated subject; a fingerprint alone never satisfies proof.
- [x] Device challenges bind the exact license, payload, issuer, subject, audience, device ID/signer/key-set digest/fingerprint, algorithm set, purpose, nonce, and timestamps.
- [x] Device challenges are nonce-based, limited to five minutes, scoped, and consumed after signature verification through the state-provider contract.
- [x] Device proof uses a separate purpose domain and exact registered-device algorithm set; subject-session proof cannot satisfy it.
- [x] Combined subject-session and device challenge preparation supports licenses requiring both proof purposes.
- [x] Runtime verification can obtain fresh contextual/proof evidence on every entitlement and protected-call operation.
- [x] Subject enrollment challenges are signed by the proposed subject key and verified against the full embedded public-key descriptor set before the issuer binds the key to the subject; see `test/unit/subject-enrollment.test.ts`.
- [x] Subject session challenges are verified against the unique issuer-authenticated subject key binding; activation receipts continue to use the independently configured activation-authority verifier.
- [x] Session proof signatures require every configured signing algorithm component; partial hybrid proofs fail.
- [x] Majik Envelope is not a required default dependency; any decryption-key possession challenge is optional and separately threat-modeled.
- [ ] Private device keys use platform-protected storage when available.
- [x] Hardware/OS fingerprints are documented as supplementary signals, not sole trust anchors.
- [ ] Device replacement and reactivation behavior is documented.
- [ ] Offline verification and trusted-time limitations are explicit.
- [x] Revocation status comes from an independently configured trusted provider and is checked against the exact signed reference, license, issuer, maximum status age, and expiry. Provider authentication remains the host's responsibility.
- [x] `protect()` checks entitlements before invoking the wrapped callback.
- [ ] Verification caching/lease freshness has a defined upper bound.
- [x] Client-side checks are documented as defense in depth, not unpatchable DRM.
- [x] Documentation requires high-value server-side operations to enforce authorization independently.

## Unit tests — Vitest is mandatory

See [the scenario-to-test matrix](test/SCENARIO_MATRIX.md) for the unit, integration/provider-contract, end-to-end, and CLI coverage map. Coverage additions do not count as executed or passing tests.

- [x] Vitest is already configured as the unit-test runner.
- [x] Initial public API facade, validation, limit, error, document, protocol-dispatch, CBOR-port, CLI, and type-contract test files are added.
- [x] Add real-key V1 verifier integration tests for issuer-only finalization, independent issuer trust, recipient acceptance, finalization tampering, and activation gating; maintainer execution was confirmed for the merged SDK implementation; repeat before release.
- [x] Add CLI tests for provider-backed verification, runtime-gated entitlement listing, and missing-verifier fail-closed behavior.
- [x] Execute the full public API success/failure suite and record results for the merged implementation batches; repeat before release.
- [x] Factory test coverage validates draft/document creation, immutable snapshots, codec requirements, and rejection of unvalidated input; maintainer execution was confirmed for the merged SDK implementation; repeat before release.
- [x] JSON round-trip and strict-parser rejection test coverage is added; maintainer execution was confirmed for the merged SDK implementation; repeat before release.
- [x] Deterministic-CBOR round-trip and independent RFC 8949 encoding-vector test coverage is added; maintainer execution was confirmed for the merged SDK implementation; repeat before release.
- [x] JSON/object canonical-byte equivalence and V1 wire round-trip test coverage is added; maintainer execution was confirmed for the merged SDK implementation; repeat before release.
- [x] Canonical payload byte-equivalence tests and independent RFC 8949 vectors are added; published cross-implementation license vectors remain a release task.
- [x] One-subject and multi-subject tests pass after manual validation of the lifecycle batches.
- [x] Add real-key end-to-end issuer → recipient acceptance → issuer collection → finalization → serialized recipient verification/runtime scenario coverage in `test/e2e/lifecycle.test.ts`; maintainer execution was confirmed for the merged SDK implementation; repeat before release.
- [x] Acceptance `none` immediately produces a finalized license; `all` and `threshold` remain pending until their distinct-subject requirements are satisfied; threshold finalization is covered after the required distinct subjects accept.
- [x] Parallel recipient responses from the same pending base merge without losing prior accepted proofs; see `test/unit/recipient-lifecycle-v1.test.ts`.
- [x] Stale/conflicting, duplicated, wrong-subject, wrong-purpose/domain, wrong-license, wrong-payload, and unexpected-signer responses are rejected without mutating the pending/collected document; see `test/unit/issuer-lifecycle-v1.test.ts` and `test/unit/recipient-lifecycle-v1.test.ts`.
- [x] Issuer lifecycle test coverage verifies immediate finalization for acceptance `none`, pending behavior for `all`, and rejection of premature/duplicate collection; maintainer execution was confirmed for the merged SDK implementation; repeat before release.
- [x] Add a dedicated threshold-mode lifecycle integration test with distinct subjects in `test/unit/recipient-lifecycle-v1.test.ts`; maintainer execution was confirmed for the merged SDK implementation; repeat before release.
- [x] Real-key valid issuer-signature verification test coverage is added; maintainer execution was confirmed for the merged SDK implementation; repeat before release.
- [x] Add verifier test coverage for wrong, unknown, revoked, mismatched, not-yet-valid, and expired issuer keys, plus historical verification with a retired key; maintainer execution was confirmed for the merged SDK implementation; repeat before release.
- [x] Real-key test coverage exercises the default Hybrid Standard profile and an issuer-selected non-default signature profile; maintainer execution was confirmed for the merged SDK implementation; repeat before release.
- [x] Adapter test coverage verifies the selected algorithm set and refuses incomplete local key availability; maintainer execution was confirmed for the merged SDK implementation; repeat before release.
- [x] Adapter test coverage rejects unsupported signer/algorithm cases and requires explicit experimental-algorithm opt-in; maintainer execution was confirmed for the merged SDK implementation; repeat before release.
- [x] Adapter test coverage rejects incomplete local key availability without silently reducing the issuer-required algorithm set; maintainer execution was confirmed for the merged SDK implementation; repeat before release.
- [x] `validUntil` tests cover absent expiry, the exact license-expiry boundary, issuer/recipient expiry mismatches, and an expired detached finalization signature; see `test/unit/verifier-v1.test.ts`.
- [x] Issuer/recipient lifecycle tests cover issuer-only finalization, `all`-mode collection, premature finalization, threshold-mode finalization, and independent response merging; maintainer execution was confirmed for the merged SDK implementation; repeat before release.
- [x] Seal tests cover valid seal, missing seal, modified seal hash/timestamp, incorrect `sealedBy`, post-seal append rejection, and separate signature verification; see `test/unit/verifier-v1.test.ts` and `test/unit/crypto-adapters.test.ts`.
- [x] Finalization-attestation tests cover missing attestations (treated as pending), altered detached issuer signatures and mismatched `validUntil`, changed seal timestamp/hash, changed envelope digest, changed payload digest, changed finalization time, and issuer identity/algorithm binding; see `test/unit/verifier-v1.test.ts`.
- [x] Missing, altered, and duplicated issuer signature records fail verification; acceptance role and subject separation remain covered by issuer/recipient lifecycle tests.
- [x] Recipient/verifier/runtime test coverage exercises audience, subject, entitlement, validity, and constraint enforcement; maintainer execution was confirmed for the merged SDK implementation; repeat before release.
- [x] Activation proof positive/negative and replay test coverage is added. Device proof coverage remains open.
- [x] Activation mode none succeeds without a receipt; required mode blocks until a valid receipt is supplied and only becomes usable after a trusted detached receipt verifies.
- [x] Add real-key V1 activation receipt tests for independent authority trust, exact license digest, subject/key binding, issuer scoping, key retirement, expiry, and signature tampering.
- [x] Activation receipt tests cover state-provider consumption, exact-repeat idempotency, replay rejection, activation-ID conflicts, seat-limit failures, and state-provider unavailability.
- [x] Add verifier tests for revocation reference binding, default/overridden status age, future/expired/revoked/unknown status outcomes, and invalid age configuration; execution remains required.
- [x] Add tests for unsupported/supported critical extensions and pre-crypto signature-proof count limits; execution remains required.
- [ ] Shared-database concurrency, revocation, and multi-subject seat-isolation tests remain required for a production provider.
- [x] Runtime tests prove that a cryptographically valid but activation-pending license is not usable and cannot pass `hasEntitlement()`, `assertEntitlement()`, or `protect()`.
- [x] Generated-recipient-key tests cover finalized license output, matching public binding, separate one-time recovery handle, disposal on failure, and exclusion from license serialization; maintainer execution was confirmed for the merged SDK implementation; repeat before release.
- [ ] Secure-delivery tests verify one-time claim/reveal authorization and ensure email, URLs, logs, analytics, CLI output, and serialization never contain provider-defined recovery material.
- [x] Subject key enrollment proof tests cover valid full-algorithm proof, wrong key, partial hybrid signature, malformed nonce, caller-forged provenance, replay/idempotency, multi-subject proof completeness, no-key issuance, and unavailable provider (`test/unit/subject-enrollment.test.ts`).
- [ ] Activation receipt and ongoing session proof tests cover nonce replay, challenge expiry, wrong audience/subject/license, and partial hybrid signatures.
- [x] Tests reject secret-bearing document metadata before model creation/serialization and at the V1 wire-codec boundary; ensure additional secret-shaped fields remain covered as the schema expands.
- [x] Online revocation tests cover exact reference binding, freshness, expiry, revoked/unknown status, missing provider, and provider failure; offline-grace behavior remains open.
- [x] Error tests assert stable code/category/subclass behavior and that preserved causes are not exposed in public context; broader hostile-input message review remains open.

- [x] Run and record `npm run typecheck` for the merged implementation batches.
- [x] Run and record `npm run typecheck:test` for the merged implementation batches.
- [x] Run and record `npm test` for the merged implementation batches.
- [x] Run and record `npm run build` for the merged implementation batches.

Re-run all commands against the release candidate; merged PR history is not a substitute for release validation.
## Adversarial and security-focused testing — release gate

- [x] Mutate the major signed claim groups—license ID, issuer display name, audience, subject ID/identity, metadata, entitlements, constraints, issuance/not-before times, activation/device/subject-proof policies, revocation reference, relationships, and extensions—and require issuer-signature failure; see `test/unit/verifier-v1.test.ts`.
- [x] Replace issuer ID/key ID/signer ID, independently trusted issuer public keys, recipient-bound public keys, and raw issuer/recipient signature components; see `test/unit/verifier-v1.test.ts`.
- [x] Reject subject-ID and subject-public-key binding substitution; activation receipts are also checked against exact subject and key context. See `test/unit/verifier-v1.test.ts` and `test/unit/activation-receipt-verifier-v1.test.ts`.
- [x] Reject missing issuer records and stripped recipient records, as well as raw signature-component corruption; see `test/unit/verifier-v1.test.ts`.
- [x] Reject duplicate issuer/recipient records and unexpected recipient signer identities; see `test/unit/verifier-v1.test.ts`.
- [x] Reject recipient-as-issuer role confusion, duplicate signer counting, unexpected signer records, and post-issuance acceptance-policy/threshold substitution; same-base distinct-recipient threshold behavior is covered in `test/unit/recipient-lifecycle-v1.test.ts` and verifier adversarial cases are in `test/unit/verifier-v1.test.ts`.
- [x] Reject algorithm-set subset verification, mixed issuer/recipient algorithm sets, partial hybrid signatures, and unsupported experimental-algorithm use without explicit opt-in; see `test/unit/crypto-adapters.test.ts`. Independent algorithm implementation review remains external release work.
- [x] Adapter-level real-key tests additionally reject a hybrid issuer or recipient record after one required algorithm component is stripped; see `test/unit/crypto-adapters.test.ts`.
- [x] Reject issuer/recipient `validUntil` mismatches and payload-expiry substitution, enforce exact expiry and not-before/future-issuance boundaries, and reject malformed caller-supplied verification time; see `test/unit/verifier-v1.test.ts`.
- [x] Issuer lifecycle tests reject premature finalization; verifier tests reject stripped acceptance, post-seal mutation, changed `sealedBy`, changed seal fields, and a recomputed seal lacking a matching issuer finalization attestation; see `test/unit/issuer-lifecycle-v1.test.ts` and `test/unit/verifier-v1.test.ts`.
- [x] Reject a real-key signature created under a synthetic foreign protocol domain when verified as an MJKLIC payload; see `test/unit/crypto-adapters.test.ts`. This verifies the domain boundary only, not interoperability with a separate protocol implementation.
- [ ] Validate cross-protocol reuse against a distinct independently implemented protocol.
- [x] Verify MJKLIC V1 issuer payload, recipient acceptance, finalization-attestation, and activation-receipt signatures cannot be reused across purpose domains; see `test/unit/crypto-adapters.test.ts` (manual execution required).
- [x] Protocol-dispatch tests reject unsupported schema/container versions and verify there is no older-version fallback; maintainer execution was confirmed for the merged SDK implementation; repeat before release.
- [x] Document/serialization tests reject secret-bearing properties in payload, extension, metadata, and proof data; the dedicated provisioning result remains separately typed and excluded from license serialization. Local execution remains required.
- [x] SDK-level provisioning tests verify one-time recovery-material reveal/disposal and keep provider-defined secrets out of the license model, JSON serialization, generic handle serialization, and generic API results; see `test/unit/issuer-recipient.test.ts` and `test/unit/document-serialization.test.ts`.
- [ ] Publisher-host tests must still verify that real email/reveal-page, URL, CLI, log, analytics, crash-report, and support integrations never expose provider-defined recovery material.
- [x] Real-key activation tests cover independent authority trust, required-policy gating, tampered receipt signatures, challenge consumption, replay rejection, and seat exhaustion; maintainer execution was confirmed for the merged SDK implementation; repeat before release.
- [x] Activation receipt verification rejects license ID, issuer ID, subject ID, finalized digest, recipient fingerprint, and key-binding context mix-ups; see `test/unit/activation-receipt-verifier-v1.test.ts`.
- [ ] Publisher account authentication and durable shared subject-enrollment state, production activation-time first-key enrollment endpoint/state, and production device-key challenge providers remain host/platform work. The SDK implements the first-key activation proof and verifier contract, pre-issuance subject-key enrollment, subject-session proof, and device-session proof verification.
- [x] Strict JSON tests cover malformed/trailing input, duplicate keys at nested depths, invalid Unicode/surrogates, and unsafe numeric values; maintainer execution was confirmed for the merged SDK implementation; repeat before release.
- [x] Deterministic-CBOR tests cover duplicate map keys, invalid/unsupported values, canonical ordering, and strict preflight rejection paths; malformed-container boundary vectors are tracked in `test/unit/cbor-container.test.ts` and UNIT-04, with local execution required.
- [x] Phase 6 parser hardening includes deterministic JSON/CBOR mutation samples and exact resource-ceiling tests; maintainer execution was confirmed for the merged SDK implementation; repeat before release.
- [x] Limit/validator tests cover byte, collection, string, nesting, and total signature-record ceilings; `test/unit/phase6-parser-hardening.test.ts` additionally exercises exact JSON/CBOR byte, string, depth, and node boundaries.
- [x] Payload-validator tests cover sparse/invalid arrays, inherited and accessor properties, non-enumerable fields, and unexpected object prototypes; maintainer execution was confirmed for the merged SDK implementation; repeat before release.
- [x] Activation challenge replay, exact-repeat idempotency, changed activation replay, and seat exhaustion are covered with test providers; see `test/unit/activation-receipt-verifier-v1.test.ts` and `test/unit/verifier-activation.integration.test.ts`.
- [x] A multi-subject finalized license verifies that each subject's activation receipt is isolated to its own subject and cannot activate another subject; see `test/unit/verifier-activation.integration.test.ts`.
- [x] SDK device proof tests cover real-key success, wrong signer, partial hybrid proof, malformed nonce, signed fingerprint allowlist, challenge ceiling, exact-proof idempotency, changed-proof replay, and combined subject/device proofs; maintainer execution remains required.
- [x] Test exact expiry, not-before, future issuance, and malformed verification time in `test/unit/verifier-v1.test.ts`; stale/future revocation evidence is covered in the same verifier suite.
- [ ] Clock rollback and stale offline leases require a trusted host time/lease policy that is not implemented by the SDK; remain a release/integration gate.
- [x] Verifier tests cover revoked/unknown/stale/expired/mismatched revocation results, missing providers, provider exceptions, and invalid freshness configuration; maintainer execution was confirmed for the merged SDK implementation; repeat before release.
- [x] Verify that self-asserted subject device metadata or `deviceKeyFingerprint` alone cannot satisfy a registered-device policy; see `test/unit/verifier-v1.test.ts`.
- [ ] Production device registry enrollment, multi-process challenge replay/atomicity, device replacement/re-registration, platform secure storage, and attestation verification remain host/platform release gates.
- [x] Container tests reject malformed, truncated, concatenated, and ambiguous `.mjklic` CBOR inputs; see `test/unit/cbor-container.test.ts` and `test/unit/phase6-parser-hardening.test.ts`.
- [x] Add a deterministic seeded parser mutation/property regression corpus plus shared JSON/CBOR value round trips; see `test/unit/phase6-parser-hardening.test.ts`. This is not a substitute for a sustained coverage-guided fuzz campaign.
- [ ] Run a sustained coverage-guided fuzz campaign against parsers and canonicalization before stable release.
- [x] Cross-check a deterministic seeded shared-value corpus through strict JSON and deterministic CBOR; existing CBOR tests also include RFC 8949 reference examples.
- [x] Publish versioned V1 deterministic-CBOR and purpose-domain byte vectors in `test/vectors/phase6-v1-conformance-vectors.json`, executed by `test/unit/phase6-conformance-vectors.test.ts`.
- [ ] Run those vectors against an independent MJKLIC implementation; no second implementation is currently available in this repository.
- [x] Record the repository-level Phase 6 security review, evidence matrix, host-owned boundaries, and remaining release gates in `docs/PHASE_6_SECURITY_REVIEW.md`; residual risks are also reflected in `docs/THREAT_MODEL.md`.

## Documentation and release

- [ ] `MJKLIC_SPEC.md` matches the implementation and includes conformance vectors.
- [x] `docs/ISSUANCE_LIFECYCLE.md` documents the publisher/recipient round trip, lifecycle states, and intended API usage.
- [x] `docs/ACTIVATION_AND_KEY_PROVISIONING.md` documents activation modes, receipt verification/state boundaries, provisioning modes, publisher custody, provider-defined recovery-material separation, and delivery requirements.
- [x] API reference documents async behavior, trust inputs, error handling, dependency ports, verification policies, and resource limits.
- [x] Security documentation records threat assumptions, trust boundaries, mitigations, and residual limitations; Phase 6 repository review and release gates are recorded in `docs/PHASE_6_SECURITY_REVIEW.md`.
- [ ] Independent cryptographic review and production publisher-host security tests remain required before stable release.
- [x] CLI/API examples resolve local issuer key handles and independent trust providers; they do not embed issuer private keys in client applications.
- [x] Package exports use an explicit allowlist for the root API, CLI, protocol, V1 protocol, and CBOR entrypoints.
- [ ] Runtime and dependency support matrix is documented.
- [ ] Release and key-rotation procedures are documented.
- [x] Add an explicit GitHub Actions CI workflow for source/test typechecking, unit, CLI, end-to-end, full-suite, and build validation; the first workflow run must still be reviewed for actual results.

## Developer API — license creation profiles

- [x] Add validated single-user draft creation with exactly one subject.
- [x] Add validated multi-user draft creation with at least two unique subjects.
- [x] Add perpetual draft creation that rejects an `expiresAt` value and preserves all other explicit signed claims.
- [x] Expose matching one-call issue helpers through an optional, explicitly injected issuer facade.
- [x] Keep issuer signing and pending/finalized acceptance lifecycle in the existing issuer service.
- [ ] Run the maintainer validation commands and refresh/commit the compiler-backed type-safety audit if its generated report changes.

