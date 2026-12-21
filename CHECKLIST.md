# MajikLicense Development and Security Checklist

Use this checklist to track work across the design, implementation, hardening, and release phases. Checked items record reviewed baseline decisions; unchecked items remain open or are gated by a later roadmap phase.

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
- [ ] Define supported runtimes and compatibility targets (Phase 1 dependency/runtime audit).
- [x] Record unresolved design decisions and their downstream phase gates.
- [x] Document the contributor workflow.
- [x] Confirm that no CI workflow is introduced in Phase 0.

See [Phase 0 design decisions](docs/PHASE_0_DECISIONS.md) for the reviewed baseline and deferred decisions.

## Phase 1 — Domain model and API contracts

- [ ] Issuer model and issuer key identifiers are explicit.
- [ ] Audience/product identifier is distinct from issuer identity.
- [ ] Single-subject licenses are supported.
- [ ] Multi-subject licenses are supported with deterministic ordering and uniqueness rules.
- [ ] Common and subject-scoped entitlements have unambiguous merge semantics.
- [ ] Entitlements and constraints are generic and provider-neutral.
- [ ] Recipient acceptance policy supports `none`, `all`, and threshold semantics or an explicitly approved alternative.
- [ ] `MajikLicense` is an immutable validated model.
- [ ] `MajikLicenseFactory` has one clear construction/parsing responsibility.
- [ ] Issuer, recipient, verifier, and app integration APIs have separate responsibilities.
- [ ] `MajikLicenseRecipient.accept()` verifies issuer authorization and signs a purpose-specific acceptance statement.
- [ ] `MajikLicenseIssuer.collectAcceptance()` verifies and merges one new acceptance proof without trusting/replacing its current pending state.
- [ ] `MajikLicenseIssuer.finalize()` independently revalidates all proofs and acceptance requirements before sealing.
- [ ] Async cryptographic operations have accurately typed Promise-based APIs.
- [ ] Detailed, boolean, and throwing verification behaviors are documented.
- [ ] `protect()` semantics and bypass limitations are documented.

## Cryptography and trust

- [ ] All security-relevant claims are inside the canonical signed payload or authenticated evidence.
- [ ] Issuer signature is mandatory for issued licenses.
- [ ] Trusted issuer keys are resolved independently of the license file.
- [ ] Embedded public keys cannot self-establish trust.
- [ ] Subject/account key binding is authenticated through issuer enrollment and proof of possession of the corresponding private signing key.
- [ ] Subject proof challenges bind protocol, purpose, subject/account, audience, key fingerprint/key IDs, expiry, and a fresh nonce.
- [ ] Online proof challenges are single-use and tracked by the verifier; expired, replayed, or context-mismatched proofs fail.
- [ ] Activation/session proof-of-possession policy is separate from recipient acceptance policy.
- [ ] Recipient signatures are counted by subject identity and role, not raw signature count.
- [ ] Each acceptance-enabled subject has one issuer-authenticated acceptance key binding; selected fingerprints are unique across subjects.
- [ ] Recipient acceptance signs a separate `MJKLIC:RECIPIENT-ACCEPTANCE:V1` statement bound to license ID, payload digest, issuer, audience, subject, and exact algorithm set.
- [ ] The acceptance statement's `acceptedAt` matches the signature record timestamp and all required records obey payload `expiresAt` / `validUntil` consistency.
- [ ] Signatures use explicit license-specific domain separation.
- [ ] Required algorithms are enforced; no silent downgrade/fallback is permitted.
- [ ] Default issuer signature profile is Majik Signature Hybrid Standard (Ed25519 + ML-DSA-87).
- [ ] Issuers can select any supported, registered signature-purpose algorithm set; the supported set is discovered dynamically from Majik Signature, not duplicated in MajikLicense.
- [ ] Experimental algorithms require explicit issuer opt-in.
- [ ] Majik Signature V2 envelope policy uses `algorithms.mode: "issuer"`; the issuer's first signature fixes the exact required algorithm set for every later signer.
- [ ] Every MJKLIC V1 envelope has an explicit signer allowlist: issuer only for acceptance `none`, or issuer plus exact eligible subject key descriptors for acceptance-enabled licenses.
- [ ] Every selected algorithm component is required (AND semantics); no subset, OR, fallback, or silent downgrade can satisfy the policy.
- [ ] Issuer and recipient Majik Keys are checked for every required keypair before signing; missing keypairs fail without reducing the set.
- [ ] MJKLIC `validity.expiresAt` is mapped exactly to signed Majik Signature `validUntil` on every required signature; if unset, `validUntil` is omitted and no signature expiry is applied.
- [ ] Payload expiry and every signature record's `validUntil` must match; mismatch fails closed.
- [ ] Every finalized license has a valid Majik Signature V2 envelope seal applied by the issuer after required acceptance is complete.
- [ ] Every finalized license has a separate issuer-signed finalization attestation over the exact sealed-envelope digest and license context.
- [ ] The finalization attestation uses a dedicated MJKLIC domain, the exact issuer-required algorithm set, and the same `validUntil` as the license signature.
- [ ] The verifier checks seal presence/integrity, verifies the finalization attestation against trusted issuer keys, matches payload/envelope/seal digests, and then independently verifies issuer/recipient signatures, policy, and payload.
- [ ] `sealedBy` matches the independently trusted issuer signer; seal metadata alone is not accepted as identity proof.
- [ ] Sealed envelopes reject further signature appends; amendments are new license IDs, not in-place edits.
- [ ] Documentation states that the V2 seal is a hash-based integrity commitment, not physical write protection or a new digital signature.
- [ ] Majik Signature is used through a narrow adapter; cryptographic primitives are not duplicated.
- [ ] Majik Key is used through a narrow identity/key adapter; private key material never enters a license file.
- [ ] `.mjklic` files contain no issuer or subject private keys, KEM/key-agreement secret keys, seeds, mnemonics, recovery phrases, passphrases, unlocked account exports, symmetric keys, or derived secrets.
- [ ] Public-key descriptors embedded in a license are covered by the issuer signature; embedding a public key alone never establishes subject or issuer trust.
- [ ] Majik Key private material is accessed through local key handles/providers and is never exported just to sign a challenge.
- [ ] Issuer key rotation, delegation, compromise, and revocation are specified.
- [ ] Hybrid/post-quantum profile and dependency versions are recorded in test vectors and documentation.

## JSON, CBOR, and `.mjklic` serialization

- [ ] JSON parser rejects duplicate keys and malformed types.
- [ ] JSON live-object inputs reject dangerous inherited/accessor-backed structures.
- [ ] CBOR parser rejects duplicate map keys, unsupported encodings, and trailing data.
- [ ] CBOR encoding is deterministic for the signed payload.
- [ ] JSON and CBOR map to identical normalized payloads and canonical signed bytes.
- [ ] Byte-string encodings in JSON are canonical and strictly validated.
- [ ] MJKLIC protocol, payload schema, container, and Majik Signature envelope/profile versions are independent and explicit.
- [ ] Unknown critical fields/extensions fail closed.
- [ ] Unknown optional extensions follow a documented preservation/canonicalization rule.
- [ ] `.mjklic` framing and magic/version rules are documented and tested.
- [ ] Parsing never implies authenticity or active-license status.

## Bounded input and graceful errors

- [ ] Total input byte limit is enforced before parsing.
- [ ] Payload byte limit is enforced.
- [ ] Subject count limit is enforced.
- [ ] Signature/proof count limit is enforced.
- [ ] Entitlement/constraint collection limits are enforced.
- [ ] String and extension size limits are enforced.
- [ ] Nesting/depth limits are enforced.
- [ ] Duplicate IDs, duplicate subjects, and duplicate signer proofs are rejected.
- [ ] Date/time formats and validity intervals are strictly checked.
- [ ] Typed errors have stable codes and categories.
- [ ] Error messages do not expose keys, recovery phrases, raw sensitive subject data, or unbounded hostile input.
- [ ] Expected invalidity is distinguishable from unexpected programming/runtime errors.

## Device, account, and runtime enforcement

- [ ] Device binding uses a device public key and proof of possession where required.
- [ ] Device challenges are nonce-based, scoped, and replay-resistant.
- [ ] Subject enrollment challenges are signed by the claimed user key before the issuer binds the public key to the subject.
- [ ] Activation/session challenges are verified against the issuer-authenticated public key set in the license.
- [ ] Hybrid proof policies require every configured signing algorithm component; partial proofs fail.
- [ ] Majik Envelope is not a required default dependency; any decryption-key possession challenge is optional and separately threat-modeled.
- [ ] Private device keys use platform-protected storage when available.
- [ ] Hardware/OS fingerprints are supplementary signals, not sole trust anchors.
- [ ] Device replacement and reactivation behavior is documented.
- [ ] Offline verification and trusted-time limitations are explicit.
- [ ] Revocation evidence is authenticated and freshness-bounded.
- [ ] `protect()` checks entitlements at documented action boundaries.
- [ ] Verification caching/lease freshness has a defined upper bound.
- [ ] Client-side checks are not represented as unpatchable DRM.
- [ ] High-value server-side operations enforce authorization independently.

## Unit tests — Vitest is mandatory

- [ ] Vitest is configured as the unit-test runner when implementation begins.
- [ ] Every public API has success and failure tests.
- [ ] Factory creation validates all invariants.
- [ ] JSON round-trip tests pass.
- [ ] CBOR round-trip tests pass.
- [ ] JSON-to-CBOR and CBOR-to-JSON equivalence tests pass.
- [ ] Canonical payload vectors are stable and reproducible.
- [ ] One-subject and multi-subject tests pass.
- [ ] End-to-end issuer → recipient → issuer collection → finalization → recipient verification lifecycle tests pass.
- [ ] Acceptance `none` immediately produces a finalized license; `all` and `threshold` remain pending until their distinct-subject requirements are satisfied.
- [ ] Parallel recipient responses from the same pending base merge without losing prior accepted proofs.
- [ ] Stale, duplicated, conflicting, wrong-subject, wrong-purpose, wrong-payload, and unexpected signer responses are rejected.
- [ ] Recipient acceptance `none`, `all`, and threshold tests pass.
- [ ] Valid issuer signature tests pass.
- [ ] Wrong/unknown/expired issuer key tests fail as expected.
- [ ] Default Hybrid Standard signing and custom multi-algorithm combinations pass.
- [ ] Each selected algorithm is verified; one invalid or missing component makes the signature invalid.
- [ ] Unsupported/non-signature algorithm IDs and unapproved experimental algorithms are rejected.
- [ ] Signers missing one of the issuer-required Majik Key keypairs fail without silent fallback.
- [ ] `validUntil` tests cover absent expiry, future expiry, expiry boundary, expired signature, and payload/signature mismatch.
- [ ] Finalization tests cover immediate seal/attestation for acceptance `none`, pending unsealed state for `all`/`threshold`, and rejection before acceptance policy is satisfied.
- [ ] Seal tests cover valid seal, missing seal, modified envelope, incorrect `sealedBy`, post-seal append rejection, and separate signature verification.
- [ ] Finalization-attestation tests cover missing/invalid issuer signature, changed seal timestamp/hash, changed envelope digest, changed payload digest, changed finalization time, and expired attestation.
- [ ] Missing, altered, duplicated, or role-mismatched signatures fail.
- [ ] Audience, subject, entitlement, validity, and constraint tests pass.
- [ ] Device proof and activation tests cover valid and invalid cases.
- [ ] Subject key enrollment proof tests cover valid, wrong-key, mismatched-fingerprint, and missing-key cases.
- [ ] Subject activation/session proof tests cover nonce replay, challenge expiry, wrong audience/subject/license, and partial hybrid signatures.
- [ ] Tests confirm no private/secret key material is emitted by toJSON(), stringifyJSON(), toCBOR(), or toBytes().
- [ ] Revocation and offline-grace behavior tests pass.
- [ ] Error codes and safe error context are asserted.

## Adversarial and security-focused testing — release gate

- [ ] Flip each security-relevant payload field and confirm signature failure.
- [ ] Replace issuer ID, issuer key ID, public key, or signature.
- [ ] Substitute one subject for another or alter subject-key binding.
- [ ] Strip issuer or recipient signatures.
- [ ] Add duplicate or unexpected signer records.
- [ ] Attempt signer-role confusion and threshold-count manipulation.
- [ ] Attempt algorithm downgrade, algorithm-set subset substitution, unsupported-algorithm fallback, mixed signer algorithm sets, and partial hybrid signatures.
- [ ] Attempt to bypass expiry by removing/changing `validUntil`, mismatching it with payload `expiresAt`, changing the verifier clock, or reusing an expired signature.
- [ ] Attempt finalization before recipient acceptance, removing an acceptance proof, modifying an envelope after seal, changing `sealedBy`, and recomputing the unkeyed seal over an altered envelope; ensure the issuer-signed finalization attestation and signed acceptance policy reject unauthorized changes.
- [ ] Attempt cross-protocol/cross-purpose signature reuse.
- [ ] Attempt old-version fallback after current-version parse/verification failure.
- [ ] Attempt to inject private keys, secret keys, seeds, mnemonics, recovery phrases, passphrases, or derived secrets through payloads, extensions, and proof objects.
- [ ] Attempt subject public-key substitution, cross-subject proof reuse, partial hybrid proof, challenge replay, expiry bypass, and purpose/audience/license context substitution.
- [ ] Feed malformed JSON, duplicate keys, invalid Unicode, and extreme numeric values.
- [ ] Feed malformed CBOR, duplicate map keys, indefinite lengths where disallowed, and trailing bytes.
- [ ] Test byte, count, string, nesting, and signature limits at boundary and boundary + 1.
- [ ] Test sparse arrays, inherited properties, accessors, and unexpected object prototypes.
- [ ] Test replayed activation/device challenges and stale responses.
- [ ] Test clock rollback, expired/not-yet-valid documents, and stale offline leases.
- [ ] Test revoked licenses and stale/unavailable revocation services.
- [ ] Test device metadata spoofing and device-key substitution.
- [ ] Test corrupted, truncated, concatenated, and ambiguous `.mjklic` containers.
- [ ] Run fuzz/property-based tests against parsers and canonicalization.
- [ ] Run differential tests against published test vectors and, where possible, another implementation.
- [ ] Review all remaining findings and explicitly document residual risks.

## Documentation and release

- [ ] `MJKLIC_SPEC.md` matches the implementation and includes conformance vectors.
- [ ] `docs/ISSUANCE_LIFECYCLE.md` documents the complete publisher/recipient round trip, lifecycle states, and intended API usage.
- [ ] API reference documents async behavior, trust inputs, errors, and limits.
- [ ] Security documentation describes threat assumptions and residual limitations.
- [ ] Examples do not embed issuer private keys in client applications.
- [ ] Package exports expose only intended public APIs.
- [ ] Runtime and dependency support matrix is documented.
- [ ] Release and key-rotation procedures are documented.
- [ ] CI workflows are designed and reviewed in a separate, explicit change; no CI workflow is part of the initial design PR.
