# Majik Key recovery profile and secure key-generation implementation plan

> **For implementation:** follow the approved design in [the recovery-profile specification](../specs/2026-12-23-majik-key-recovery-profile-design.md). This plan is intentionally separate from the design PR. Keep the implementation PR in draft until the maintainer runs the repository's local validation.

## Scope

Implement the generated-recipient-key recovery contract without reimplementing Majik Key cryptography and without changing the MJKLIC signed payload, signature receipt, or activation-receipt wire formats.

The public API change is limited to the dedicated sensitive provisioning path. The ordinary `MajikKeyProvider`, signing APIs, license codecs, metadata, and generic results must remain free of recovery secrets.

## Status after PR #50 (2026-12-23)

- Phase A items 1–3 and 5 are implemented and merged in PR #50.
- PR #50 accepts an opaque provider-declared profile ID and validates descriptor shape, supported entropy/word-count pairs, and requested-versus-returned metadata equality. It does **not** register, resolve, or certify profile semantics.
- The inspected public `@majikah/majik-key` main/package baseline is version 1.4.0 and does not export a recovery-profile registry/descriptor contract. The proposed `urn:majikah:majik-key:recovery:1` therefore remains a design proposal, not a registered upstream identifier.
- **Next code PR:** implement/register the canonical profile in the Majik Key repository and add its compatibility/recovery vectors. After that upstream API is available, return here for the MajikLicense named binding, concrete provider adapter, and end-to-end recovery tests.
- Authenticated delivery, durable secret custody, account authentication, and production telemetry/log controls remain host/application responsibilities even after the SDK provider exists.


## Phase A — Public profile types and validation

1. [x] Add an opaque recovery-profile request type and a non-secret descriptor containing profile ID, mnemonic language, entropy bits, and word count (PR #50).
2. [x] Extend the one-time recovery handle with the descriptor while preserving the one-time `takeMnemonic()` / `dispose()` semantics (PR #50).
3. [x] Validate canonical non-empty identifiers/language, 128/256-bit entropy, corresponding 12/24-word count, and any caller-requested versus provider-returned parameter equality (PR #50).
4. [ ] Once Majik Key registers/exports the canonical profile ID and descriptor, add the named constant/type that binds the SDK contract to that upstream declaration. Do not treat the proposed ID as registered before then.
5. [x] Keep profile metadata outside `LicensePayloadV1`, `LicenseMetadata`, extensions, receipts, and all license serialization.

## Phase B — Provisioning-provider contract

1. Keep `RecipientKeyProvisioningProvider` separate from `MajikKeyProvider`.
2. Keep the exact issuer-selected `requiredAlgorithms` in the request; resolve them through the installed signature and Majik Key registries.
3. Fail closed for unsupported, reserved, unavailable, or explicitly disallowed experimental algorithms. Do not reduce the required set.
4. Validate that the output public binding contains the exact required signing descriptors, uses canonical key encodings/order, and shares the same fingerprint as the one-time recovery handle.
5. Require the signing provider to use the same freshly generated key handle whose public binding is returned.

## Phase C — Majik Key integration

1. [ ] Confirm/register the canonical recovery-profile identifier and descriptor in Majik Key. Its current public API has not yet exported the profile contract; do not claim production conformance from MajikLicense-only metadata validation.
2. Add a concrete/reference provider example that calls Majik Key's supported mnemonic generation, validation, and account creation APIs; do not duplicate its BIP-39 or per-key derivation logic.
3. Use the selected local-at-rest passphrase only for encrypting the generated account; never return or persist it through MajikLicense.
4. Capture the BIP-39 language, entropy size, profile ID, account fingerprint, and exact required public signing descriptors.
5. Keep the live account handle scoped to enrollment proof creation. Lock it and release secret buffers as early as the supported Majik Key lifecycle permits.
6. Keep mnemonic material in the one-time recovery handle only; do not build generic JSON, debugging, or logging paths around it.

## Phase D — Recovery and lifecycle tests

1. [ ] Add deterministic recovery round trips for 12-word and 24-word BIP-39 profiles after the upstream profile registry/API is available. PR #50 adds descriptor-validation tests only.
2. Re-create the account under a different local-at-rest passphrase and prove the fingerprint and all required public descriptors remain byte-for-byte identical.
3. Verify that the exact binding is the one included in the finalized issuer-signed license and that the issuer proof used the same generated handle.
4. Test wrong language, wrong phrase, unknown profile, invalid profile parameters, missing algorithm, partial algorithm set, and mismatched fingerprint.
5. Test one-time reveal, double reveal, disposal before reveal, reveal after disposal, and disposal/cleanup on each failure path.
6. Prove that generic JSON, license JSON, CBOR, metadata, logs emitted by SDK code, and error messages do not disclose the phrase or passphrase.

## Phase E — Documentation and release boundary

1. Update `docs/ACTIVATION_AND_KEY_PROVISIONING.md`, `docs/API_SURFACE.md`, and README examples to distinguish profile metadata from the secret phrase and local vault passphrase.
2. State that delivery, authentication, database custody, email notification, cache controls, and telemetry scrubbing are host responsibilities.
3. Update the roadmap only after the implementation is merged; do not mark production secure delivery as shipped merely because the provider contract exists.

## Manual validation gate

The maintainer should run:

~~~bash
npm run typecheck
npm run typecheck:test
npm run audit:types -- --write
npm run audit:types:check
npm test
npm run build
~~~

The type-audit report must be reviewed and committed if the write command changes it. No CI workflows or GitHub Actions are part of this plan. The implementation PR remains draft until the maintainer reports the local results.
