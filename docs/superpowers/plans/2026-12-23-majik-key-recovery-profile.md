# Majik Key recovery profile and secure key-generation implementation plan

> **For implementation:** follow the approved design in [the recovery-profile specification](../specs/2026-12-23-majik-key-recovery-profile-design.md). This plan is intentionally separate from the design PR. Keep the implementation PR in draft until the maintainer runs the repository's local validation.

## Scope

Implement the generated-recipient-key recovery contract without reimplementing Majik Key cryptography and without changing the MJKLIC signed payload, signature receipt, or activation-receipt wire formats.

The public API change is limited to the dedicated sensitive provisioning path. The ordinary `MajikKeyProvider`, signing APIs, license codecs, metadata, and generic results must remain free of recovery secrets.

## Phase A — Public profile types and validation

1. Add the literal `MAJIK_KEY_RECOVERY_PROFILE_V1_ID` value for `urn:majikah:majik-key:recovery:1`.
2. Add typed recovery-profile request/descriptor fields for language and entropy.
3. Extend the one-time recovery handle with non-secret language, entropy, and word-count metadata while preserving the one-time `takeMnemonic()` / `dispose()` semantics.
4. Validate the fixed profile identifier, supported language, 128/256-bit entropy, and corresponding 12/24-word count at the provider boundary.
5. Keep profile metadata outside `LicensePayloadV1`, `LicenseMetadata`, extensions, receipts, and all license serialization.

## Phase B — Provisioning-provider contract

1. Keep `RecipientKeyProvisioningProvider` separate from `MajikKeyProvider`.
2. Keep the exact issuer-selected `requiredAlgorithms` in the request; resolve them through the installed signature and Majik Key registries.
3. Fail closed for unsupported, reserved, unavailable, or explicitly disallowed experimental algorithms. Do not reduce the required set.
4. Validate that the output public binding contains the exact required signing descriptors, uses canonical key encodings/order, and shares the same fingerprint as the one-time recovery handle.
5. Require the signing provider to use the same freshly generated key handle whose public binding is returned.

## Phase C — Majik Key integration

1. Confirm the canonical recovery-profile identifier and descriptor with the Majik Key API/repository. If the profile is not yet exported and documented there, add or coordinate the required Majik Key design/implementation PR before claiming production support in MajikLicense.
2. Add a concrete/reference provider example that calls Majik Key's supported mnemonic generation, validation, and account creation APIs; do not duplicate its BIP-39 or per-key derivation logic.
3. Use the selected local-at-rest passphrase only for encrypting the generated account; never return or persist it through MajikLicense.
4. Capture the BIP-39 language, entropy size, profile ID, account fingerprint, and exact required public signing descriptors.
5. Keep the live account handle scoped to enrollment proof creation. Lock it and release secret buffers as early as the supported Majik Key lifecycle permits.
6. Keep mnemonic material in the one-time recovery handle only; do not build generic JSON, debugging, or logging paths around it.

## Phase D — Recovery and lifecycle tests

1. Add deterministic recovery round trips for 12-word and 24-word BIP-39 profiles.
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
