# Superseded: Majik Key recovery-profile design proposal

> **Status: Superseded by PR #52.** This file is retained as a historical record only. None of its proposed recovery-profile identifiers, BIP-39 descriptors, entropy/language fields, or SDK-level profile requirements are normative MajikLicense contracts.

The final architecture keeps `@majikah/majik-key` as a direct MajikLicense dependency for the first-party adapters, but leaves account creation, recovery, unlocking, local passphrases, storage, and derivation policy inside Majik Key and the host application.

MajikLicense does not register, select, validate, or certify a key-library recovery profile. When an application chooses issuer-generated recipient-key provisioning, it supplies a `RecipientKeyProvisioningProvider`. The SDK passes only the license ID, authenticated subject ID, and exact required signing algorithms, and receives the public-key binding, a signing capability bound to the same generated key handle, and an opaque one-time recovery-material handle.

The SDK handle exposes only the matching `keyFingerprint`, `takeRecoveryMaterial()`, and `dispose()`. The host/provider owns the secret's format and any metadata needed to recover it using the matching key-management library. The SDK enforces one-time access, disposal, fingerprint consistency, and exclusion from license serialization without interpreting the recovery material.

For the current contract, see [API surface](../../API_SURFACE.md), [activation and key provisioning](../../ACTIVATION_AND_KEY_PROVISIONING.md), and [cryptographic adapters](../../CRYPTO_ADAPTERS.md).
