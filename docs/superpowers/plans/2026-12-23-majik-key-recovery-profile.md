# Superseded: Majik Key recovery-profile implementation plan

> **Status: Superseded by PR #52.** This file is retained as a historical record only. It is not an active implementation plan or a normative MajikLicense contract.

MajikLicense deliberately does not own a recovery-profile identifier, mnemonic format, language, entropy size, word count, or key-derivation policy. The SDK-level request/descriptor fields introduced by PR #50 are removed because they duplicated policy owned by the selected key-management library and the host application.

The current boundary is:

- `@majikah/majik-key` remains a direct MajikLicense dependency for the first-party key/signature adapters.
- Application developers call Majik Key directly when they need account creation, unlocking, storage, or recovery.
- The host supplies `RecipientKeyProvisioningProvider` when using issuer-generated recipient-key issuance.
- MajikLicense passes only the license ID, authenticated subject ID, and exact required signing algorithms to that provider.
- The provider returns the public-key binding, same-handle enrollment signing capability, and a one-time recovery-material handle exposing `keyFingerprint`, `takeRecoveryMaterial()`, and `dispose()`.
- The SDK treats recovery material as opaque, validates the fingerprint relationship, enforces one-time reveal/disposal, and never serializes it with the license.
- Recovery metadata, delivery, authentication, and custody remain host/provider responsibilities.

The historical profile proposal and BIP-39-specific implementation steps were intentionally retired. For the current API and security boundaries, see [API surface](../../API_SURFACE.md), [activation and key provisioning](../../ACTIVATION_AND_KEY_PROVISIONING.md), and [cryptographic adapters](../../CRYPTO_ADAPTERS.md).
