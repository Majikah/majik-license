# Majik Key recovery profile and secure recipient key generation

**Status:** Proposed V1 design for review. This is a design-only artifact; it does not change the MajikLicense source API, MJKLIC payload, receipt format, or Majik Key implementation.

## 1. Purpose

MajikLicense already exposes an explicit publisher-custodial issuance capability through `issueWithGeneratedRecipientKey()`. The operation accepts a dedicated `RecipientKeyProvisioningProvider` and returns a one-time `OneTimeRecipientProvisioningMaterial` handle with a `recoveryProfileId`.

The remaining gap is not the high-level issuance sequence. It is the interoperable meaning of that profile identifier and the exact contract a provider must satisfy when generating a key that the recipient can later reproduce from its recovery phrase.

This design defines:

- one stable V1 recovery-profile identifier and the semantics it names;
- the relationship between BIP-39 input, Majik Key's per-key derivation registry, and local-at-rest encryption;
- a provider request/output contract for exact, algorithm-complete recipient-key generation;
- non-secret recovery metadata that must accompany the one-time phrase;
- one-time disclosure, cleanup, authenticated delivery, and recovery checks;
- compatibility rules for future Majik Key and MajikLicense versions.

The design deliberately delegates cryptographic key generation and key derivation to Majik Key. MajikLicense must not reimplement BIP-39, HKDF, Ed25519, ML-DSA, X25519, or any other key-generation primitive.

## 2. Existing Majik Key behavior this design preserves

The Majik Key repository currently provides the recovery and derivation mechanisms that the contract must identify rather than duplicate:

- `MajikKey.generateMnemonic()` creates a BIP-39 mnemonic. The current default is 128 bits of entropy (12 words); 256 bits (24 words) is also supported. The library supports language-specific wordlists, with English as the current default.
- `MajikKey.create(mnemonic, passphrase, label, options)` validates the mnemonic and derives the account's keys. Its passphrase protects account secrets at rest; it is not an additional BIP-39 mnemonic passphrase and is not part of the recovered account identity.
- The core account registry includes `classic:x25519`, `classic:ed25519`, `pq:ml-kem-768`, and `pq:ml-dsa-87`. Additional keys are selected through the registry. A key's namespaced ID and per-key derivation metadata determine how that key is reproduced.
- The registry already contains multiple frozen derivation families, including legacy recipes, `hkdf-sha512-v1`, BIP-32 paths, and derived views. The HKDF V1 recipe uses a fixed salt label and an algorithm-specific info string. These recipes are not interchangeable.
- Majik Key stores account-encryption KDF versioning separately from per-key derivation metadata. Its mnemonic-verification backup also has its own backup KDF and salt-version fields. These versions solve different problems and MUST NOT be conflated.
- The account fingerprint is a stable identity anchor derived from the account's X25519 public key. The licensing public `SubjectKeyBinding` is a separate descriptor set containing the signing algorithms required by the license.

Normative derivation constants and compatibility vectors remain owned by the [Majik Key repository](https://github.com/Majikah/majik-key), especially its key registry, derivation recipes, and recovery tests. MajikLicense references these semantics; it does not copy their implementation.

## 3. V1 recovery-profile identifier

This design proposes the following V1 recovery profile identifier for review:

~~~text
urn:majikah:majik-key:recovery:1
~~~

This identifier is an immutable semantic version, not a package version, a mnemonic, an account fingerprint, a license ID, an encryption KDF version, or a single key algorithm.

**Ownership boundary:** Majik Key is the authoritative owner of recovery-profile registration, support declarations, BIP-39 handling, and key-derivation semantics. The identifier proposed here MUST be registered and exported by a conforming Majik Key release (or its explicitly designated recovery-profile module) before the MajikLicense provider implementation claims production support. MajikLicense may define the transport-facing TypeScript descriptor and validate that it matches the provider's declared profile, but MUST NOT independently reimplement or silently certify Majik Key derivation. If the Majik Key maintainers choose a different canonical identifier or descriptor API, this design and the implementation plan must be reconciled before implementation; the identifier must not be treated as already published merely because it appears in the MajikLicense documentation.

For V1, the identifier means:

1. The recovery secret is a valid BIP-39 mnemonic with a supported Majik Key wordlist language and either 128-bit or 256-bit source entropy (12 or 24 words).
2. The mnemonic is normalized and validated by the supported Majik Key implementation. It is converted using the Majik Key BIP-39 seed operation; V1 does not introduce a separate BIP-39 optional passphrase.
3. The resulting BIP-39 seed is passed to the Majik Key derivation registry. Each stored key is derived by the exact registered key ID and that registry entry's frozen derivation scheme/version/parameters.
4. The selected key IDs and their per-key derivation metadata are retained as part of the account's recovery context. A profile identifier does not replace this key registry.
5. The Majik Key account fingerprint is recomputed from the recovered account and must match the fingerprint recorded by the provisioning result.
6. The license's required signing-key set is reconstructed exactly. The public key descriptors and fingerprint used by MajikLicense must match the original issuer-signed binding, byte for byte.

The V1 recovery-profile descriptor MUST expose the non-secret parameters required to interpret the phrase:

~~~typescript
type MajikKeyRecoveryProfileIdV1 =
  "urn:majikah:majik-key:recovery:1";

interface RecipientRecoveryProfileV1 {
  readonly id: MajikKeyRecoveryProfileIdV1;
  readonly mnemonicFormat: "bip39";
  readonly mnemonicLanguage: string;
  readonly entropyBits: 128 | 256;
  readonly wordCount: 12 | 24;
}
~~~

`wordCount` MUST agree with `entropyBits`. `mnemonicLanguage` MUST be a language identifier supported by the Majik Key build that created the account. These fields are public metadata, not recovery secrets.

### 3.1 Version boundaries

The following identifiers and version fields remain separate:

| Value | What it versions | What it does not version |
|---|---|---|
| `recoveryProfileId` | The mnemonic-to-account recovery semantics and compatibility family | Majik Key npm release, account encryption passphrase, license protocol |
| `mnemonicLanguage` / `entropyBits` | The selected BIP-39 input parameters within the profile | Per-key derivation recipes |
| Per-key `scheme` / `version` / `info` / `path` | How one registry key is derived from the seed | Account vault encryption |
| `kdfVersion` | Encryption of private key material at rest inside the account | Mnemonic-to-key identity derivation |
| `backupKdfVersion` / `backupSaltVersion` | The encrypted mnemonic-verification backup format | The account's key identity or license binding |
| `keysVersion` | The account's serialized key-registry schema | The recovery profile itself |

A change to BIP-39 interpretation, seed conversion, or the semantics of a key derivation recipe that would produce different public keys MUST use a new recovery-profile identifier or a new per-key derivation version as appropriate, and MUST be accompanied by known-answer compatibility vectors in Majik Key. A profile identifier MUST never be silently rebound to new derivation behavior.

The Majik Key account passphrase is an at-rest protection credential. The recipient may choose a new passphrase on another device without changing the derived account identity. V1 MUST NOT treat that passphrase as a BIP-39 passphrase or include it in the recovery-profile descriptor.

## 4. Key-generation contract

The generated-recipient-key flow remains an explicit, publisher-custodial capability. It is not added to ordinary key lookup, signing, or `MajikKeyProvider`.

The provider is responsible for using Majik Key (or a conforming implementation of the same profile) to generate a fresh mnemonic and derive a new account. It MUST:

1. Use a cryptographically secure random source through Majik Key's supported mnemonic-generation API.
2. Apply the requested recovery profile parameters exactly; the V1 default is the existing Majik Key default of 128-bit entropy / 12 words unless the caller explicitly selects 256-bit entropy / 24 words.
3. Validate the generated mnemonic using the selected wordlist before deriving keys.
4. Create a new Majik Key account using a caller-selected local-at-rest passphrase. That passphrase MUST NOT be returned by the provider, included in the license, or treated as part of the recovery phrase.
5. Resolve every required MJKLIC signature algorithm to the corresponding supported Majik Key signing-key identifier through the installed registries. It MUST NOT hard-code an independent algorithm catalogue in MajikLicense.
6. Derive and expose every requested signing key. Missing, experimental-without-explicit-opt-in, unsupported, reserved, or unavailable key algorithms MUST fail closed; the provider MUST NOT silently reduce the set or substitute another algorithm.
7. Return a complete `SubjectKeyBinding` containing exactly the issuer-required signing algorithm set in canonical order, with canonical public-key descriptors and the Majik Key account fingerprint expected by the issuer flow.
8. Bind its `SubjectEnrollmentSigningProvider` to the same generated account/key handle used to create the public binding. The issuer must verify its fresh enrollment proof before embedding that binding in the signed payload.
9. Keep private material inside the Majik Key/key-provider boundary. It MUST NOT return private-key bytes, secret-key objects, unlocked account exports, `toDangerousJSON()`, standalone private-key exports, or a generic serialization of the live key handle.
10. Lock or otherwise release the generated signing-key handle as soon as the issuer's enrollment proof has been completed and before the recipient receives recovery material, unless the provider's documented lifecycle requires an even shorter safe period.

### 4.1 Request and result shape

The existing request fields remain mandatory: exact `licenseId`, authenticated `subjectId`, and exact issuer-selected `requiredAlgorithms`. The implementation plan adds an optional V1 recovery-profile selection, defaulting to the V1 identifier and current Majik Key mnemonic defaults.

The intended normalized contract is:

~~~typescript
interface RecipientKeyProvisioningRequest {
  readonly licenseId: LicenseId;
  readonly subjectId: SubjectId;
  readonly requiredAlgorithms: readonly AlgorithmId[];
  readonly recoveryProfile?: {
    readonly id: "urn:majikah:majik-key:recovery:1";
    readonly mnemonicLanguage?: string;
    readonly entropyBits?: 128 | 256;
  };
}

interface OneTimeRecipientProvisioningMaterial {
  readonly keyFingerprint: string;
  readonly recoveryProfileId: "urn:majikah:majik-key:recovery:1";
  readonly mnemonicLanguage: string;
  readonly entropyBits: 128 | 256;
  readonly wordCount: 12 | 24;
  takeMnemonic(): string;
  dispose(): void;
}

interface RecipientKeyProvisioningOutput {
  readonly publicKeyBinding: SubjectKeyBinding;
  readonly signingProvider: SubjectEnrollmentSigningProvider;
  readonly recoveryMaterial: OneTimeRecipientProvisioningMaterial;
}
~~~

The literal type for the recovery profile is intentionally narrow for the first implementation. Supporting another profile requires a separately reviewed identifier and explicit compatibility behavior; a provider cannot invent a string and claim conformance.

The output's `keyFingerprint` MUST equal `publicKeyBinding.fingerprint`. The public binding MUST cover exactly the requested signing algorithms and MUST be the same binding that the issuer verifies and adds to the selected subject. The recovery descriptor's word count and entropy MUST agree. The provider must not return caller-controlled profile metadata that disagrees with the actual generator settings.

The existing public API can evolve to expose these non-secret descriptor fields on the one-time handle. They are metadata to keep with the phrase during the authenticated handoff; they are not fields to add to `LicensePayloadV1`, `LicenseMetadata`, extensions, activation receipts, or `.mjklic` bytes.

### 4.2 Algorithm-set semantics

Three different sets must not be conflated:

- Majik Key's account core set and any optional key registry entries.
- The exact MJKLIC signature algorithm set selected by the issuer for this license.
- Any non-signature KEM, key-agreement, or wallet key the application separately needs.

The issuer's `requiredAlgorithms` is the exact signature set used for the license proof. The provisioning provider maps that set to Majik Key registry IDs and returns exactly the corresponding public signing descriptors. The core Majik Key account may contain additional keys, but those are not silently inserted into the MJKLIC `SubjectKeyBinding`. Conversely, the provider MUST NOT omit a required signing algorithm because the default Majik Key core set does not include it.

A derived view is not a substitute for a stored key when the required algorithm expects an independent signing key. Majik Key's registry remains authoritative for key purpose, maturity, derivation recipe, and availability.

## 5. One-time recovery-material lifecycle

The existing `OneTimeRecipientProvisioningMaterial` shape is retained, with the profile descriptor exposed as non-secret read-only properties.

### 5.1 Required handle behavior

- `takeMnemonic()` returns the phrase at most once. A second call MUST fail with a typed provisioning error and MUST NOT return a cached copy.
- `dispose()` is idempotent. It invalidates any phrase that has not yet been taken and releases all references/buffers the provider can safely release.
- Calling `takeMnemonic()` after disposal MUST fail.
- The handle MUST NOT expose enumerable `mnemonic`, `seed`, `phrase`, private-key, or recovery-secret properties.
- The handle MUST NOT implement a generic `toJSON()`, implicit string conversion, or debugging representation that reveals secrets.
- Public descriptor fields such as fingerprint, profile ID, language, entropy, and word count may be enumerable because they are non-secret.
- The issuer facade MUST dispose the handle on every failure after the provider returns it, including proof creation/verification, signing, finalization, validation, and result-construction failures.
- A provider that fails before returning the handle is responsible for cleaning up its own mnemonic, account, key handles, and temporary buffers.
- On successful issuance, the caller owns the returned one-time handle and MUST either take the mnemonic through an authenticated delivery path or dispose it.

JavaScript strings cannot be reliably zeroized. `takeMnemonic()` is therefore a one-time API disclosure guarantee, not a claim that the returned string or every runtime copy can be erased. Documentation and types must state this limitation.

### 5.2 Separation of issuer proof and recipient custody

The issuer-generated account's signing key is used only to prove possession to the issuer during issuance. The signed license authenticates the public-key binding; it does not prove that the recipient has received the mnemonic or has exclusive control of it.

If `activationPolicy.mode` is `required`, the later activation flow independently proves possession of the delivered key and binds the activated key to the exact subject/license. If activation is not required, publishers must understand that issuance-time proof proves provider control, not recipient receipt.

## 6. Recovery procedure and acceptance checks

A conforming recovery flow is:

1. Obtain the mnemonic and its non-secret recovery descriptor through a recipient-authenticated channel.
2. Select a Majik Key implementation that explicitly supports the descriptor's `recoveryProfileId`. Unknown profiles fail closed; the client MUST NOT guess or silently try a weaker/older derivation.
3. Validate the mnemonic against the declared BIP-39 language and profile.
4. Recreate the Majik Key account using the recipient's new local-at-rest passphrase. This passphrase protects the local encrypted account and is independent of the original publisher-side passphrase.
5. Derive the exact required signing-key set, using the registry recipes named by the profile and key metadata.
6. Recompute the Majik Key account fingerprint and public signing descriptors.
7. Compare the recovered fingerprint with the expected fingerprint and compare the complete public `SubjectKeyBinding` with the binding in the issuer-signed license.
8. If any profile, fingerprint, algorithm, or public-key comparison fails, refuse to use the key for that license. Do not rewrite or silently repair the issuer-signed binding.

The profile ID and public descriptor should be retained alongside the recovery phrase in the recipient's secure backup system. The descriptor is not secret, but it is required to select the correct recovery semantics. The phrase itself must never be stored in plaintext merely because the descriptor is public.

## 7. Delivery and operational custody

Issuer-generated provisioning is publisher-custodial, even when the provider is a separate module. The publisher temporarily controls a secret that can recreate the recipient's account. This is a distinct risk from recipient-generated local keys and must remain opt-in.

A production application MUST:

- authenticate the recipient before revealing recovery material and resolve that identity to the exact license subject;
- use a short-lived, single-use claim operation protected by TLS and application anti-CSRF/session controls;
- require re-authentication or an equivalent step-up action for recovery-phrase reveal;
- return the phrase only in a non-cacheable response; prevent it from appearing in URL query strings, analytics, logs, crash reports, telemetry, tracing, support tickets, or browser error messages;
- send only a notification or authenticated claim link by email/SMS; never send the mnemonic itself by email/SMS;
- avoid persisting the plaintext phrase in publisher databases, queues, task payloads, object storage, or generic audit events;
- dispose unrevealed material on cancellation, expiry, failed delivery, or account mismatch;
- notify the recipient when a publisher-custodial key was generated and disclosed, and direct high-assurance users to recipient-generated provisioning instead.

The SDK cannot enforce application authentication, TLS termination, browser cache policy, secure memory, or mail-provider behavior. These remain explicit host/application responsibilities.

## 8. Compatibility and migration rules

- `urn:majikah:majik-key:recovery:1` is permanent and MUST keep its current BIP-39 and Majik Key key-registry semantics.
- New derivation behavior that changes a recovered public key MUST use a new per-key derivation version or a new recovery-profile ID. It MUST NOT be hidden behind the same identifier.
- Adding a new optional registry key does not change existing key IDs or already-derived public keys. A recovery descriptor MUST record which required MJKLIC signing algorithms are needed to reproduce the license binding.
- Changing account-at-rest encryption KDF parameters or backup encryption versions does not by itself change the recovery profile, provided the mnemonic-to-public-key results remain identical.
- A library that no longer supports the profile MUST return an explicit unsupported-profile error. It MUST NOT silently reinterpret the mnemonic.
- A migration from one recovery profile to another must be explicit and prove the resulting public binding. If it produces a different fingerprint or public key, it is a new identity and needs a new issuer-signed license or a separately authorized re-enrollment/replacement workflow.
- Existing recipient-generated keys and issuer-enrolled licenses are unaffected. This contract governs only the explicit generated-recipient-key provisioning capability and recovery descriptor associated with that result.

## 9. Threat model and guarantees

This design can guarantee at the SDK boundary that:

- the recovery phrase is not serialized into the license or ordinary API results;
- only the explicit provisioning result exposes a one-time phrase-return handle;
- the returned public binding corresponds to the key used for issuer-side enrollment proof;
- the profile identifier is explicit and cannot silently mean a different derivation recipe;
- a recipient can detect wrong-profile, wrong-fingerprint, and wrong-public-key recovery.

It cannot guarantee that:

- a publisher never copies or retains a mnemonic after it is returned;
- JavaScript strings or garbage-collected copies are securely erased;
- a delivery service, browser extension, compromised device, or hostile process cannot capture the phrase;
- a mnemonic proves a person's legal identity or exclusive ownership;
- local `protect()` enforcement resists an attacker controlling the client process.

Publishers must enforce high-value entitlements on a trusted backend and prefer recipient-side generation when publisher custody is unnecessary.

## 10. Acceptance criteria for the implementation PR

The implementation PR following this design must include:

- exported literal recovery-profile ID and typed descriptor/request fields;
- validation that profile ID, mnemonic language, entropy, and word count agree;
- a concrete Majik Key provider example/adapter using only supported Majik Key APIs;
- exact algorithm-set resolution with no downgrade, substitution, or partial binding;
- key-generation and recovery round-trip tests for 12-word and 24-word profiles and every supported test language selected by the implementation;
- exact fingerprint and full public descriptor equality tests after recovery;
- rejection tests for wrong mnemonic, wrong language, unknown profile, profile/descriptor mismatch, unsupported algorithm, missing required key, fingerprint mismatch, and changed public descriptors;
- one-time take, double-take, dispose-before-take, take-after-dispose, cleanup-on-failure, and no-secret-serialization tests;
- tests proving the mnemonic and local passphrase never appear in license bytes, metadata, logs created by SDK code, or generic result JSON;
- documentation of the unavoidable publisher-custody and JavaScript string-zeroization limits.

No test should claim to validate a real publisher's authentication, database, email, browser, or telemetry integration; those require a host application test suite.

## 11. Related records

- [Majik Key repository](https://github.com/Majikah/majik-key)
- [Majik Key specification](https://github.com/Majikah/majik-key/blob/main/MJKKEY_SPEC.md)
- [Activation and recipient key provisioning](../../ACTIVATION_AND_KEY_PROVISIONING.md)
- [Activation-time first-key enrollment design](2026-12-23-activation-time-first-key-enrollment-design.md)
- [Implementation plan](../plans/2026-12-23-majik-key-recovery-profile.md)
