# Phase 0 — Repository and Design Baseline

**Status:** Phase 0 design baseline complete. This is an approved direction for Phase 1 planning, not a claim that the MJKLIC wire format or public TypeScript API is stable.

This record consolidates the design choices reviewed across the README, master plan, MJKLIC specification, architecture, threat model, and issuance lifecycle. It also assigns remaining design questions to the phase where they can be answered with the necessary implementation or interoperability evidence.

## 1. Product scope and terminology

MajikLicense is a provider-neutral TypeScript/JavaScript SDK and document protocol for software license grants. Majikah maintains the SDK but is not the implicit issuer, trust authority, account provider, product catalog, or entitlement namespace. Any software provider may operate its own issuer identity and configure its own trust policy.

The canonical file extension is **.mjklic**. The package namespace is a distribution choice, not a restriction on who may issue or consume licenses.

The domain vocabulary is:

| Term | Meaning |
|---|---|
| **Issuer** | Provider or authority that authorizes a grant and produces the mandatory issuer signature. |
| **Audience** | Application, product, service, plugin, or product family allowed to consume the grant. It is separate from issuer identity. |
| **Subject** | End user, account, organization member, or other recipient to whom rights are granted. |
| **Entitlement** | A right or capability granted by the issuer, such as a feature, tier, seat, or quantity. |
| **Constraint** | A condition or limit on use, such as time, version, device count, geography, or deployment. |
| **Recipient acceptance** | An optional, purpose-specific proof that an eligible subject accepts the exact issuer-authorized grant. |
| **Trust anchor** | Issuer public key or delegation root supplied independently of the untrusted license document. |

Subject identifiers are publisher-defined and should prefer opaque identifiers. Personal names, email addresses, or other unnecessary personal data are not required for cryptographic verification.

## 2. Trust roles are separate

The baseline separates issuer authorization, recipient acceptance, subject proof of possession, activation, and finalization. They must not be conflated:

1. **Issuer authorization is mandatory.** It authenticates the canonical license claims and is verified against independently configured issuer trust.
2. **Recipient acceptance is optional.** The signed policy supports none, all, or a threshold of distinct eligible subjects. Acceptance acknowledges the exact grant; it does not create or expand entitlements.
3. **Subject proof of possession is a key-binding concern.** Enrollment proves control of a proposed key at enrollment time; session proof may establish control later. Neither is implied by acceptance.
4. **Activation is independently issuer-controlled.** The signed activationPolicy must explicitly select none or required. Required activation blocks entitlement use until a separate issuer-authorized activation receipt is validated; it is not recipient acceptance and does not alter the finalized license.
5. **Finalization is issuer-controlled.** Once acceptance is satisfied, the issuer seals the Majik Signature V2 envelope and signs a separate finalization attestation over the exact sealed-envelope digest.

A proof of possession does not independently establish legal identity, exclusive ownership, account entitlement, or resistance to relay. The publisher's authenticated enrollment system supplies the account-to-subject association.

## 3. Single-subject and multi-subject model

A license contains one or more subjects. Subject identifiers are unique within the license. The same representation supports a single-user grant and a grant covering multiple users or accounts; it does not require a Majikah-specific account system.

For acceptance-enabled licenses, each subject has exactly one issuer-authenticated acceptance-key binding. The selected acceptance fingerprints must be unique across subjects, so one key cannot satisfy multiple subject acceptances. The acceptance threshold counts distinct subject IDs, not raw signature records.

License-level entitlements are intended to apply across the license's subjects. Subject-scoped entitlements may further specialize grants, but a generic object-merge or last-write-wins rule is expressly rejected. The exact per-entitlement inheritance, intersection, and conflict behavior remains a Phase 1 domain-model decision. Until those rules are specified, ambiguous overlapping grants must be rejected rather than silently combined.

## 4. Proposed public API responsibilities

The public names and responsibilities are the Phase 0 baseline; exact TypeScript signatures, option types, provider interfaces, error codes, and compatibility guarantees are Phase 1 work.

| API | Responsibility |
|---|---|
| **MajikLicenseDraft** | Validated unsigned issuer input. It is not a license and grants no rights. |
| **MajikLicense** | Immutable issued-document value. Pending and finalized states are represented by distinct immutable values. Parsing does not imply trust or usability. |
| **MajikLicenseFactory** | Shared validated draft construction and JSON, CBOR, and .mjklic parsing boundary. |
| **MajikLicenseIssuer** | Issues the issuer-signed grant, collects validated recipient responses, revalidates, and finalizes; an explicit opt-in provisioning method may return a finalized license plus separate sensitive recipient recovery material. |
| **MajikLicenseRecipient** | Verifies issuer authorization and eligibility, then signs acceptance locally through a key provider. |
| **MajikLicenseVerifier** | Independently evaluates issuer trust, signatures, finalization, time, audience, subject, revocation, and policy. |
| **MajikLicenseRuntime** | Optional application facade that delegates to the verifier and exposes entitlement/runtime helpers without duplicating verification logic. |

The intended acceptance-enabled lifecycle is fixed at the responsibility level:

**createDraft → issue → deliver pending document → recipient accept → issuer collectAcceptance → issuer finalize → return finalized document → independently verify/use.**

For acceptance mode none, the issuer may finalize immediately after issuing its own signature. This does not bypass a separately required activation step. A license explicitly set to activation mode none needs no activation receipt; required activation remains a gate after finalization. Pending documents are never active. A finalized license is not reopened or edited in place; amendments produce a new license ID and explicit supersession/revocation metadata.

The full expected sequence and TypeScript usage examples are in [ISSUANCE_LIFECYCLE.md](ISSUANCE_LIFECYCLE.md). The proposed API is not frozen until Phase 1 review.

## 5. Protocol and implementation architecture

MJKLIC protocol version, payload schema version, container version, and Majik Signature envelope/profile version are independent dimensions. MJKLIC V1 uses the Majik Signature V2 envelope; the two version numbers are not interchangeable.

The proposed version-neutral boundary and per-version layout are:

    src/protocol/
      protocol-handler.ts
      dispatch.ts
      v1/
        handler.ts
        types.ts
        payload.ts
        validator.ts
        canonical.ts
        proofs.ts
        wire.ts

A future protocol generation receives its own isolated handler and version-specific payload, validation, canonicalization, proof, and wire semantics. Unknown versions, unsupported critical fields, and parse/verification failures fail closed. There is no retry under an older version, weaker algorithm set, or alternate interpretation.

This organization follows the current Majik Signature SDK pattern: [protocol-handler.ts](https://github.com/Majikah/majik-signature/blob/main/src/protocol/protocol-handler.ts), [V2 handler](https://github.com/Majikah/majik-signature/blob/main/src/protocol/v2/handler.ts), and [root version dispatcher](https://github.com/Majikah/majik-signature/blob/main/src/majik-signature.ts).

## 6. Cryptographic and security baseline

- A .mjklic document must never contain private or secret key material, including signing/KEM private keys, seeds, mnemonics, recovery phrases, passphrases, unlocked key exports, symmetric keys, or derived secrets.
- The ordinary issue result, adapters, and generic SDK responses remain secret-free. A dedicated issueWithGeneratedRecipientKey() result is an explicit exception that may return recipient recovery material separately from the license; it is a high-trust, publisher-custodial provisioning mode and must use authenticated out-of-band delivery.
- Majik Key remains the key-management boundary. SDK adapters request operations through provider/key handles and do not export private bytes through ordinary adapter contracts.
- Majik Signature performs signing and verification. MajikLicense does not reimplement signature primitives.
- The default signing profile is Majik Signature Hybrid Standard (Ed25519 + ML-DSA-87). Issuers may choose supported signature-purpose algorithms through the Majik Signature registry; all selected components are mandatory. No partial hybrid signatures, silent algorithm reduction, fallback, or downgrade are accepted. Experimental-algorithm opt-in and the exact public option contract are Phase 1/API-integration work.
- The optional license expiry source of truth is payload validity. When configured, it must match the signed validUntil value on every required signature record. When absent, no signature expiration is added by default.
- Every finalized document requires both a valid Majik Signature V2 envelope seal and a separate issuer-signed finalization attestation. The seal is a hash-based integrity commitment, not a keyed signature or physical write protection. The attestation authenticates the exact sealed state.
- Embedded public keys are not trust anchors. Issuer trust is resolved independently.
- Local verification and protect-style wrappers are defense in depth, not DRM. Sensitive authorization requires enforcement by a trusted service.

Majik Envelope is not a required dependency for ordinary signing-key proof of possession. An encrypted challenge for decryption-key possession may be considered only as a separate, optional deployment requirement.

### 6.1 Activation and provisioning design addendum

The issuer explicitly selects activationPolicy: { mode: "none" } or { mode: "required" } in the V1 payload. The required mode blocks use until a separate trusted activation receipt is validated; none requires no receipt. Acceptance, key binding, session proof, and activation are separate policy dimensions.

The recommended key-provisioning mode is recipient-side generation. An opt-in issuer-generated convenience path may return a finalized license and a separate one-time mnemonic result, but that result is intentionally outside the .mjklic document and carries publisher-custody risk. Email may carry a notification/claim link but not the plaintext recovery phrase. The detailed design is in [ACTIVATION_AND_KEY_PROVISIONING.md](ACTIVATION_AND_KEY_PROVISIONING.md).

## 7. Versioning and deprecation baseline

- Each version dimension is explicit and independently validated.
- A change to MJKLIC V1 signed-byte interpretation, proof meaning, or security policy requires a new protocol version and handler; it must not be silently reinterpreted as V1.
- Unknown protocol/container/schema versions and unknown critical extensions fail closed. No compatibility fallback is attempted after a selected parser or verifier fails.
- Compatibility with older protocol generations must be explicitly declared by the SDK release; the implementation must not accept a version merely because a parser happens to recognize its shape.
- Public API and package deprecation guarantees are not promised during the design phase. Before stable release, a support matrix and deprecation schedule must be documented alongside package SemVer policy.

## 8. Contributor workflow and CI boundary

Contributions use focused branches and pull requests against main. Each change should update the design documents it affects, record unresolved choices in the specification/decision register, and state exactly what was and was not validated. Security-sensitive changes require explicit threat-model consideration and must never include key material or real user secrets.

The repository adds a [contributor guide](../CONTRIBUTING.md). Phase 0 does not add runtime source, a package manifest, CI workflows, or workflow YAML. CI remains a later roadmap decision after its workflow requirements can be reviewed.

## 9. Open decisions and phase gates

The following questions were reviewed and assigned to their appropriate phase. They are not silently treated as resolved by this Phase 0 baseline.

| Open decision | Phase gate | Phase 0 disposition |
|---|---|---|
| Final .mjklic magic bytes, framing, and container wire layout | Phase 2 | Defer until bounded codec and interoperability design. |
| Exact deterministic CBOR profile and JSON duplicate-key parser strategy | Phase 2 | Defer until canonicalization and parser design. |
| Final issuer algorithm-selection option, experimental opt-in API, and dependency capability snapshot/pin | Phase 1, implemented in Phase 3 | Responsibilities and security rule agreed; exact API/dependency pin deferred. |
| Exact MJKLIC dispatch fields and wire representation | Phase 2 | Version dimensions and fail-closed behavior agreed; bytes/layout deferred. |
| Final subject-key binding fields, embedded-key versus resolver policy, and enrollment attestation | Phase 1 and Phase 2 | Trust boundary agreed; schema and wire mapping deferred. |
| Required enrollment/session proof frequency and any optional ML-KEM/X25519 decryption-key proof | Phase 1 and Phase 5 | Key proof semantics are separate from activation gating; deployment-specific proof frequency/optional KEM flow deferred. |
| Activation receipt schema, trusted activation-authority delegation, offline semantics, and activation-service enforcement | Phase 4 and Phase 5 | The issuer-selected none/required policy semantics are agreed; receipt format and service integration remain deferred. |
| Dedicated issuer-generated recipient-key issuance result and secure mnemonic delivery lifecycle | Phase 3 and Phase 5 | The typed result boundary and custody warning are agreed; exact Majik Key recovery-profile/provider contract remains deferred. |
| Mapping of the proof bundle and finalization attestation to Majik Signature V2 JSON/CBOR types | Phase 2 | Semantic separation agreed; serialization mapping deferred. |
| Issuer key delegation and rotation format | Phase 3 | Independent issuer trust and key IDs agreed; delegation format deferred. |
| Subject entitlement inheritance, overrides, and conflict-resolution rules | Phase 1 | Common-versus-subject scope identified; deterministic resolver deferred. |
| Device registration, device proof, and activation challenge format | Phase 5 | Device binding remains optional and separate; protocol deferred. |
| Revocation status/list format and freshness semantics | Phase 4 | Revocation is a verifier policy input; wire/service format deferred. |
| Optional external anchoring of finalization evidence | Phase 8 or deployment-specific | Not required by core V1 baseline. |
| Stable media type registration and ownership process | Phase 7 | Proposed media type remains provisional. |
| Supported runtime matrix and dependency compatibility targets | Phase 1 | Requires dependency/runtime capability review; not guessed in Phase 0. |

Two topics previously listed as open are now settled at the design-responsibility level: the pending/ready/finalized lifecycle and issuer-only finalization are specified in [ISSUANCE_LIFECYCLE.md](ISSUANCE_LIFECYCLE.md), and post-issuance recipient acceptance/response collection is specified in the same document. Their exact TypeScript contracts remain Phase 1 work.

## 10. Phase 0 exit

Phase 0 establishes the provider-neutral product scope, core vocabulary, trust-role separation, subject cardinality, proposed public API responsibilities, V1 protocol architecture, private-key exclusion, proof-of-possession boundaries, security limitations, versioning principles, contributor workflow, and explicit downstream gates for unresolved specification decisions.

Phase 0 does **not** claim that MJKLIC V1 wire bytes, parser behavior, public TypeScript signatures, supported runtime matrix, or cryptographic implementation are stable. Those are intentionally assigned to later phases.