# MajikLicense

**A provider-neutral, cryptographically verifiable software licensing SDK.**

MajikLicense is intended for software publishers that need to create, issue, distribute, parse, serialize, and verify portable license documents for one or many end users. It is not a Majikah-product licensing service and does not assume that Majikah is the issuer.

The canonical license-file extension is **`.mjklic`**.

> **Project status: Phase 0 design baseline complete; Phase 1 API/domain contract work is next.** The provider-neutral architecture, trust boundaries, protocol direction, and issuance lifecycle are documented. Runtime implementation has not started, and MJKLIC V1 plus the proposed public API remain drafts—not stable or production-ready.

## Goals

- Support independent issuers and software providers.
- Support licenses addressed to one subject or multiple subjects.
- Authenticate the complete license payload so that changes to issuer, subjects, audience, entitlements, validity, or constraints are detectable.
- Use Majik Key for key identity and management and Majik Signature for algorithm-agile signature operations, behind clean adapters; default to Hybrid Standard (Ed25519 + ML-DSA-87) while allowing issuer-selected supported combinations.
- Enforce the issuer's exact required algorithm set for every signer, use Majik Signature's signed `validUntil` for optional license expiry, and require an issuer-applied envelope seal plus issuer-signed finalization attestation on every finalized license.
- Support creation/factory workflows and strict parsing and serialization to JSON and CBOR.
- Provide detailed verification results, boolean convenience verification, and throwing verification APIs.
- Offer an optional app-runtime helper for entitlement checks and guarded feature execution.
- Use bounded inputs, deterministic serialization, structured errors, and DRY validation/encoding primitives.
- Use a protocol-versioned architecture with isolated version handlers, strict version dispatch, and no silent downgrade/fallback.
- Never include private keys or recovery material in `.mjklic` files; use public-key bindings and challenge-response proof of possession when subject key control must be checked.
- Require Vitest unit tests, including adversarial and security-focused test suites.

## Non-goals and security boundaries

MajikLicense is a licensing protocol and SDK, not a DRM guarantee, identity provider, certificate authority, trusted clock, device-attestation service, payment processor, or revocation server. A license file may contain issuer-authenticated public keys and signature proofs, but never private keys, seeds, mnemonics, passphrases, or unlocked key exports. Proof of possession demonstrates control of a corresponding private key at a point in time; it does not independently prove legal identity. Local verification can detect unauthorized document changes and verify configured trust relationships, but it cannot make a hostile client process unpatchable. `protect()` is defense in depth; publishers must enforce sensitive server-side operations independently.

## Planning documents

- [Master plan](MASTERPLAN.md)
- [Architecture and API design](docs/ARCHITECTURE.md)
- [Issuance and recipient-acceptance lifecycle](docs/ISSUANCE_LIFECYCLE.md)
- [Threat model](docs/THREAT_MODEL.md)
- [MJKLIC protocol specification](MJKLIC_SPEC.md)
- [Roadmap](ROADMAP.md)
- [Phase 0 design baseline closure](docs/PHASE_0_CLOSURE.md)
- [Development and security checklist](CHECKLIST.md)

## Design baseline

1. The **issuer** is the entity that authorizes a license and signs the license grant.
2. A **subject** is an end user, account, organization member, or other recipient identified according to the publisher's policy. A license may contain one or many subjects.
3. The issuer signature is mandatory. Recipient acceptance is a separate configurable policy; subject key proof-of-possession is a separate key-binding/activation policy and is not assumed for every license.
4. The license payload is canonicalized and signed as a whole. Verification uses independently configured issuer trust, not keys trusted merely because they appear inside an untrusted file.
5. Product/application identity is represented as an audience constraint, separately from the issuer's cryptographic identity.
6. Majik Key and Majik Signature are used through adapters so the licensing domain remains provider-neutral and testable.
7. Protocol version, payload schema version, container version, and Majik Signature profile version are distinct; each protocol generation has its own handler and wire rules.
8. Subject key bindings are established through authenticated enrollment and a nonce-based signature proof. Activation/session proofs may be required separately from recipient acceptance.
9. Public APIs distinguish parsing, cryptographic verification, policy evaluation, and runtime feature gating.
10. The issuer selects the exact required signature algorithms from Majik Signature's supported registry; Hybrid Standard (Ed25519 + ML-DSA-87) is the default and every selected component is required.
11. `validity.expiresAt` maps to each required Majik Signature `validUntil`; when unset, the signature has no expiry.
12. A license is not finalized until its acceptance policy is satisfied, the issuer applies a valid Majik Signature V2 envelope seal, and the issuer signs a separate attestation over the exact sealed envelope. The seal is a hash commitment, not physical write protection; the finalization attestation authenticates the sealed state.
13. Acceptance-enabled issuance follows an issuer → recipient → issuer collection → issuer finalization round trip. Recipient acceptance is a separate domain-separated proof, not the issuer's license signature.

## Proposed package

`@majikah/majik-license`

The package name is a distribution namespace only. The SDK's issuer, subject, audience, entitlement, and trust models must remain usable by third-party software providers.
