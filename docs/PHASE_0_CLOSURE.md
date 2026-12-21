# Phase 0 — Design Baseline Closure

**Status:** Complete  
**Scope:** Repository and design baseline only  
**Protocol status:** MJKLIC V1 remains a design draft and is not stable or production-ready.  
**Implementation status:** No runtime implementation is included in Phase 0.

This record closes Phase 0 of the roadmap. It consolidates the design decisions established by the merged foundation, protocol-security, and issuance-lifecycle work. It approves the architectural direction needed to begin Phase 1 contract work; it does **not** approve a frozen public API, final wire format, or stable MJKLIC V1 specification.

## 1. Review basis

Phase 0 is supported by the merged design work:

- [PR #1 — initial project master plan and protocol design](https://github.com/Majikah/majik-license/pull/1)
- [PR #2 — versioned MJKLIC protocol, crypto agility, and finalization](https://github.com/Majikah/majik-license/pull/2)
- [PR #3 — recipient acceptance and issuance lifecycle](https://github.com/Majikah/majik-license/pull/3)

The review considered the repository README, master plan, architecture, threat model, MJKLIC specification, issuance lifecycle, roadmap, development/security checklist, and pull-request template.

## 2. Approved design baseline

### 2.1 Product scope and terminology

- MajikLicense is a provider-neutral licensing SDK. Majikah is the maintainer, not a hard-coded issuer or default trust anchor.
- The canonical license-file extension is **.mjklic**.
- Issuers, audiences, subjects, entitlements, constraints, trust configuration, and provider-specific extensions remain independently modeled.
- The SDK does not become an identity provider, payment processor, activation service, global revocation service, DRM guarantee, or trusted clock.

### 2.2 Issuer authorization and recipient acceptance

- Every issued license requires issuer authorization.
- Recipient acceptance is a separate, optional policy: **none**, **all**, or **threshold**.
- Acceptance does not replace issuer authorization, enrollment proof of possession, or activation/session proof.
- Recipient acceptance authenticates a separate domain-separated acceptance statement bound to the issuer-authorized license context.
- For acceptance-enabled documents, the issuer authorizes the eligible recipient signer set before recipient signing.

### 2.3 Subjects and license lifecycle

- The data model supports one or many subjects.
- Acceptance is counted by distinct subject identity, not raw signature-record count.
- The intended lifecycle is: draft → issuer-signed pending license → recipient acceptance response(s) → issuer collection and independent revalidation → issuer finalization → finalized license.
- A pending or unsealed document is never active.
- A finalized license is immutable. Renewal, correction, transfer, or amendment creates a new license identity and uses explicit supersession/revocation semantics.

### 2.4 Public responsibility boundaries

The proposed public responsibilities are distinct:

- **MajikLicenseDraft:** validated unsigned issuance input.
- **MajikLicense:** immutable issued-document model; parsing alone does not establish authenticity.
- **MajikLicenseFactory:** validated construction and parsing boundary.
- **MajikLicenseIssuer:** issuer authorization, acceptance collection, revalidation, and finalization.
- **MajikLicenseRecipient:** local recipient acceptance through a key provider.
- **MajikLicenseVerifier:** independently configured trust, signature, and policy evaluation.
- **MajikLicenseRuntime:** optional application integration facade that delegates to the verifier.

These names and responsibility boundaries are the approved design direction. Exact TypeScript signatures, generic parameters, error/result shapes, and compatibility commitments remain Phase 1 work.

### 2.5 Protocol and versioning direction

- A version-neutral protocol handler contract dispatches to isolated version-specific handlers.
- MJKLIC protocol version, payload schema version, container version, and Majik Signature protocol/profile version are independent dimensions.
- V1 owns its types, validation, canonicalization, proof semantics, and wire mapping.
- Unknown or unsupported versions fail closed. A selected-version parse or verification failure never retries using an older version or weaker policy.
- The initial implementation needs V1 only; future version directories are not created until their semantics are designed.

### 2.6 Cryptographic and secret-handling baseline

- Majik Signature is the signature engine and Majik Key is the key-identity/management boundary. MajikLicense must not duplicate cryptographic primitives.
- Hybrid Standard (Ed25519 + ML-DSA-87) is the default signature profile. An issuer may select another supported non-empty signature-algorithm set, with explicit opt-in for experimental algorithms.
- The exact issuer-selected algorithm set is mandatory for every required signer; every selected component is required. Missing keypairs, partial signatures, silent substitution, and downgrade are rejected.
- Optional license expiry is mapped from validity.expiresAt to signed Majik Signature validUntil. When the license has no expiry, validUntil is omitted.
- No .mjklic document, API response, or durable proof bundle may contain private keys, secret KEM/key-agreement keys, seeds, mnemonics, recovery phrases, passphrases, unlocked key exports, symmetric keys, or derived secrets.
- Subject key possession is established through publisher-authenticated enrollment and a fresh, context-bound challenge. It proves control of a corresponding key at that time, not legal identity or exclusive ownership.

### 2.7 Finalization and verification

- A license is finalized only after its acceptance policy is satisfied.
- The issuer applies the Majik Signature V2 envelope seal and creates a separate issuer-signed, domain-separated finalization attestation over the exact sealed-envelope digest and license context.
- The seal is a hash-based integrity commitment, not a keyed signature or filesystem write protection. The separate trusted-issuer attestation authenticates the sealed state.
- The verifier independently validates issuer trust, signatures, signer/algorithm policy, acceptance, validity, seal, finalization attestation, and all configured policy checks.
- High-value authorization must still be enforced by a trusted publisher backend; local protect() guards are defense in depth.

### 2.8 Repository and contributor workflow

- Phase 0 is documentation/design only.
- The pull-request template requires design, compatibility, validation, security, secret-handling, and operational-impact review.
- No CI workflow or runtime implementation is introduced as part of Phase 0. CI is a later, separately reviewed readiness decision.

## 3. Decisions intentionally not frozen in Phase 0

The following are not blockers to closing the architectural baseline. They remain explicit work items:

| Area | Remaining work | Planned phase |
|---|---|---|
| Public API | Final TypeScript interfaces, generic types, exact option shapes, typed lifecycle states, error codes, and detailed-result contracts | Phase 1 |
| Domain semantics | Final subject/key-binding schema, issuer trust/delegation/rotation contracts, entitlement inheritance/override rules, runtime compatibility targets | Phase 1 |
| Algorithm integration | Exact algorithm-selection types, experimental opt-in surface, and dependency capability/version pinning | Phase 1 / Phase 3 |
| Protocol dispatch | Final V1 dispatch field layout and compatibility/type contracts | Phase 1 |
| Serialization | .mjklic framing and magic bytes, deterministic CBOR profile, strict JSON duplicate-key strategy, proof-envelope wire mapping | Phase 2 |
| Bounds and vectors | Measured hard limits, canonicalization/serialization vectors, and cross-implementation conformance fixtures | Phase 2 |
| Verification services | Revocation response format/freshness, trusted-time and offline lease policy | Phase 4 |
| Device features | Device registration/activation challenge and optional attestation requirements | Phase 5 |
| Optional deployment concerns | External anchoring and encrypted proof of decryption-key possession, only if a publisher deployment requires them | Later / optional |
| Release metadata | Media-type registration/status and final package/runtime support matrix | Phase 7 |

No unresolved item above should be silently assumed. The owning phase must resolve it in its design/API/specification work and update the relevant decision record before implementation relies on it.

## 4. Phase 0 exit criteria

| Exit criterion | Result | Evidence |
|---|---|---|
| Provider-neutral scope and terminology reviewed | Complete | README, MASTERPLAN, MJKLIC_SPEC |
| Issuer authorization separated from recipient acceptance | Complete | MJKLIC_SPEC, ISSUANCE_LIFECYCLE |
| Single- and multi-subject model reviewed | Complete | MASTERPLAN, MJKLIC_SPEC, ISSUANCE_LIFECYCLE |
| Draft/document/factory/issuer/recipient/verifier/runtime responsibilities reviewed | Complete | MASTERPLAN, ARCHITECTURE |
| Specification open decisions reviewed and assigned to later phases | Complete | MJKLIC_SPEC §17 and this record |
| Version-handler layout compared with Majik Signature | Complete | ARCHITECTURE §2 |
| Private-key exclusion and proof-of-possession boundaries reviewed | Complete | MJKLIC_SPEC, THREAT_MODEL |
| Contributor review workflow established | Complete | .github/pull_request_template.md |
| No CI workflow introduced in Phase 0 | Complete | Repository workflow directory remains absent |

## 5. Gate after Phase 0

Phase 0 is complete. Phase 1 may now define the formal TypeScript/domain contracts against this approved design baseline.

Phase 0 completion does **not** authorize implementation to guess unresolved details, does not make the MJKLIC V1 draft stable, and does not waive later protocol, interoperability, security, or release gates.
