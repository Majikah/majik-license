# MajikLicense Threat Model

**Status:** Threat-model baseline updated through the repository-level Phase 6 engineering review. This is not an independent cryptographic audit or production-host penetration test; remaining risks and release gates are recorded in [Phase 6 Security Review](PHASE_6_SECURITY_REVIEW.md).

## 1. Assets

- Issuer private signing keys and delegated signing keys.
- End-user account signing keys and device private keys.
- Confidentiality of all private/secret key material and recovery credentials; none may be serialized into a `.mjklic` file.
- Confidentiality and controlled delivery of the explicit issuer-generated recipient-provisioning mnemonic, which may exist only in a dedicated sensitive issuance result outside the license.
- License payload integrity and issuer/subject authorization proofs.
- Subject identities and account-to-key bindings.
- Entitlements, limits, validity periods, and audience restrictions.
- Revocation and activation state supplied by trusted services.
- Application-side enforcement decisions and cached verification state.

## 2. Trust boundaries

1. **License file boundary:** `.mjklic`, JSON and CBOR input are attacker-controlled until parsed and verified. Optional outer-document LicenseMetadata remains attacker-editable even after signature verification.
2. **Issuer trust boundary:** a license's own issuer name, key, or fingerprint does not establish trust. The verifier must receive trusted issuer configuration through a separate authenticated channel.
3. **Subject trust boundary:** subject IDs and public-key hints in a license are claims. They become bound to the grant only after validating the issuer's signature and applying the caller's account/identity policy.
4. **Device boundary:** device metadata can be spoofed. A device key proves possession only if its private key is adequately protected and challenge freshness is enforced.
5. **Application boundary:** the SDK runs in the publisher's process. An attacker who controls that process may alter code, memory, time, API results, or call paths.
6. **Network/state boundary:** activation, session-proof, and revocation services may be unavailable, intercepted, stale, or misconfigured. Their responses require authentication and freshness checks; challenge consumption requires durable atomic state.
7. **Provisioning-secret boundary:** the opt-in issuer-generated-key workflow temporarily exposes a recipient recovery phrase to trusted publisher code. That process and the separate delivery channel must be treated as credential-handling infrastructure.

## 3. Adversaries and capabilities

Assume an attacker may:

- Edit, truncate, replace, replay, copy, or re-encode a license file.
- Supply malformed or resource-exhausting JSON/CBOR input.
- Substitute issuer/subject keys, signatures, algorithms, schema versions, or signer order.
- Copy a license to another account or device.
- Replay activation requests or device challenges.
- Manipulate the local system clock and potentially restore old application state.
- Patch the client binary, hook runtime methods, alter memory, or bypass local feature checks.
- Control a client machine without access to properly protected issuer keys.
- Compromise publisher logs, support tooling, email accounts, analytics, crash reporting, or a one-time mnemonic reveal channel to obtain a recipient recovery phrase.

The base threat model does not assume the attacker can break the selected signature algorithms or obtain a properly protected issuer private key. Key compromise is addressed through rotation, delegation, revocation, and incident procedures.

## 4. Required security properties

- Any change to a security-relevant payload field must invalidate the issuer signature.
- Optional outer-document LicenseMetadata is unsigned and untrusted. Changes to it must not affect canonical payload bytes/digests, issuer signatures, envelope seals, finalization attestations, verifier outcomes, or authorization decisions.
- Display fields such as `metadata.issuer.name` must never be presented as independently verified identity or used as issuer trust, audience, entitlement, validity, activation, subject, acceptance, enrollment, device, revocation, or authorization policy.
- Verification must reject an issuer not present in the configured trust set or accepted delegation chain.
- An embedded key must never self-authorize an issuer or subject.
- Required issuer/recipient signatures and role policies must be enforced exactly.
- Algorithm sets and protocol versions must be explicit and downgrade-resistant.
- The issuer selects the exact required signature-algorithm set; every configured component must verify, with no OR semantics or silent fallback.
- A finalized license must carry a valid Majik Signature V2 envelope seal and a separate issuer-signed finalization attestation over the exact sealed envelope; both are verified separately from the license and recipient signatures.
- Signature expiration must be enforced from the signed `validUntil` field; omission means no signature expiry.
- MJKLIC protocol, payload schema, container, and Majik Signature profile versions must be independently declared and strictly dispatched.
- No issuer or end-user private keys, seeds, mnemonics, recovery phrases, passphrases, or other secret key material may be present in a license file.
- The ordinary SDK and adapter results remain free of private key material. Only the explicitly named issuer-generated-key provisioning result may return recipient recovery material, and it must remain separate from all license serialization.
- JSON and CBOR representations of the same payload must produce the same canonical signed bytes.
- Parsers must enforce hard bounds before expensive processing and reject ambiguous encodings.
- Subject and audience matching must be explicit; a valid signature does not imply a matching user or product.
- Replay-sensitive activation and subject-session operations use nonces/challenges and server-side state. Exact-proof idempotency is narrowly bounded; copied proof material remains a short-lived bearer artifact for its bound context.
- Device binding must rely on proof of possession of a device key; hardware properties are supplementary signals.
- Revocation freshness must be enforced against an independently configured provider: bind evidence to the exact revocation reference/license/issuer, reject future or stale checks, and require an unexpired status. The default maximum status age is five minutes, with a 24-hour hard cap.
- Unknown critical extensions must fail closed unless a trusted host evaluator recognizes the namespace and successfully evaluates the exact signed extension value in verifier-derived context; non-critical unknown extensions may be ignored.
- Offline and revocation freshness trade-offs must be documented and configurable, never silently assumed.

## 5. Threats and mitigations

| Threat | Planned mitigation | Residual limitation |
|---|---|---|
| Payload tampering | Canonical payload authenticated by issuer signature | Does not prevent patching client verification code |
| Forged issuer | Independently configured trusted issuer keys/delegation | Trust provisioning can itself be compromised |
| Embedded-key substitution | Resolve issuer trust independently; bind subject public keys under the issuer signature and validate proof of possession | Resolver, issuer account enrollment, and application config must be protected |
| Private-key leakage in license | Public-key-only schema; strict allowlist; reject secret-bearing fields; never serialize unlocked Majik Key exports | Parser/serializer bugs or unsafe extensions could still leak secrets if not tested |
| Recipient mnemonic theft during issuer provisioning | Make recipient-side key generation the default; isolate the opt-in sensitive result; restrict access, avoid persistence/logging, and reveal only through a recipient-authenticated one-time channel; do not send plaintext phrases by email | The publisher's provisioning process temporarily has custody and can potentially reconstruct the recipient key; JavaScript cannot guarantee zeroization of copied strings |
| Mnemonic leakage through email, banner, analytics, or logs | Email sends only a one-time claim link; reveal in an authenticated session with re-authentication; exclude secrets from URLs, analytics, telemetry, support tools, crash reports, shell args, and logs | Compromised recipient accounts/devices or screenshots can still expose the phrase |
| Activation bypass | Signed activationPolicy; require a separate activation-authority-signed receipt bound to the exact license and subject; independently verify authority and freshness | Offline clients cannot enforce global one-time use, live seat counts, or immediate revocation without trusted online state |
| Unowned or substituted subject public key | Authenticate the publisher account, issue a one-time subject-key challenge, and verify the required Majik Signature proof before issuer binding | Proves key control at enrollment, not legal identity or exclusive ownership |
| Replayed/relayed subject proof | Fresh nonce, purpose/context binding, short expiry, one-time challenge ID, and server-side consumption | A key owner may intentionally relay a live challenge; fully offline clients cannot enforce global one-time use |
| Subject substitution | Issuer-signed subject binding; expected account/key check | Account recovery and key replacement require policy |
| License sharing | Account binding, device-key binding, activation limits | Keys can be exported if platform storage is weak; collusion remains possible |
| Signature stripping | Required signer policy and exact role/count checks | Optional acceptance policy is intentionally weaker |
| Algorithm downgrade or signature-component stripping | Issuer-first `algorithms.mode: issuer` policy; exact set bound by the issuer policy commitment; verify every required component | Issuer can intentionally choose a weak or experimental set; verifier/publisher policy must assess suitability |
| Unsupported or missing signer key | Resolve every selected ID from Majik Signature's registry and require matching Majik Key keypairs before signing | Some users may not have all issuer-required keypairs; issuance/acceptance must fail rather than downgrade |
| Expired signature accepted | Map `validity.expiresAt` to every required signature's signed `validUntil`; reject expired records and mismatches | Offline verification still depends on a trustworthy time source |
| Missing, altered, or recomputed envelope seal | Require V2 seal presence/integrity and a separate issuer-signed finalization attestation over the exact sealed-envelope digest; match `sealedBy` to trusted issuer and independently verify all signatures/policies | V2 seal alone is an unkeyed integrity commitment, not physical write protection; the issuer attestation prevents an attacker from changing/recomputing the seal without the issuer key |
| JSON/CBOR ambiguity | Strict parsers, duplicate-key rejection, deterministic canonicalization | Parser implementation must be tested across runtimes |
| Resource exhaustion | Byte, count, string, depth, and signature-count limits | Applications must still limit concurrency and frequency |
| Replay | Challenge nonce, expiry, server-side activation state | Offline operation cannot provide immediate global replay prevention |
| Clock rollback | Signed validity plus trusted time/lease policy | Fully offline clients cannot reliably know current wall-clock time |
| Revocation bypass | Independently configured `RevocationProvider`; exact reference/license/issuer binding, five-minute default maximum age (24-hour cap), and status-expiry checks | Provider authentication is a host responsibility; offline clients cannot obtain fresh status without an explicit short lease policy |
| Device spoofing | Resolve an active subject-scoped device registration; enforce the issuer allowlist; verify a fresh device-domain signature and atomically consume its bound challenge; use attestation only as supplementary evidence | Exported/cloned keys, compromised OS/process, registry compromise, relay, and weak platform storage may still impersonate a device |
| Local guard bypass | `protect()` as defense in depth; server-side authorization | A hostile user controlling the process can patch local enforcement |
| Issuer key compromise | Offline root, delegated keys, rotation and revocation | Already-issued offline licenses may remain usable until expiry/refresh |

The V1 verifier treats `RevocationProvider` as a trusted host integration, not as a self-authenticating response. It validates the provider result's `revocationId`, license ID, issuer ID, status value, `checkedAt` age, and `expiresAt`; a provider returning `good` for another reference or an old status cannot activate the license.

Critical extension processing follows a fail-closed compatibility rule: if an extension is marked critical, the verifier requires an injected trusted `CriticalExtensionEvaluator` to recognize its namespace and successfully evaluate the exact extension value. A namespace allowlist alone does not prove the policy was applied, and support is never inferred from the untrusted license file.

## 6. Device identity policy

The SDK now enforces registered-device session proof for `deviceBindingPolicy.mode === "registered-key"`. It resolves the full public-key descriptors, signer ID, exact all-required algorithm set, and active/retired/revoked status through an independently injected `DeviceKeyRegistryProvider` scoped to the authenticated subject. A fingerprint or device ID is only a selector and never proof. If the signed license contains `allowedFingerprints`, the resolved active registration must match one exactly. An omitted allowlist still requires an active subject-scoped registry record.

Each device-session proof covers the exact finalized-license and canonical-payload digests, issuer/key, subject, one audience, registry device ID, signer ID, digest of the complete sorted public-key descriptor set, device fingerprint, registry algorithm set, purpose, fresh 32-byte nonce, challenge ID, challenge times, and proof timestamp under `MJKLIC:DEVICE-SESSION:V1`. Challenge lifetime is at most five minutes. The SDK verifies the detached V2 signature and exact algorithm set before calling `DeviceProofStateProvider` to atomically consume the challenge. Idempotency is accepted only when the provider confirms the exact same proof digest and complete context while fresh. The SDK ships the provider contract, not a production database; production storage must be durable and shared across workers.

The device signing key should remain in platform-protected, preferably non-exportable storage where available. The SDK exposes a `DeviceProofSigningProvider` contract, but does not ship platform keystore adapters. Platform attestation is supplementary and only meaningful when independently rooted, fresh, and bound to the same challenge and key. Device proof does not prove legal identity, physical presence, exclusive hardware ownership, or trustworthiness of a compromised OS/process. Subject-session proof, activation receipt, and recipient acceptance are separate purposes and cannot substitute for device proof.

### Finalized-license integrity boundary

A final license must be sealed only after all required signers have completed their work. Unsealed documents remain pending and cannot be activated. The V2 seal detects changes to the committed signature-envelope state and the V2 API refuses further signature appends after sealing, but it is a hash-based commitment rather than a secret-key signature or operating-system write lock. Therefore every final license also carries a separate issuer-signed finalization attestation over the canonical digest of the exact sealed envelope and license context. This attestation prevents an attacker from changing the seal timestamp or recomputing a replacement seal without the issuer key. The verifier MUST validate the seal, the finalization attestation, the trusted issuer signature, exact issuer-selected algorithm set, all acceptance requirements, signed expiry, subject binding, and every security-relevant payload claim. The `sealedBy` value is accepted only when it matches the independently trusted issuer signer.

Optional outer-document LicenseMetadata is the deliberate exception to the finalized-license immutability rule: it is unsigned presentation data and may be replaced or removed without changing the signed payload, envelope seal, or finalization attestation. Treat every such value as attacker-controlled, including an issuer display name; resolve issuer identity only from `payload.issuer` against independently configured trust. No verifier or runtime authorization decision may depend on metadata.

A finalized license must not be edited to implement a price change, entitlement change, algorithm change, subject change, or extension update. The issuer creates a new license ID and signs/seals a replacement; revocation or supersession metadata links the old and new grants.

### Subject/account key proof of possession

The implemented V1 profile is specified in [the subject-key enrollment design](superpowers/specs/2026-12-23-subject-enrollment-proof-v1-design.md). It binds a one-time challenge to the configured issuer/key, license ID, authenticated subject, exact audience set, complete proposed public-key set and digest, fingerprint, and required algorithms. The proof uses a 32-byte nonce, a maximum five-minute lifetime, and the dedicated `MJKLIC:SUBJECT-ENROLLMENT:V1\0` domain; the issuer consumes state only after signature verification and generates enrollment provenance itself. The design applies to every embedded key binding, not only bindings under `subjectProofPolicy: enrollment`.

**Implementation status:** `MajikLicenseIssuerV1Service.issue()` now refuses to sign a new license containing any subject-key binding without a matching detached enrollment proof. It reconstructs the canonical statement from the immutable draft, verifies every issuer-selected algorithm component against the exact embedded public descriptors, consumes challenge state only after signature verification, and writes enrollment provenance itself. Challenge preparation is available through the issuer facade and returns challenge data only. The host still authenticates the account/subject and must provide durable, shared, concurrency-safe challenge state; an in-memory provider is test-only.

A subject key binding must be established through an authenticated enrollment flow. The publisher first authenticates the subject/account, then issues a fresh challenge bound to the subject, audience, key fingerprint, key IDs/algorithms, purpose, and expiry. The client unlocks its Majik Key locally and signs the canonical challenge through the Majik Signature adapter. The issuer verifies all required signature components against the proposed public keys before placing the binding in the issuer-signed license payload.

The license may contain public keys and fingerprints, but MUST NOT contain private signing keys, private KEM/key-agreement keys, seeds, mnemonics, recovery phrases, passphrases, unlocked Majik Key account exports, or derived secrets. A proof response is transient; the durable file contains only public key data and the issuer's signed binding/attestation.

When activationPolicy is required, the activation authority validates a fresh nonce-based proof from the recipient key and includes the resulting complete public binding and fingerprint in the existing signed receipt for the exact license and subject. It may verify an issuer-authenticated existing binding or perform authenticated first-time enrollment under publisher policy. The first-time path requires host account authentication, zero issuer-signed bindings for the selected subject, a 32-byte nonce, a key-set digest and exact recipient algorithm set bound to the challenge, and a proof under the dedicated activation-enrollment domain. The authority verifies the transient proof before signing; that proof is not embedded in the receipt. The SDK verifier derives first-time eligibility from the issuer-signed payload and consumes state only after validating the trusted authority signature and exact receipt bindings. Existing mismatched bindings never fall back. The host remains responsible for authentication and durable challenge storage. Separately, subjectProofPolicy may require fresh proofs for ongoing sessions. Online verifiers must reject expired or previously consumed challenge IDs. A valid proof means the client controlled the corresponding private signing key at that moment. It does not independently prove a legal identity, exclusive ownership, or prevent relay; those claims require trusted account enrollment and operational controls.

Majik Envelope is not a default requirement for signing-key possession. An optional encrypted challenge can be added only when a publisher specifically needs to test access to ML-KEM/X25519 decryption private keys. The verifier still needs an authenticated response and replay controls; encrypting a nonce alone does not authenticate the recipient to the issuer.

OS version, architecture, CPU model, motherboard information, disk identifiers, and similar attributes may be included as optional risk signals or attestation evidence. They are not cryptographic secrets and must not be represented as unforgeable identity. Hashing an attacker-controlled hardware identifier does not make it trustworthy.

## 7. Recovery-secret handling boundary

The dedicated issuer-generated recipient-key workflow is a deliberate exception to the normal rule that SDK results do not expose key material. It must return a distinct sensitive result type and must not attach the mnemonic to MajikLicense, a proof bundle, JSON/CBOR output, generic adapter results, logs, CLI output, or activation receipts. The publisher must disclose that it temporarily has custody of the key and must use a recipient-authenticated one-time reveal mechanism. Email notifications may link to the reveal flow but must not contain the plaintext phrase. This flow is less isolated than recipient-side generation and should not be recommended for high-assurance key custody.

## 8. `protect()` security boundary

`protect()` only gates callbacks routed through the returned wrapper. It cannot prevent the application from being patched, the wrapper from being removed, the underlying callback from being called directly, or verification methods from being monkey-patched. It must never be marketed as maximum or tamper-proof protection.

Publishers should:

- Use `protect()` to centralize entitlement checks at feature/action boundaries.
- Avoid relying on it as the only control for valuable server-side resources.
- Enforce high-value operations on a trusted backend.
- Use short-lived authorization leases/challenges for sensitive offline-capable actions.
- Treat runtime integrity and anti-debugging controls as supplementary and platform-specific.

## 9. Error and logging policy

- Invalid files and failed verification must fail closed by default for protected entitlements.
- Network unavailability must follow an explicit offline/grace policy.
- Error objects should carry stable codes and bounded, non-sensitive context.
- Do not log private keys, recovery phrases, raw device identifiers, full subject records, or unbounded attacker-controlled input.
- Treat the dedicated provisioning response as a credential: do not log, persist in ordinary databases, send in email bodies, include in URLs, or forward to analytics/crash tooling.
- Avoid distinguishable error behavior that leaks unnecessary trust or account details to untrusted callers.

## 10. Security review gates

Before stable release, review canonicalization, parser behavior, signer-role policy, trust provisioning, key rotation, device proof, offline validity, revocation freshness, and app integration. Run adversarial tests and independent review of cryptographic integration. Repository tests are necessary but are not a substitute for a cryptographic audit or application penetration test.


## 11. Phase 6 engineering review

The Phase 6 review checks the implemented SDK controls against parser, cryptographic, trust, activation, provisioning, runtime, and offline threats. Evidence is mapped to concrete test suites and residual risks in [docs/PHASE_6_SECURITY_REVIEW.md](PHASE_6_SECURITY_REVIEW.md).

The review preserves these distinctions:

- Deterministic, seeded mutation/property tests are regression coverage, not a sustained coverage-guided fuzzing campaign.
- A process-local activation test provider demonstrates SDK contract outcomes only. It does not prove production database transactionality, multi-worker seat reservation, or crash recovery.
- SDK recovery-material serialization tests do not verify a publisher's actual mail, reveal-page, logging, analytics, CLI, support, or crash-report integrations.
- The SDK verifies registered-device session proof and defines the registry/state-provider interfaces, but authenticated device enrollment/registration, production durable registry/replay storage, platform secure-storage adapters, and attestation verification remain host/platform responsibilities. Subject-session proof has the same production shared-state boundary.
- The repository now publishes versioned RFC 8949 deterministic-CBOR and MJKLIC V1 purpose-domain byte vectors in `test/vectors/phase6-v1-conformance-vectors.json`; these low-level vectors do not replace full canonical-payload/signature vectors or validation against a second independent MJKLIC implementation.
- Repository tests and source review do not replace independent cryptographic review or deployment penetration testing.

These limitations are release gates, not assumptions that may be inferred away from a passing SDK test.