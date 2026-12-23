# MajikLicense Issuance and Recipient-Acceptance Lifecycle

This document defines the expected end-to-end usage and lifecycle for issuing a .mjklic document, collecting recipient acceptance, provisioning a recipient key where explicitly requested, and returning a finalized license. The SDK includes concrete issuer-side V1 `issue()`, `collectAcceptance()`, `finalize()`, restricted generated-recipient-key orchestration, recipient-side `accept()` through an injected independent `IssuerTrustProvider`, the concrete V1 verifier, stateful activation receipt verification, and provider-backed lifecycle CLI handlers. Publisher trust stores, durable activation/session/enrollment replay-state databases, publisher account authentication and subject mapping, secure generated-key provider/delivery, activation-time first-key enrollment, and online device registration remain host/application responsibilities. The SDK verifies subject-session proofs through an injected state-provider contract.

## 1. Lifecycle at a glance

The workflow is deliberately issuer-first. The publisher authorizes the grant and signs it before the recipient is asked to accept it.

~~~mermaid
sequenceDiagram
    participant P as Publisher / Issuer
    participant R as Recipient Application
    participant K as Recipient Majik Key
    participant S as Majik Signature
    P->>P: Create unsigned MajikLicenseDraft
    P->>S: Sign canonical license payload
    S-->>P: Issuer signature + pending envelope
    P->>R: Send pending .mjklic
    R->>R: Verify issuer trust, audience, subject and pending state
    R->>K: Request local acceptance signing
    K-->>S: Local key handle / signing capability
    S-->>R: Recipient acceptance signature
    R-->>P: Return updated pending .mjklic
    P->>P: Verify and collect acceptance proof
    P->>P: Revalidate acceptance policy
    P->>S: Seal envelope and sign finalization attestation
    S-->>P: Finalized proof bundle
    P-->>R: Return finalized .mjklic
    R->>R: Verify finalized license and runtime policy
~~~

## 2. Lifecycle states

The states below describe the protocol workflow. They are not interchangeable and parsing a file never upgrades its state.

| State | Contents | Meaning |
|---|---|---|
| **Draft** | Normalized claims only; no issuer signature | Issuer-local issuance input. Not a license and grants no rights. |
| **Pending** | Issuer-signed payload and V2 envelope policy; zero or more valid recipient acceptance records; no seal or finalization attestation | Awaiting recipient acceptance or issuer finalization. Never active. |
| **Ready to finalize** | A pending document whose signed acceptance policy is satisfied | A derived condition, not a separate serialized state. The issuer still has to verify and finalize it. |
| **Finalized** | Complete V2 envelope seal plus separate issuer-signed finalization attestation | The issuer has closed the signature-collection phase and authenticated the exact sealed-envelope state. Finalization does not imply activation. |
| **Verified** | A finalized document that passes independent issuer trust, signature, policy, validity, audience, and subject checks | Cryptographically valid, but may still be blocked by a required activation policy. |
| **Activated** | A verified license with a separate, valid activation receipt when required | The activation requirement is satisfied for the exact subject/license. |
| **Usable** | A verified license whose activation status is `not-required` or `activated` and whose other runtime checks pass | Eligible to grant the configured entitlements. |

A finalized license can still be expired, revoked, not yet valid, issued by an untrusted issuer, or intended for another audience. Finalization is not a substitute for verification.

### State transitions

- createDraft() creates a Draft.
- issue() produces Pending when acceptance is all or threshold; for none, the issuer may immediately complete finalization and return Finalized.
- accept() creates a new immutable Pending document containing the recipient's acceptance record.
- collectAcceptance() verifies and merges one new recipient proof into the issuer's current Pending document.
- finalize() rechecks all security conditions, seals, and signs the finalization attestation.
- verify() validates a Finalized document against independent trust and runtime policy.
- activate() is a separate operation that obtains an issuer-authorized activation receipt when activationPolicy.mode === "required"; it does not modify the finalized .mjklic.
- Runtime use checks the signed activation policy and verifies the separate receipt before granting entitlements. For mode none, it skips receipt validation but still enforces every other configured policy.
- `verifyDetailed()` reports cryptographic/document validity separately from activation and usability. `verify()` may return true for a verified but not-yet-activated license; runtime entitlement helpers still deny use until `usable` is true.

Any amendment after finalization is a new license with a new license ID and explicit supersession or revocation metadata. A finalized document is never reopened for more signatures.

## 3. Security meaning of each proof

There are three distinct proof purposes:

1. **Issuer authorization:** the issuer signs the canonical license payload under MJKLIC:LICENSE-PAYLOAD:V1. This proves that the configured issuer authorized the exact claims.
2. **Recipient acceptance:** each accepting subject signs a canonical acceptance statement under MJKLIC:RECIPIENT-ACCEPTANCE:V1. This proves that the expected subject's designated key accepted the exact issuer-authenticated license context.
3. **Finalization attestation:** after acceptance is complete, the issuer signs a statement under MJKLIC:FINALIZATION:V1 that commits to the exact sealed envelope and its license context.

The first two record types are stored in the same Majik Signature V2 multi-signature envelope, but they do not sign interchangeable content. The issuer record authenticates the payload; a recipient record authenticates its purpose-specific acceptance statement. The finalization attestation is stored beside the envelope it commits to, avoiding recursive hashing.

The envelope's explicit signer allowlist restricts admission to the issuer and designated recipient signers. Its algorithms.mode = "issuer" policy makes the issuer's exact algorithm set mandatory for every later signer. The issuer's first record carries the V2 envelope-policy commitment; recipient records omit the issuer-only policyHash field. MJKLIC must still verify each record against the correct domain-separated bytes and purpose; envelope membership alone does not prove acceptance.

## 4. Acceptance eligibility and policy

When acceptancePolicy.mode is none, no recipient acceptance key is required and the envelope allowlist contains only the issuer.

When the mode is all or threshold:

- Every subject in the payload must designate one acceptance key binding using acceptanceKeyBindingFingerprint.
- That fingerprint must resolve to exactly one key binding already authenticated by the issuer-signed payload.
- The designated binding must include the complete public-key set for every algorithm selected by the issuer.
- The designated acceptance fingerprints must be unique across subjects. One signer cannot accept on behalf of two subjects.
- all requires every subject. threshold requires an integer from 1 through the subject count and counts distinct subject IDs only.
- A recipient cannot introduce a new key, algorithm, subject, entitlement, or payload claim while accepting.

The SDK's enrollment flow establishes the subject-to-key association before issuance. Account authentication is performed by the publisher's identity system; proof of possession proves control of the corresponding private signing key, not legal identity by itself.

## 5. Purpose-specific acceptance statement

Each recipient signature authenticates a deterministic statement with at least these fields:

~~~typescript
interface RecipientAcceptanceStatementV1 {
  protocolVersion: 1;
  payloadSchemaVersion: 1;
  containerVersion: 1;
  purpose: "accept-license";
  licenseId: string;
  issuerId: string;
  issuerKeyId: string;
  payloadDigest: MajikHashJSON;
  audience: string[];
  subjectId: string;
  subjectKeyFingerprint: string;
  requiredAlgorithms: string[];
  acceptedAt: string;
}
~~~

The signed bytes are:

~~~text
UTF8("MJKLIC:RECIPIENT-ACCEPTANCE:V1\0") || deterministicAcceptanceStatementBytes
~~~

payloadDigest is computed from the exact canonical issuer-signed payload. acceptedAt must equal the recipient signature record's timestamp. The verifier reconstructs the same statement from the parsed document and the record, checks that the signer fingerprint equals the subject's designated acceptance key fingerprint, and verifies every required algorithm component.

If the payload has validity.expiresAt, the recipient signature record's validUntil must equal that exact canonical timestamp. If the payload has no expiry, the record omits validUntil, matching the issuer record. Acceptance statements never contain private or secret material.

Recipient acceptance is an agreement proof. It is distinct from enrollment proof of possession, activation, and ongoing session proof. A required activation is controlled by activationPolicy and produces a separate activation receipt; subjectProofPolicy controls additional session proof requirements. None is implied by accepting the license.

### Ongoing subject session proof

When the issuer sets `subjectProofPolicy: { mode: "session", maxAgeSeconds }`, the application must authenticate the subject and request a fresh challenge through `MajikLicenseVerifier.createSubjectSessionChallenge(license, { subjectId, audience })`. Challenge issuance verifies the finalized document and every non-session gate first. The challenge-state provider must create a fresh 32-byte nonce, bind it to the exact license/issuer/subject/audience/key/algorithm context, and persist it in shared durable storage.

The subject application constructs the canonical statement with `buildSubjectSessionProofStatement()`, encodes it with `encodeSubjectSessionProofStatement()`, and signs those bytes with a local `MajikSignatureV2Adapter.signDetached()` call using `MJKLIC_V1_SUBJECT_SESSION_DOMAIN`. It passes the resulting `{ challenge, provedAt, signature }` in `VerificationOptions.subjectSessionProof`. The verifier selects the signing key only from the issuer-authenticated subject key binding, checks the exact hybrid algorithm set, signature timestamp/expiry and freshness, then consumes the challenge. A missing provider, expired challenge, invalid signature, or replay fails closed. Exact-proof repeat verification may be accepted only when the provider confirms the same proof digest and context remain active.

Session proof proves current control of the enrolled signing key; it is not a legal-identity assertion, recipient acceptance, activation receipt, or device-key proof. The publisher must still authenticate the subject and protect the durable state provider against multi-worker races.

## 6. SDK API and implementation status

The lifecycle requirements below are normative. The issuer-side TypeScript methods are implemented by MajikLicenseIssuerV1Service; recipient-side acceptance is implemented by MajikLicenseRecipientV1Service using an application-supplied independent trust provider.

### 6.1 Publisher / issuer

Configure the concrete issuer service with the publisher's local signing key, the issuer identity it is allowed to sign for, the factory/codecs, and the Majik Signature adapter. The configured issuer ID, key ID, and signing-key fingerprint must match each draft's issuer descriptor.

~~~typescript
const issuerCrypto = new MajikSignatureV2Adapter({
  signingKey: issuerKey,
  cbor,
});
const issuerService = new MajikLicenseIssuerV1Service({
  issuerId: "publisher.example",
  issuerKeyId: "publisher-signing-key-01",
  signingKey: issuerKey,
  factory,
  cbor,
  signatureAdapter: issuerCrypto,
});
const issuer = new MajikLicenseIssuer(issuerService);
~~~

`MajikLicenseIssuerV1Service` implements issuer-side `issue()`, `collectAcceptance()`, and `finalize()`. For acceptance `none`, `issue()` returns a finalized license; for `all` or `threshold`, it returns a pending license.

~~~typescript
const draft = MajikLicenseFactory.createDraft({
  schema: "MJKLIC-PAYLOAD",
  schemaVersion: 1,
  licenseId: "lic_01J...",
  issuer: {
    issuerId: "publisher.example",
    keyId: issuerKeyId,
    signerId: issuerSignerId,
  },
  audience: ["com.publisher.desktop"],
  subjects: [
    {
      subjectId: "account_123",
      identity: { type: "publisher-account", value: "account_123" },
      acceptanceKeyBindingFingerprint: recipientKeyFingerprint,
      keyBindings: [recipientKeyBinding],
    },
  ],
  entitlements: [
    { name: "export.pdf", scope: { kind: "license" }, value: true },
    { name: "sync.cloud", scope: { kind: "license" }, value: true },
    { name: "tier", scope: { kind: "license" }, value: "pro" },
  ],
  validity: {
    issuedAt: new Date().toISOString(),
    expiresAt: "2027-12-31T23:59:59.000Z",
  },
  acceptancePolicy: { mode: "all" },
  activationPolicy: { mode: "required" },
});

// First complete the enrollment proof flow in §6.1.1 for every subject key binding.
const subjectEnrollmentProofs = await publisherEnrollmentFlow.enrollEveryBinding(draft);

// The issuer verifies all proofs before signing. For all/threshold, this returns an unsealed Pending license.
const issued = await issuer.issue(draft, {
  // Omit to use Hybrid Standard (Ed25519 + ML-DSA-87).
  signaturePolicy: { algorithms: ["classic:ed25519", "pq:ml-dsa-87"] },
  subjectEnrollmentProofs,
});

const pendingBytes = issued.toBytes();
// Deliver pendingBytes to the intended recipient through the publisher's transport.
~~~

### 6.1.1 Pre-issuance subject-key enrollment

Every public `SubjectKeyBinding` in a new license must be proved before the issuer signs it, even when the signed `subjectProofPolicy` is `none`. The host first authenticates the account and maps it to the authoritative subject ID. Configure the issuer service with a `SubjectEnrollmentStateProvider`; production implementations must persist challenges in durable shared storage and atomically consume them across workers. `publisherEnrollmentFlow` in the preceding example is publisher-application orchestration, not an SDK export; it performs one challenge/sign/response round-trip per binding and returns the exact `SubjectEnrollmentProofInputV1[]` passed to `issue()`.

For each subject/key binding, the issuer prepares a fresh challenge. The client signs the SDK-generated statement with the local key handle; the issuer then verifies the detached signature and all required algorithm components before consuming the challenge.

~~~typescript
const challenge = await issuer.createSubjectEnrollmentChallenge(draft, {
  subjectId: authenticatedSubjectId,
  keyFingerprint: recipientKeyBinding.fingerprint,
  signaturePolicy: { algorithms: ["classic:ed25519", "pq:ml-dsa-87"] },
});

const proof = await createSubjectEnrollmentProofV1({
  draft,
  challenge,
  subjectId: authenticatedSubjectId,
  keyFingerprint: recipientKeyBinding.fingerprint,
  requiredAlgorithms: ["classic:ed25519", "pq:ml-dsa-87"],
  provedAt: new Date().toISOString(),
  cbor,
  signingProvider: recipientEnrollmentSigningProvider,
});

const issued = await issuer.issue(draft, {
  signaturePolicy: { algorithms: ["classic:ed25519", "pq:ml-dsa-87"] },
  subjectEnrollmentProofs: [{
    subjectId: authenticatedSubjectId,
    keyFingerprint: recipientKeyBinding.fingerprint,
    proof,
  }],
});
~~~

Supply one proof for each embedded binding; multi-subject and multi-binding drafts use separate challenges and proofs. The issuer ignores no binding and rejects missing, duplicate, unexpected, stale, mismatched, or invalid proofs. It adds `enrolledAt` and `enrollmentProofId` only after the proof passes. The original draft remains unchanged. A draft with no subject-key bindings does not require an enrollment provider. This proof does not replace acceptance, activation, or ongoing subject-session/device-session proofs.

The SDK supplies challenge and verification contracts, not account authentication or a production database. An in-memory state provider is suitable for tests only.

The issuer key and its private material remain on trusted publisher infrastructure. `recipientKeyBinding` contains public descriptors only; it is not an unlocked key export. The service builds the signer allowlist from the issuer and the exact designated acceptance binding for each eligible subject. It resolves required algorithms from Majik Signature and maps payload `validity.expiresAt` to every signature record's `validUntil`.

### 6.2 Recipient application

The recipient application authenticates its user through its own identity system, confirms the application identifier it is running, and resolves the user's locally held Majik Key. The same local key must be available to the key-binding provider and the recipient-bound Majik Signature adapter.

~~~typescript
const recipientCrypto = new MajikSignatureV2Adapter({
  signingKey: recipientMajikKey,
  cbor,
});

// The trust provider reads an application-managed trust store. It must not
// derive trusted keys from the untrusted license document.
const recipientService = new MajikLicenseRecipientV1Service({
  factory,
  cbor,
  signatureAdapter: recipientCrypto,
  issuerTrustProvider,
});
const recipient = new MajikLicenseRecipient(recipientService);

const pending = MajikLicenseFactory.parse(pendingBytes, { format: "mjklic" });
const acceptedPending = await recipient.accept(pending, {
  subjectId: authenticatedSubjectId,
  audience: "com.publisher.desktop",
  keyProvider: localMajikKeyProvider,
});

const responseBytes = acceptedPending.toBytes();
// Return responseBytes to the publisher. Never send a private key or seed.
~~~

The audience option is required and must exactly match one audience in the issuer-signed payload. The subjectId must come from the application's authenticated account context; it is not proof of legal identity by itself. keyProvider must resolve exactly one public binding for the subject's issuer-designated acceptance fingerprint. signatureAdapter must be backed by the same local Majik Key identity; the service verifies the appended signer ID and cryptographic record, so a mismatched adapter fails closed.

Before signing, the service resolves the issuer's (issuerId, keyId) through the independently configured IssuerTrustProvider. The returned trusted descriptor must match the payload identity, be active, and be valid at issuance and acceptance time. The service verifies the issuer's canonical-payload signature, exact signer allowlist and selected algorithms, plus every earlier recipient acceptance statement in the pending envelope. It refuses a changed payload, wrong application audience, unknown/retired/revoked issuer key, expired or not-yet-valid license, sealed envelope, duplicate subject acceptance, or mismatched local key binding. It then signs the purpose-specific acceptance statement using the local Majik Signature adapter and returns a new immutable pending document.

This service consumes the IssuerTrustProvider contract; the application owns the actual trust store, trust distribution, issuer key rotation/delegation and account authentication. The current recipient service requires status: active for new acceptances. Parsing a pending file alone never establishes authenticity or trust.

acceptedAt defaults to the current UTC time. A caller-supplied value must be canonical, not in the future, and inside the license validity window; it is signed into the acceptance statement and is therefore an assertion by the recipient application, not an independent trusted timestamp.

accept() checks the expected audience and subject binding but does not replace the complete Phase 4 verifier. It does not establish finalization, activation, revocation, or entitlement usability.

### 6.3 Issuer collects the response and finalizes

~~~typescript
const recipientResponse = MajikLicenseFactory.parse(
  responseBytes,
  { format: "mjklic" },
);

// Start from the issuer's current pending document. Do not replace it with
// the complete untrusted response document.
const collected = await issuer.collectAcceptance(
  issued,
  recipientResponse,
);

const finalized = await issuer.finalize(collected);
const finalBytes = finalized.toBytes();

// Return finalBytes to the recipient.
~~~

collectAcceptance() verifies that the recipient response belongs to the same license and exact issuer-signed payload, that the issuer record and envelope policy are unchanged, and that exactly one new eligible recipient proof is being contributed. The response may be based on an earlier copy of the same pending license, which permits parallel recipient signing; the issuer merges the new verified proof into its current document rather than dropping previously collected records.

finalize() does not trust a prior collection result. It independently validates the original issuer signature, each recipient acceptance statement/signature, subject uniqueness, exact algorithm set, validity, envelope policy, and signed acceptance threshold. It rejects incomplete or already sealed documents. After successful validation, it applies the issuer-only envelope seal and signs the finalization attestation over the exact sealed-envelope digest.

### 6.4 Multiple recipients and threshold acceptance

For multiple subjects, each recipient may sign the same original pending base in parallel. The publisher collects each response one at a time:

~~~typescript
const responses = await Promise.all([
  recipientA.accept(pending, { subjectId: "account_A", keyProvider: keyProviderA }),
  recipientB.accept(pending, { subjectId: "account_B", keyProvider: keyProviderB }),
]);

let currentPending = pending;
for (const response of responses) {
  currentPending = await issuer.collectAcceptance(currentPending, response);
}

const finalized = await issuer.finalize(currentPending);
~~~

A response may contribute exactly one new acceptance record. Previously collected records in the response must match the current state if present; the response cannot replace or remove current records. The collection operation rejects duplicates, conflicting replacements, changed payloads, changed issuer authorization, unexpected signer records, and responses that introduce more than one new acceptance proof. The caller should persist the latest collected pending document and use an application-level request/idempotency identifier to safely handle network retries.

For all, finalization waits for every subject. For threshold, finalization may proceed when the required number of distinct subjects has accepted. Any additional proof after finalization is rejected because the envelope is sealed.

### 6.5 Acceptance mode none

When the signed acceptance policy is none, no recipient acceptance round trip is necessary:

~~~typescript
const finalized = await issuer.issue(draftWithNoAcceptance, options);
const finalBytes = finalized.toBytes();
~~~

The issuer may seal and attest immediately after signing the payload. Its signer allowlist contains only the issuer. This says nothing about activation: the signed activationPolicy independently determines whether a receipt is required before use.

### 6.6 Issuer-generated recipient key provisioning

For publishers that require a zero-setup recipient experience, a dedicated, opt-in operation may generate the recipient's Majik Key and return the finalized license together with a separate, sensitive recovery-material response:

~~~typescript
const result = await issuer.issueWithGeneratedRecipientKey(draft, {
  subjectId: "account_123",
  recipientKeyProvisioner,
});

const licenseBytes = result.license.toBytes();
let recoveryMaterial: string;
try {
  recoveryMaterial = result.recipientProvisioning.takeRecoveryMaterial();
  await deliverThroughSeparateAuthenticatedChannel(recoveryMaterial);
} finally {
  result.recipientProvisioning.dispose();
}

// Deliver licenseBytes through the normal license channel.
~~~

The dedicated `RecipientKeyProvisioningProvider` remains separate from the standard `MajikKeyProvider`. The concrete issuer service passes the license ID, subject ID, and issuer-resolved exact algorithm set to this host-supplied provider, receives a public `SubjectKeyBinding` and one-time provider-defined recovery handle, adds only that binding to the selected subject, and uses the ordinary issuer signing/finalization path. The facade verifies the finalized license, matching fingerprint/binding, unchanged draft claims, and guards one-time recovery-material reveal and disposal. The application owns key generation, recovery-format semantics, provider-specific metadata, and authenticated recipient delivery. Only public key data is included in the license; recovery material is never included in `.mjklic`, JSON/CBOR serialization, generic adapter results, logs, or CLI arguments.

This initial convenience operation is restricted to one subject, acceptancePolicy.mode === "none", and subjectProofPolicy omitted or mode none. It cannot bypass recipient acceptance or claim enrollment/session proof for a key the recipient has not yet received. Required activation is a separate challenge/receipt flow and may prove possession of the generated key. The publisher temporarily has custody of the generated recovery secret; this is an explicit trust trade-off, not the preferred high-assurance mode. Recipient-side key generation with only the public key sent to the issuer remains the recommended default.

The publisher must deliver provider-defined recovery material separately through an authenticated recipient channel. Email should send a notice or one-time claim link, not the plaintext secret. A banner may initiate a one-time reveal only in an authenticated recipient session. The core SDK does not send email or render the banner.

### 6.7 Activation is independent of acceptance

Every V1 draft explicitly selects:

~~~typescript
activationPolicy: { mode: "none" }
// or
activationPolicy: { mode: "required" }
~~~

With none, the finalized, verified license does not require an activation receipt. With required, the finalized license remains unusable until an issuer- or delegated-authority-signed activation receipt is verified. Acceptance mode none can therefore coexist with required activation: the issuer finalizes immediately, then the recipient completes activation later.

The activation receipt is a separate signed artifact. It binds the exact finalized license digest, license ID, issuer, subject, activation authority, the full public SubjectKeyBinding and its fingerprint, unique challenge/activation IDs, and activation time. If the license already contains a subject binding, the receipt must repeat it exactly. If the key is first enrolled during activation, the receipt carries the new public key bytes as authenticated evidence. It does not alter the finalized document. The activation authority enforces replay and activation/seat limits using trusted state. A purely local flag or recipient self-signature is not sufficient to satisfy required activation.

For multi-subject licenses, activation is evaluated independently for each subject. One subject's receipt cannot activate another subject. Offline activation limitations and receipt details are specified in [ACTIVATION_AND_KEY_PROVISIONING.md](ACTIVATION_AND_KEY_PROVISIONING.md).

### 6.8 Registered-device proof-of-possession

A license whose signed payload sets `deviceBindingPolicy: { mode: "registered-key", required: true }` requires a fresh device-session proof on each verification operation that grants usability. This is distinct from subject-session proof, recipient acceptance, and activation. The device key must be registered to the authenticated subject in the publisher's trusted device registry. The fingerprint in `VerificationOptions.deviceKeyFingerprint` is only a lookup selector; it does not prove possession.

Configure the verifier with the host's independent registry and durable shared challenge-state providers:

~~~typescript
const verifierService = new MajikLicenseVerifierV1Service({
  factory,
  cbor,
  signatureAdapter: new MajikSignatureV2Adapter({ cbor }),
  issuerTrustProvider,
  deviceKeyRegistryProvider,
  deviceProofStateProvider,
});
const verifier = new MajikLicenseVerifier(verifierService);
~~~

Prepare a challenge after the verifier has checked the finalized license and every non-device gate. The local application obtains the matching public registration record from its authenticated device-registration flow and asks its platform key handle to sign the SDK-built canonical statement:

~~~typescript
const challenge = await verifier.createDeviceProofChallenge(finalizedLicense, {
  subjectId: authenticatedSubjectId,
  audience: "com.publisher.desktop",
  deviceKeyFingerprint: currentRegisteredDevice.fingerprint,
});

const deviceProof = await createDeviceProofV1({
  license: finalizedLicense,
  challenge,
  device: currentRegisteredDevice,
  subjectId: authenticatedSubjectId,
  audience: "com.publisher.desktop",
  provedAt: new Date().toISOString(),
  cbor,
  signingProvider: deviceProofSigningProvider,
});

const result = await verifier.verifyDetailed(finalizedLicense, {
  subjectId: authenticatedSubjectId,
  audience: "com.publisher.desktop",
  deviceKeyFingerprint: currentRegisteredDevice.fingerprint,
  deviceProof,
});
~~~

The client-side `currentRegisteredDevice` is public descriptor/registration data; the verifier independently re-resolves it through `DeviceKeyRegistryProvider` and reconstructs the statement from that trusted result. The helper uses the fixed `MJKLIC:DEVICE-SESSION:V1` domain, the exact registered-device algorithm set, a 32-byte nonce, and a challenge expiry no more than five minutes after issuance. The verifier checks the detached signature and exact algorithm set before asking `DeviceProofStateProvider` to atomically consume the challenge. Exact-proof idempotency is allowed only when the provider confirms the complete original context and same proof digest while still fresh. A changed proof on the same challenge fails as replay.

When both subject-session and device-session proofs are required, prepare them together to avoid either challenge helper waiting for the other proof:

~~~typescript
const challenges = await verifier.createRequiredProofChallenges(finalizedLicense, {
  subjectId: authenticatedSubjectId,
  audience: "com.publisher.desktop",
  deviceKeyFingerprint: currentRegisteredDevice.fingerprint,
});
// Sign challenges.subjectSessionChallenge and challenges.deviceChallenge independently.
~~~

The publisher owns authenticated device registration, device replacement/revocation, durable shared registry/replay storage, concurrent device-slot policy, platform key storage, and optional attestation. The SDK does not ship a production registry/database or claim that a device key/attestation makes a compromised operating system trustworthy. For runtime authorization, configure `MajikLicenseRuntime.verificationOptionsProvider` to obtain current subject/device context and fresh proof evidence for each entitlement/protected-call verification. Server-side authorization remains mandatory for high-value operations.

## 7. Mandatory issuer-side revalidation

Every document returned by a recipient is untrusted, regardless of whether the SDK originally created the pending license. The issuer must not trust client-side validation results, a serialized lifecycle flag, a signature count, or an in-memory "already checked" marker.

Before collecting a response, the issuer must verify:

- The strict parser and bounded-input rules.
- Exact license ID, payload digest, issuer ID/key ID, and canonical issuer signature.
- Envelope policy integrity, including issuer signer identity, allowlist, and issuer-selected algorithm set.
- Every existing recipient acceptance record and its purpose-specific statement.
- That the response adds exactly one new expected signer record and does not replace or alter any existing record.
- That the signer maps to exactly one subject and the selected acceptance key binding.
- That acceptedAt, validUntil, and all relevant payload validity fields are consistent.

Before finalization, the issuer repeats all checks against the complete current pending document, evaluates none / all / threshold, and confirms the document is not expired or already sealed. The issuer then seals and attests. This second verification is mandatory even if every response was accepted through collectAcceptance().

## 8. Verification and activation

The final recipient or consuming application parses the finalized file, then uses MajikLicenseVerifier with independently provisioned trusted issuer keys and the expected audience/subject context. When activationPolicy.mode === "required", the verifier also checks a separate activation receipt using an independently configured ActivationReceiptVerifier. A missing or invalid receipt does not alter the finalized file; it changes the activation status and prevents entitlement use. The detailed result distinguishes those states:

1. Strict document and version parsing.
2. Trusted issuer resolution.
3. Canonical payload and issuer signature verification.
4. Envelope signer/algorithm policy verification.
5. Recipient acceptance statement verification and acceptance-policy evaluation.
6. Expiry, not-before, subject, audience, entitlement, and constraint checks.
7. Envelope seal verification.
8. Finalization-attestation verification and exact payload/envelope/seal digest comparison.
9. Revocation, trusted-time, offline, and any configured runtime checks.

A finalized license is not automatically usable. The result contract separates document verification from activation and usability:

~~~typescript
interface VerificationResult {
  valid: boolean; // Cryptographic/document verification.
  finalized: boolean;
  activationStatus: ActivationStatus; // not-required | required | activated | invalid
  usable: boolean; // All applicable runtime gates passed.
}
~~~

A missing receipt for a required-activation license may therefore yield `valid: true`, `activationStatus: "required"`, and `usable: false`. An invalid supplied receipt yields `activationStatus: "invalid"` and `usable: false`. With activation mode none, the status is `not-required`; usability still depends on every other applicable policy. Runtime entitlement helpers and `protect()` require `usable === true`. An unsealed pending document is never active, even when its recipient acceptance policy is already satisfied.

## 9. Failure and immutability rules

The SDK must fail closed for malformed or changed payloads, untrusted issuer keys, unknown signers, wrong subject or audience, wrong acceptance purpose, duplicate acceptance, missing algorithm components, partial hybrid signatures, mismatched expiry, insufficient acceptance threshold, expired documents, missing/invalid seal, or missing/invalid finalization attestation.

A recipient cannot modify claims while accepting. A publisher cannot finalize based on a raw count of signatures. A finalized envelope cannot accept more records. Any correction, renewal, entitlement change, transfer, or other amendment creates a new license ID and uses explicit supersession/revocation semantics.

No .mjklic file, ordinary API result, or adapter result may contain issuer or recipient private keys, seeds, mnemonics, recovery phrases, passphrases, unlocked key exports, symmetric keys, or derived secrets. The sole explicit exception is the dedicated GeneratedRecipientKeyIssueResult, which exposes provider-defined recovery material through a one-time handle separately from the license for authenticated out-of-band delivery. It is sensitive publisher-custodial data and must never be serialized with the license or logged. Majik Key remains the key-management boundary; Majik Signature performs signing and verification through the SDK adapter.


## 10. Optional display-only LicenseMetadata

An issuer may attach descriptive metadata to the draft without changing the licensing claims:

~~~typescript
const draft = MajikLicenseFactory.createDraft(payload).withMetadata({
  software: {
    name: "Majik Suite",
    identifier: "com.example.majik-suite",
    version: "4.2.0",
    websiteUrl: "https://example.com/software",
  },
  issuer: {
    name: "Example Publisher",
    websiteUrl: "https://example.com",
    supportUrl: "https://example.com/support",
  },
  application: {
    name: "Majik Desktop",
    identifier: "com.example.majik-desktop",
    version: "4.2.0",
  },
  platform: {
    name: "Windows",
    version: "11",
  },
  // Application-defined fields are flat, namespaced JSON values.
  "com.example.licenseTier": "professional",
});
~~~

The metadata is stored on the outer document beside `payload` and `proofs`; it is not placed inside `draft.payload`. `software`, `issuer`, and `application` are required when metadata is present and each requires a `name`. `platform` is optional. Custom fields are typed through `LicenseMetadata<TRequired, TOptional>` at compile time; applications must validate their own custom required fields after parsing because generic type parameters are not present in a serialized file.

The SDK snapshots and bounds metadata as JSON-only display data. Built-in URL references must be absolute HTTP(S) URLs without embedded credentials and are never fetched. Metadata is unsigned and may be edited or removed by anyone holding the document. `metadata.issuer.name` is a display label, not an independently verified issuer identity. Never use metadata for issuer trust, audience, entitlements, validity, activation, subject identity, acceptance, enrollment, revocation, device proof, or authorization.

The immutable document API can replace or remove it:

~~~typescript
const relabeled = finalized.withMetadata({
  ...finalized.metadata!,
  description: "Updated display information",
});
const withoutMetadata = relabeled.withMetadata(undefined);
~~~

Changing metadata leaves the payload, proof bundle, canonical payload bytes/digest, envelope seal, and finalization attestation unchanged. JSON and deterministic-CBOR serializers preserve it as a field on the outer document. Existing documents without metadata remain valid.

For recipient flows, `accept()` carries the pending document's metadata into the response. `collectAcceptance(currentPending, recipientResponse)` intentionally takes metadata from `currentPending`, not from the recipient response, so a recipient cannot replace issuer-supplied display information while contributing an acceptance signature. `finalize()` preserves the current pending document's metadata.
