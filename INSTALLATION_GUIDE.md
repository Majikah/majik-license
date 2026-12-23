# Installation and implementation guide

This guide is for a software publisher integrating MajikLicense into a desktop, web, or server-backed product. It starts with a minimal setup and adds issuing, user authorization, entitlement protection, verification, and the CLI.

The snippets use TypeScript and Node.js. Replace the example publisher IDs, product audience, storage functions, and key-loading functions with the values and services owned by your application.

## 1. Install the package

Use Node.js 22.12.0 or newer.

```bash
npm install @majikah/majik-license
```

The package includes the `mjklic` and `@majikah/majik-license` command-line aliases. MajikLicense uses `@majikah/majik-key` for key identity and key operations, and `@majikah/majik-signature` for digital signatures. Those packages are installed as dependencies.

## 2. Understand the parts you provide

MajikLicense handles license construction, format validation, signing workflows, verification checks, and entitlement evaluation. Your product still owns the surrounding application services.

| Part | Who supplies it | Why it is needed |
|---|---|---|
| Publisher issuer key | Publisher, using Majik Key | Signs the license. Keep the private key under publisher control. |
| End-user identity | Your application | Maps the signed subject ID to the person who has signed in. |
| Issuer trust provider | Publisher or application backend | Supplies trusted issuer public keys independently of the license file. |
| Key provider | Host application, using Majik Key | Resolves a user's local key handle and performs signing without exporting private bytes. |
| Activation state | Publisher backend | Stores challenges, activation records, and seat reservations when activation is enabled. |
| Revocation provider | Publisher backend | Reports whether a license has been revoked and how fresh that status is. |
| Device registry / proof state | Host application or backend | Resolves enrolled devices and prevents reuse of device-proof challenges. |
| Clock and request context | Trusted host/backend | Supplies authoritative time, authenticated subject, audience, app version, and other policy context. |

**Do not use a subject ID supplied only by an untrusted client request.** Resolve it from the authenticated session on your server or from a locally authenticated account context.

## 3. Set up the SDK once

Create a shared module such as `license-sdk.ts`. The example assumes your application already has a secure way to retrieve the publisher's Majik Key.

```ts
import {
  CborXDeterministicCodec,
  StrictJsonCodecV1,
  MajikLicenseFactory,
  MajikLicense,
  MajikLicenseIssuer,
  MajikLicenseIssuerV1Service,
  MajikSignatureV2Adapter,
} from "@majikah/majik-license";
import { loadPublisherMajikKey } from "./publisher-keys.js";

export const cbor = new CborXDeterministicCodec();
export const json = new StrictJsonCodecV1();
export const codecs = { cbor, json };
export const factory = new MajikLicenseFactory(codecs);

export const issuerKey = await loadPublisherMajikKey();

export const issuerSignatureAdapter = new MajikSignatureV2Adapter({
  signingKey: issuerKey,
  cbor,
});

export const issuerService = new MajikLicenseIssuerV1Service({
  issuerId: "publisher.example",
  issuerKeyId: "publisher-signing-key",
  signingKey: issuerKey,
  factory,
  cbor,
  signatureAdapter: issuerSignatureAdapter,
});

export const issuer = new MajikLicenseIssuer(issuerService);
export const sdk = new MajikLicense({ codecs, issuer });
```

The configured publisher identity must match the issuer identity inside every draft:

- `issuer.issuerId` must match `issuerId` in the service.
- `issuer.keyId` must match `issuerKeyId` in the service.
- `issuer.signerId` must match `issuerKey.fingerprint`.

The service checks these values before issuing. A mismatch is rejected.

### Create the verifier separately

The verifier uses public verification material and an independent trust provider. The adapter must not need a private signing key.

```ts
import {
  MajikLicenseVerifier,
  MajikLicenseVerifierV1Service,
  MajikSignatureV2Adapter,
} from "@majikah/majik-license";
import { publisherIssuerTrust } from "./issuer-trust.js";

export const verificationSignatureAdapter = new MajikSignatureV2Adapter({
  cbor,
});

export const verifierService = new MajikLicenseVerifierV1Service({
  factory,
  cbor,
  signatureAdapter: verificationSignatureAdapter,
  issuerTrustProvider: publisherIssuerTrust,
});

export const verifier = new MajikLicenseVerifier(verifierService);
```

Your `publisherIssuerTrust` must implement `IssuerTrustProvider.resolve(issuerId, keyId)` and return the trusted public key record (or `undefined`). It must read from your trusted publisher configuration or key registry—not from a key embedded in the incoming license.

## 4. Choose the license settings

The draft methods accept these inputs. The table explains their practical effect and the options you can choose.

| Input | Required? | What it controls | Available choices / guidance |
|---|---:|---|---|
| `licenseId` | Yes | Unique ID for this grant. | Generate a new stable ID for each issued license, for example with `crypto.randomUUID()`. |
| `issuer` | Yes | Publisher identity and signing key identity. | Use the same issuer ID, key ID, and signer fingerprint configured in your issuer service. |
| `audience` | Yes | Which product or application may use the license. | One or more exact application IDs such as `com.publisher.photo-editor`. |
| `subject` / `subjects` | Yes | Who receives the rights. | One subject for a single-user grant; two or more for a multi-user grant. The app must match this to an authenticated user. |
| `entitlements` | Yes | Which features or quantities are granted. | Named rights with license-wide or subject-specific scope. Use stable names such as `image.export.4k`. |
| `constraints` | No | Extra limits on use. | Maximum devices, minimum/maximum app version, region allowlist, or namespaced custom limits. |
| `validity.issuedAt` | Yes | When the publisher issues the grant. | Use a canonical ISO date-time generated by a trusted clock. |
| `validity.notBefore` | No | Earliest time the license may be used. | Omit to use the issue time. |
| `validity.expiresAt` | No | Expiry time. | Omit for a perpetual license. Perpetual does not mean irrevocable. |
| `acceptancePolicy` | Yes | Whether recipients must sign acceptance. | `none`, `all`, or `threshold` with a numeric threshold. Acceptance-enabled issuance needs issuer-designated subject key bindings. |
| `activationPolicy` | Yes | Whether a separate activation step is required. | `none` or `required`. Required activation needs a trusted activation authority and host-owned state. |
| `subjectProofPolicy` | No | Whether current subject key control must be checked. | `none`, `enrollment`, or `session` with `maxAgeSeconds`. Session mode requires fresh challenge and proof state. |
| `deviceBindingPolicy` | No | Whether a registered device key is required. | `none` or `registered-key`. Registered-key mode requires a trusted registry and replay-safe proof state. |
| `revocation` | No | Where to check later revocation status. | Provide a revocation reference resolved by your trusted revocation provider. |
| `extensions` | No | Namespaced protocol extensions. | Use documented schemas; unknown critical extensions fail closed unless a trusted evaluator supports them. |
| `metadata` | No | Descriptive labels for display. | Software, publisher, application, platform, and custom display fields. This data is unsigned and never an authorization source. |

### Example of a basic single-user grant

This first example disables recipient acceptance and activation to keep the initial integration simple. You can add those policies after the publisher's identity and trust services are working.

```ts
const now = new Date();

const draft = sdk.createSingleUserLicenseDraft({
  licenseId: crypto.randomUUID(),
  issuer: {
    issuerId: "publisher.example",
    keyId: "publisher-signing-key",
    signerId: issuerKey.fingerprint,
  },
  audience: ["com.publisher.photo-editor"],
  subject: { subjectId: "customer-123" },
  entitlements: [
    { name: "photo.layers.unlimited", scope: { kind: "license" } },
    { name: "photo.export.4k", scope: { kind: "license" } },
  ],
  validity: {
    issuedAt: now.toISOString(),
    expiresAt: new Date(now.getTime() + 365 * 24 * 60 * 60 * 1000).toISOString(),
  },
  acceptancePolicy: { mode: "none" },
  activationPolicy: { mode: "none" },
});

const issuedLicense = await sdk.issue(draft);
const licenseBytes = issuedLicense.toBytes();
```

`issue()` returns a license document. Save or deliver its bytes as a `.mjklic` file. Use an authenticated delivery channel and store a copy in your publisher's records.

## 5. Issue licenses for end users

### One end user

Use `createSingleUserLicenseDraft()` or the one-call `issueSingleUserLicense()` helper:

```ts
const license = await sdk.issueSingleUserLicense({
  licenseId: crypto.randomUUID(),
  issuer: {
    issuerId: "publisher.example",
    keyId: "publisher-signing-key",
    signerId: issuerKey.fingerprint,
  },
  audience: ["com.publisher.desktop"],
  subject: { subjectId: "customer-123" },
  entitlements: [
    { name: "app.pro", scope: { kind: "license" } },
    { name: "app.export", scope: { kind: "license" } },
  ],
  validity: { issuedAt: new Date().toISOString() },
  acceptancePolicy: { mode: "none" },
  activationPolicy: { mode: "none" },
});
```

This example has no expiry because `expiresAt` is omitted. It is a perpetual grant, but your issuer can still revoke it and other signed or runtime policies still apply.

### One license document for multiple end users

Use `createMultiUserLicenseDraft()` or `issueMultiUserLicense()`. It requires at least two subjects and creates **one license document** containing those subjects.

```ts
const teamLicense = await sdk.issueMultiUserLicense({
  licenseId: crypto.randomUUID(),
  issuer: {
    issuerId: "publisher.example",
    keyId: "publisher-signing-key",
    signerId: issuerKey.fingerprint,
  },
  audience: ["com.publisher.team-editor"],
  subjects: [
    { subjectId: "customer-123" },
    { subjectId: "customer-456" },
    { subjectId: "customer-789" },
  ],
  entitlements: [
    { name: "team.collaboration", scope: { kind: "license" } },
    { name: "team.member.edit", scope: { kind: "subject", subjectId: "customer-123" } },
  ],
  validity: {
    issuedAt: new Date().toISOString(),
    expiresAt: "2027-12-31T23:59:59.000Z",
  },
  acceptancePolicy: { mode: "none" },
  activationPolicy: { mode: "none" },
});
```

A multi-subject license is not a substitute for an activation/seat system. Use the publisher's authenticated membership records to decide which person is acting, and use activation with durable shared state when you need controlled seat allocation.

### One separate license per end user

When each customer needs their own file, issue a single-user license per account. Do not place all customers into one multi-user document merely to batch the calls.

```ts
const customers = [
  { subjectId: "customer-123" },
  { subjectId: "customer-456" },
];

const licenses = await Promise.all(
  customers.map(({ subjectId }) =>
    sdk.issueSingleUserLicense({
      licenseId: crypto.randomUUID(),
      issuer: {
        issuerId: "publisher.example",
        keyId: "publisher-signing-key",
        signerId: issuerKey.fingerprint,
      },
      audience: ["com.publisher.desktop"],
      subject: { subjectId },
      entitlements: [
        { name: "app.pro", scope: { kind: "license" } },
      ],
      validity: {
        issuedAt: new Date().toISOString(),
        expiresAt: "2027-12-31T23:59:59.000Z",
      },
      acceptancePolicy: { mode: "none" },
      activationPolicy: { mode: "none" },
    }),
  ),
);
```

Persist each returned license against the authenticated customer record and deliver it to that customer.

## 6. Authorize an end user inside your app

The application must first authenticate the person. Then map that authenticated account to the `subjectId` in the license. Never trust a subject ID just because it appears in a file or came from a request body.

```ts
import { readFile } from "node:fs/promises";

const authenticatedUser = await requireSignedInUser(request);
const licenseBytes = await readFile(authenticatedUser.licensePath);
const license = factory.parseCBOR(licenseBytes);

const result = await verifier.verifyDetailed(license, {
  audience: "com.publisher.desktop",
  subjectId: authenticatedUser.licenseSubjectId,
  now: new Date().toISOString(),
});

if (!result.valid || !result.finalized || !result.usable) {
  throw new Error("This account does not have a usable license.");
}
```

The `VerificationResult` keeps separate facts:

- `valid`: applicable cryptographic, trust, and policy checks passed.
- `finalized`: the publisher completed the license finalization process.
- `activationStatus`: whether activation is not needed, required, activated, or invalid.
- `usable`: the document passed verification and all required runtime gates.

Do not authorize features from `valid` alone. Require `usable` and then check the named entitlement for the authenticated subject.

## 7. Use entitlements and `protect()`

`MajikLicenseRuntime` is an optional helper that verifies a license before returning feature rights or running a protected callback.

```ts
import { MajikLicenseRuntime } from "@majikah/majik-license";

const runtime = MajikLicenseRuntime.create({
  license,
  verifier,
  verificationOptionsProvider: async () => ({
    audience: "com.publisher.desktop",
    subjectId: authenticatedUser.licenseSubjectId,
    now: new Date().toISOString(),
  }),
});

await runtime.assertEntitlement({
  name: "photo.export.4k",
  subjectId: authenticatedUser.licenseSubjectId,
});

const exportHighResolutionImage = runtime.protect(
  async (documentId: string) => imageExporter.export4k(documentId),
  {
    name: "photo.export.4k",
    subjectId: authenticatedUser.licenseSubjectId,
  },
);

await exportHighResolutionImage("document-456");
```

Use `protect()` around a feature boundary where a fresh check is appropriate. For operations with meaningful value—cloud rendering, paid downloads, shared storage, high-value exports, or account changes—also check authorization on your server. A user who controls their own computer can modify local application code.

The `verificationOptionsProvider` is useful when proof evidence, current app version, device details, or other context must be refreshed on every check. Only pass context obtained from a trusted source.

## 8. Configure recipient acceptance when required

Acceptance is a signature from the recipient over the exact issuer-signed grant. It is separate from activation and from ongoing session proofs.

The publisher chooses one of these modes:

| Mode | Effect |
|---|---|
| `none` | The publisher's signature is sufficient to finalize the license. |
| `all` | Every subject must provide its designated acceptance signature. |
| `threshold` | The configured number of eligible subjects must accept. |

For `all` or `threshold`, the issuer must have a designated public key binding for each eligible subject. The key-to-subject relationship must be enrolled and authenticated; a publisher must not accept an arbitrary public key supplied after issuance. The issuer flow exposes `createSubjectEnrollmentChallenge()` and `issueWithGeneratedRecipientKey()`; the recipient flow uses `MajikLicenseRecipient` and a `MajikKeyProvider`. The publisher/host must supply the authenticated identity mapping and durable challenge storage.

An accepted document remains pending until the issuer collects the recipient response and finalizes it. See [issuance lifecycle](docs/ISSUANCE_LIFECYCLE.md) and [activation/key provisioning](docs/ACTIVATION_AND_KEY_PROVISIONING.md).


### 8.1 What each acceptance mode means

| Mode | Issuance result | What the issuer waits for | When it can finalize |
|---|---|---|---|
| `none` | `issuer.issue()` returns a finalized license | Nothing from the recipient | Immediately after issuer signing |
| `all` | `issuer.issue()` returns a pending license | One valid acceptance from every subject in `subjects[]` | After every distinct subject has accepted |
| `threshold` | `issuer.issue()` returns a pending license | The configured number of distinct subjects | As soon as the threshold is met |

For example, `{ mode: "threshold", threshold: 2 }` on a three-subject license means any two eligible subjects must accept. The issuer must still designate a valid acceptance key for **each** subject, even though only two signatures are required. A signer cannot accept on behalf of another subject.

`none` means there is no recipient co-signature. It does not disable activation, validity, revocation, subject-session, device, or entitlement checks. Likewise, recipient acceptance does not activate a license.

### 8.2 End-to-end `all` acceptance example

The following shows the publisher-side sequence. `publisherEnrollmentFlow.enrollEveryBinding()` is application code built around the pre-issuance challenge flow in `6.1.1; it is not an SDK method. Each recipient application must authenticate its user and use that user's locally held key.

```ts
import {
  MajikLicenseRecipient,
  MajikLicenseRecipientV1Service,
  MajikSignatureV2Adapter,
} from "@majikah/majik-license";

const allDraft = sdk.createDraft({
  licenseId: crypto.randomUUID(),
  issuer: {
    issuerId: "publisher.example",
    keyId: "publisher-signing-key",
    signerId: issuerKey.fingerprint,
  },
  audience: ["com.publisher.desktop"],
  subjects: [
    {
      subjectId: "account-A",
      identity: { type: "publisher-account", value: "account-A" },
      acceptanceKeyBindingFingerprint: recipientBindingA.fingerprint,
      keyBindings: [recipientBindingA],
    },
    {
      subjectId: "account-B",
      identity: { type: "publisher-account", value: "account-B" },
      acceptanceKeyBindingFingerprint: recipientBindingB.fingerprint,
      keyBindings: [recipientBindingB],
    },
  ],
  entitlements: [
    { name: "editor.pro", scope: { kind: "license" }, value: true },
  ],
  validity: {
    issuedAt: new Date().toISOString(),
    expiresAt: new Date(Date.now() + 365 * 24 * 60 * 60 * 1000).toISOString(),
  },
  acceptancePolicy: { mode: "all" },
  activationPolicy: { mode: "required" },
});

// Host-owned orchestration: one successful enrollment proof for every
// subject key binding included in the signed draft.
const subjectEnrollmentProofs =
  await publisherEnrollmentFlow.enrollEveryBinding(allDraft);

// This returns an unfinalized pending license for "all".
const pendingAll = await issuer.issue(allDraft, { subjectEnrollmentProofs });

const recipientA = new MajikLicenseRecipient(
  new MajikLicenseRecipientV1Service({
    factory,
    cbor,
    signatureAdapter: new MajikSignatureV2Adapter({
      signingKey: recipientKeyA,
      cbor,
    }),
    issuerTrustProvider: publisherIssuerTrust,
  }),
);

const recipientB = new MajikLicenseRecipient(
  new MajikLicenseRecipientV1Service({
    factory,
    cbor,
    signatureAdapter: new MajikSignatureV2Adapter({
      signingKey: recipientKeyB,
      cbor,
    }),
    issuerTrustProvider: publisherIssuerTrust,
  }),
);

// In production, each call happens in the corresponding authenticated
// recipient application. The key provider resolves that user's local key.
const pendingBytes = pendingAll.toBytes();
const [responseA, responseB] = await Promise.all([
  recipientA.accept(factory.parse(pendingBytes, { format: "mjklic" }), {
    subjectId: "account-A",
    audience: "com.publisher.desktop",
    keyProvider: recipientKeyProviderA,
  }),
  recipientB.accept(factory.parse(pendingBytes, { format: "mjklic" }), {
    subjectId: "account-B",
    audience: "com.publisher.desktop",
    keyProvider: recipientKeyProviderB,
  }),
]);

// Merge each independently produced recipient response into the issuer's
// current pending document. Do not replace the current document with a
// recipient-supplied response.
let collected = pendingAll;
collected = await issuer.collectAcceptance(collected, responseA);
collected = await issuer.collectAcceptance(collected, responseB);

const finalizedAll = await issuer.finalize(collected);
const finalizedBytes = finalizedAll.toBytes();
```

`MajikLicenseRecipientV1Service` verifies the pending issuer signature and independent issuer trust before signing. It checks the exact audience, authenticated subject, issuer-designated key fingerprint, acceptance policy, and previous recipient records. The returned object is a **new pending license** containing that subject's acceptance record; the recipient does not finalize the document.

`collectAcceptance()` verifies and merges exactly one new eligible acceptance response into the issuer's current pending document. It supports recipients signing the same original pending base in parallel. Persist the latest collected document and use an application-level idempotency key for retry-safe transport.

### 8.3 `threshold` example

For three eligible subjects where any two may accept, set:

```ts
acceptancePolicy: { mode: "threshold", threshold: 2 }
```

Issue the pending license and collect responses from two distinct subjects using the same sequence as `8.2. Once two different `subjectId` values have valid acceptance records, `issuer.finalize(collected)` may succeed; the third subject does not need to sign. A duplicate signature from one subject never counts as another acceptance. A threshold of less than 1, greater than the subject count, or a non-integer is invalid.

### 8.4 Expected results and failure behavior

| Operation / state | Result |
|---|---|
| Issue with `none` | Finalized `MajikLicense`; no recipient response is expected. |
| Issue with `all` or `threshold` | Pending `MajikLicense`; `isFinalized === false`. |
| Recipient `accept()` succeeds | New pending `MajikLicense` with that recipient's signed acceptance. |
| Issuer `collectAcceptance()` succeeds | Updated pending document with one additional verified acceptance. |
| `finalize()` while the policy is unmet | Rejects; an incomplete acceptance set is never finalized. |
| `finalize()` after the policy is met | Finalized `MajikLicense` with a seal and issuer finalization attestation. |

A pending document is never usable. Its detailed verification result reports `valid: false`, `finalized: false`, and `usable: false`, with `LICENSE_PENDING` under the `finalization-attestation` check. Once finalized, the verifier checks `recipient-acceptance` against the signed `none`, `all`, or `threshold` policy. Do not treat the existence of one recipient signature as satisfaction of the complete policy.

The publisher should return the finalized `.mjklic` to the recipient after successful finalization. Only then should normal final-license verification and any required activation proceed.


## 9. Configure and complete license activation

Set `activationPolicy: { mode: "required" }` when a finalized license must be activated for a particular subject before it can be used. A required activation receipt is a separate signed artifact. It does **not** mutate, reopen, or get embedded into the finalized `.mjklic` file.

### 9.1 Activation policy and ordering

| Signed policy | What happens |
|---|---|
| `activationPolicy: { mode: "none" }` | No activation receipt is required. Do not pass an activation receipt to verification. |
| `activationPolicy: { mode: "required" }` | Finalize first, then complete activation for the authenticated subject and exact finalized file, and pass the detached receipt to verification. |

Acceptance and activation are independent gates. With acceptance `all` or `threshold`, collect the required signatures and finalize before activation. With acceptance `none`, the issuer may finalize immediately and the recipient can proceed directly to activation if activation is required.

The production flow is:

1. The recipient signs in to the publisher's application. The publisher resolves `subjectId` from that authenticated account and confirms the license includes the exact application audience.
2. The host verifies the finalized license against independent issuer trust and computes the digest of the exact finalized `.mjklic` bytes.
3. The host derives an `ActivationChallengeRequest` from the verified license and trusted account/device context. It must not accept issuer, subject, license digest, key fingerprint, or seat scope blindly from the client.
4. `ActivationStateProvider.issueChallenge()` creates and persists an unpredictable, short-lived challenge and atomically reserves a seat when the configured seat policy requires one.
5. The activation authority authenticates the recipient, checks the challenge context, and signs an `ActivationReceiptV1`. For activation-time first-key enrollment, it must also verify the transient recipient proof before signing.
6. The host verifies the new receipt with `MajikLicenseActivationReceiptVerifierV1`. Receipt verification checks independent authority trust and exact license/issuer/subject/key bindings, then atomically consumes the challenge and commits the seat.
7. The host returns the detached receipt to the authenticated recipient. The application stores it separately from the `.mjklic` file and supplies it to `verifyDetailed()` on later use.

**There is no `license.activate()` convenience method or hosted activation endpoint in the SDK.** The publisher implements the authenticated activation API, challenge request construction, activation-authority signing, and persistent storage. The SDK supplies the typed request/result contracts, first-time enrollment proof helpers, receipt verifier, and final runtime gate.

### 9.2 Configure receipt verification

When your product issues `activationPolicy: { mode: "required" }` licenses, inject an activation receipt verifier into the V1 license verifier:

```ts
import {
  MajikLicenseActivationReceiptVerifierV1,
  MajikLicenseVerifier,
  MajikLicenseVerifierV1Service,
  MajikSignatureV2Adapter,
} from "@majikah/majik-license";

// Both providers are host implementations backed by trusted configuration
// and durable shared storage. The state provider is shared with the
// activation service that issues challenges.
const activationReceiptVerifier = new MajikLicenseActivationReceiptVerifierV1({
  cbor,
  signatureAdapter: new MajikSignatureV2Adapter({ cbor }),
  authorityTrustProvider,
  activationStateProvider,
});

const activationAwareVerifier = new MajikLicenseVerifier(
  new MajikLicenseVerifierV1Service({
    factory,
    cbor,
    signatureAdapter: new MajikSignatureV2Adapter({ cbor }),
    issuerTrustProvider: publisherIssuerTrust,
    activationReceiptVerifier,
  }),
);
```

`authorityTrustProvider.resolve(authorityId, keyId)` must return an independently trusted, active activation-authority key. Do not trust an authority key just because its identifier or public key appears in a receipt. The `activationStateProvider` must use the same durable state store for challenge issuance and receipt consumption across all service workers.

### 9.3 Activation endpoint: host-owned orchestration

The following is the structure of a publisher API handler. The helper names `buildActivationChallengeRequest()` and `activationAuthorityService.createReceipt()` are **your application's code**, not MajikLicense exports. They must derive the request from the exact finalized license bytes, current authenticated subject, verified key binding, and your server-side seat policy.

```ts
const preflight = await activationAwareVerifier.verifyDetailed(finalizedLicense, {
  audience: "com.publisher.desktop",
  subjectId: authenticatedSubjectId,
});

if (!preflight.valid || !preflight.finalized) {
  throw new Error("The license is not a valid finalized grant.");
}

if (preflight.activationStatus === "not-required") {
  // This grant does not need an activation receipt, but other gates may
  // still deny use (for example, device or revocation policy).
  if (!preflight.usable) {
    throw new Error("The license does not require activation but is not currently usable.");
  }
  return { status: "not-required" as const };
}

const challengeRequest = await buildActivationChallengeRequest({
  license: finalizedLicense,
  finalizedLicenseBytes: finalizedLicense.toBytes(),
  authenticatedSubjectId,
  trustedDeviceContext,
  activationAuthority: {
    authorityId: "publisher-activation",
    keyId: "activation-signing-key",
  },
});

const challengeResult =
  await activationStateProvider.issueChallenge(challengeRequest);

if (challengeResult.status === "seat-limit-exceeded") {
  return { status: "seat-limit-exceeded" as const };
}
if (challengeResult.status !== "issued") {
  throw new Error("The activation challenge could not be issued.");
}

// This is publisher-owned code. In first-time enrollment mode it must
// verify the recipient's transient proof before signing the receipt.
const receipt = await activationAuthorityService.createReceipt({
  license: finalizedLicense,
  finalizedLicenseBytes: finalizedLicense.toBytes(),
  authenticatedSubjectId,
  challenge: challengeResult.challenge,
  recipientProof: activationRecipientProof,
});

const activated = await activationAwareVerifier.verifyDetailed(finalizedLicense, {
  audience: "com.publisher.desktop",
  subjectId: authenticatedSubjectId,
  activationReceipt: receipt,
});

if (!activated.valid || !activated.finalized || !activated.usable ||
    activated.activationStatus !== "activated") {
  throw new Error("The activation receipt was not accepted.");
}

// Store/deliver this receipt separately from finalizedLicense.toBytes().
return { status: "activated" as const, receipt };
```

The activation verifier calls `ActivationStateProvider.consumeChallenge()` after verifying the receipt. That operation must atomically compare all persisted bindings, enforce activation-ID uniqueness and seat limits, consume the challenge, and commit the seat. The exact same still-active activation tuple may return `already-active` for safe retries; a changed tuple must fail as replay or conflict.

### 9.4 Pre-enrolled keys and activation-time first-key enrollment

There are two recipient-key cases:

- **Pre-enrolled key:** the selected subject already has an issuer-signed `keyBindings` entry. The receipt must repeat that exact public binding and fingerprint. The activation host authenticates the subject and may only activate against that issuer-authorized binding.
- **First-time key:** the selected subject has no key bindings in the issuer-signed license. The activation host authenticates the subject, obtains the complete public key binding, issues a first-time challenge containing a 32-byte nonce and the candidate key-set context, and verifies a transient proof of possession before signing the receipt. First-time activation is permitted only when `acceptancePolicy` is `none` and `subjectProofPolicy` is omitted or `none`. A missing or mismatched existing issuer-signed binding never falls back to first-time enrollment.

The SDK exports `createActivationRecipientKeyProofV1()`, `verifyActivationRecipientKeyProofV1()`, and `computeActivationRecipientKeyBindingDigestV1()` for the first-time proof path. The transient proof is not placed in the final receipt. First-time challenges are limited to 300 seconds and must expire no later than the license.

### 9.5 Verification responses and what they mean

Call `verifyDetailed()` with the finalized document and the separate receipt:

```ts
const result = await activationAwareVerifier.verifyDetailed(finalizedLicense, {
  audience: "com.publisher.desktop",
  subjectId: authenticatedSubjectId,
  activationReceipt, // omit this property until activation has completed
});
```

The following are the lifecycle fields. They assume the issuer signature, audience, subject, validity, revocation, device, and other required checks pass unless the row says otherwise.

| Situation | `valid` | `finalized` | `activationStatus` | `usable` |
|---|---:|---:|---|---:|
| Activation mode `none`, no receipt supplied | `true` | `true` | `not-required` | `true` |
| Activation mode `required`, receipt not yet supplied | `true` | `true` | `required` | `false` |
| Required activation, supplied receipt is invalid or mismatched | `true` | `true` | `invalid` | `false` |
| Required activation, receipt and state checks pass | `true` | `true` | `activated` | `true` |

For a required license without a receipt, the result includes an activation issue with code `ACTIVATION_REQUIRED`. A malformed or mismatched receipt returns `activationStatus: "invalid"` and an activation issue. A license with activation mode `none` must not be given a receipt; doing so produces `UNEXPECTED_ACTIVATION_RECEIPT`.

The separation is intentional: `valid` reports the finalized document's cryptographic, trust, and claim checks; `activationStatus` reports the separate activation gate; `usable` is the authorization decision after all applicable gates. Therefore `verify()` can be `true` while a required license is still not usable. Use `result.usable`, `MajikLicenseRuntime.hasEntitlement()`, `assertEntitlement()`, or `protect()` before granting a feature.

### 9.6 Activation state outcomes

Your `ActivationStateProvider` must handle these typed outcomes:

| State result | Meaning / expected host behavior |
|---|---|
| `consumed` | New activation succeeded and the seat reservation was committed. |
| `already-active` | Idempotent retry of the exact same still-active activation tuple; accept without allocating another seat. |
| `challenge-not-found` / `challenge-expired` | Reject; ask the recipient to start a new activation attempt. |
| `challenge-binding-mismatch` | Reject and investigate the mismatched license, subject, key, authority, device, or scope. |
| `replay-detected` / `activation-id-conflict` | Reject; treat as replay or conflicting activation. |
| `seat-limit-exceeded` | Do not issue/consume an activation; report that no seat is available. |
| `seat-reservation-invalid` | Reject and reconcile the reservation in the activation store. |

Production state must use a durable, shared database with atomic transactions or equivalent uniqueness guarantees. An in-memory map or process-local mutex is suitable for tests only. Offline signatures alone cannot guarantee current global seat counts, replay resistance, or revocation freshness.


## 10. Full product examples

The following examples use the same SDK setup shown earlier. They demonstrate how a publisher can name the entitlements for three types of creative software.

### Image editing software

Issue an image editor license with high-resolution export and advanced editing features:

```ts
const imageEditorLicense = await sdk.issueSingleUserLicense({
  licenseId: crypto.randomUUID(),
  issuer: {
    issuerId: "publisher.example",
    keyId: "publisher-signing-key",
    signerId: issuerKey.fingerprint,
  },
  audience: ["com.publisher.image-studio"],
  subject: { subjectId: "customer-image-001" },
  entitlements: [
    { name: "image.layers.unlimited", scope: { kind: "license" } },
    { name: "image.export.4k", scope: { kind: "license" } },
    { name: "image.raw.develop", scope: { kind: "license" } },
    { name: "image.batch.export", scope: { kind: "license" } },
  ],
  validity: {
    issuedAt: new Date().toISOString(),
    expiresAt: "2027-12-31T23:59:59.000Z",
  },
  acceptancePolicy: { mode: "none" },
  activationPolicy: { mode: "none" },
});

// In the image editor, gate the premium export action:
import { MajikLicenseRuntime } from "@majikah/majik-license";

const imageRuntime = MajikLicenseRuntime.create({
  license: imageEditorLicense,
  verifier,
  verification: {
    audience: "com.publisher.image-studio",
    subjectId: "customer-image-001",
  },
});

const export4k = imageRuntime.protect(
  (projectId: string) => imageService.export4k(projectId),
  { name: "image.export.4k", subjectId: "customer-image-001" },
);
```

A good place for the guard is the export action itself. Keep previewing and basic editing separate if those are part of the customer's base entitlement.

### Audio editing software

Grant multitrack editing, plugin hosting, and high-quality audio export:

```ts
const audioEditorLicense = await sdk.issueSingleUserLicense({
  licenseId: crypto.randomUUID(),
  issuer: {
    issuerId: "publisher.example",
    keyId: "publisher-signing-key",
    signerId: issuerKey.fingerprint,
  },
  audience: ["com.publisher.audio-workbench"],
  subject: { subjectId: "customer-audio-001" },
  entitlements: [
    { name: "audio.tracks.unlimited", scope: { kind: "license" } },
    { name: "audio.plugins.third-party", scope: { kind: "license" } },
    { name: "audio.export.lossless", scope: { kind: "license" } },
    { name: "audio.export.high-resolution", scope: { kind: "license" } },
  ],
  validity: {
    issuedAt: new Date().toISOString(),
    expiresAt: "2027-12-31T23:59:59.000Z",
  },
  acceptancePolicy: { mode: "none" },
  activationPolicy: { mode: "none" },
});

import { MajikLicenseRuntime } from "@majikah/majik-license";

const audioRuntime = MajikLicenseRuntime.create({
  license: audioEditorLicense,
  verifier,
  verification: {
    audience: "com.publisher.audio-workbench",
    subjectId: "customer-audio-001",
  },
});

const exportLossless = audioRuntime.protect(
  (sessionId: string) => audioService.exportLossless(sessionId),
  { name: "audio.export.lossless", subjectId: "customer-audio-001" },
);
```

For a team studio, use a multi-subject license or required activation with a server-side seat store. The entitlement name describes the capability; your product decides how that capability maps to its own workflow.

### Document editing software

Grant document collaboration, advanced templates, and PDF export:

```ts
const documentEditorLicense = await sdk.issueSingleUserLicense({
  licenseId: crypto.randomUUID(),
  issuer: {
    issuerId: "publisher.example",
    keyId: "publisher-signing-key",
    signerId: issuerKey.fingerprint,
  },
  audience: ["com.publisher.document-office"],
  subject: { subjectId: "customer-docs-001" },
  entitlements: [
    { name: "document.export.pdf", scope: { kind: "license" } },
    { name: "document.templates.advanced", scope: { kind: "license" } },
    { name: "document.collaboration", scope: { kind: "license" } },
    { name: "document.version-history.extended", scope: { kind: "license" } },
  ],
  validity: {
    issuedAt: new Date().toISOString(),
    expiresAt: "2027-12-31T23:59:59.000Z",
  },
  acceptancePolicy: { mode: "none" },
  activationPolicy: { mode: "none" },
});

import { MajikLicenseRuntime } from "@majikah/majik-license";

const documentRuntime = MajikLicenseRuntime.create({
  license: documentEditorLicense,
  verifier,
  verification: {
    audience: "com.publisher.document-office",
    subjectId: "customer-docs-001",
  },
});

const exportPdf = documentRuntime.protect(
  (documentId: string) => documentService.exportPdf(documentId),
  { name: "document.export.pdf", subjectId: "customer-docs-001" },
);
```

For cloud document storage or collaboration, repeat the entitlement check in the server request that reads or changes shared content. A local app check alone is not sufficient protection for server-hosted data.

## 11. Use the CLI

The CLI validates drafts, issues and finalizes documents through a configured host provider, inspects files without trusting them, and verifies licenses against an independent trust store.

```bash
npx mjklic --help
npx mjklic draft validate ./license-draft.json
npx mjklic issue ./license-draft.json --issuer-key publisher-key --output ./customer.mjklic
npx mjklic inspect ./customer.mjklic
npx mjklic verify ./customer.mjklic --trust-store ./publisher-trust.json --audience com.publisher.desktop --subject customer-123
npx mjklic entitlements ./customer.mjklic --trust-store ./publisher-trust.json --audience com.publisher.desktop --subject customer-123
```

Issuance and verification commands require a trusted host provider module. Set `MJKLIC_CLI_PROVIDER_MODULE` to the absolute path of your ESM provider module. The provider resolves local Majik Key handles and issuer trust; it must not ask for a password or private-key bytes as a command-line argument.

**Key generation:** the MajikLicense CLI does not create Majik Key accounts or generate recovery phrases. Generate/manage the publisher key through Majik Key and your secure key-management process, then let the CLI provider resolve that local key reference. This keeps account recovery and private-key handling out of the license CLI. See [CLI_README.md](CLI_README.md) for the provider module contract and lifecycle commands.

## 12. Practical production checklist

- [ ] Use a stable issuer ID and maintain a trusted record for every issuer signing key.
- [ ] Keep issuer private keys out of application source code, license files, logs, and CLI arguments.
- [ ] Authenticate the end user before selecting the license subject.
- [ ] Check the exact application audience and subject during verification.
- [ ] Require `valid`, `finalized`, and `usable` before granting premium access.
- [ ] Use independent trust configuration; never trust a key supplied only by a license file.
- [ ] Add activation, seat, revocation, and device providers only when your product needs them, and back production state with durable shared storage.
- [ ] Repeat valuable authorization checks on your backend.
- [ ] Keep unsigned metadata separate from all security decisions.
- [ ] Test expiry, invalid signatures, revoked issuer keys, wrong audience, wrong subject, missing activation, stale challenge, and replay cases.

## Further reading

- [API reference](API_REFERENCE.md)
- [CLI guide](CLI_README.md)
- [MJKLIC specification](MJKLIC_SPEC.md)
- [Issuance lifecycle](docs/ISSUANCE_LIFECYCLE.md)
- [Activation/key provisioning](docs/ACTIVATION_AND_KEY_PROVISIONING.md)
- [Activation state and seats](docs/ACTIVATION_STATE_AND_SEATS.md)
- [Threat model](docs/THREAT_MODEL.md)
- [Security policy](SECURITY.md)
