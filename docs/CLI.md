# MajikLicense CLI

MajikLicense provides a Commander-based command-line interface alongside its TypeScript API. The CLI is an alternate entrypoint to the same library services and adapters, not a separate licensing implementation.

## Executables

The package publishes two aliases for the same CLI:

- `mjklic`
- `majik-license`

Start with:

```sh
npx mjklic --help
npx mjklic --version
```

## Command surface and phase status

### Draft validation

```sh
mjklic draft validate ./license-draft.json
mjklic draft validate ./license-draft.json --json
```

**Operational.** Reads an unsigned JSON draft and validates it through `MajikLicenseFactory.createDraft()`. The strict JSON codec rejects duplicate object keys, prototype-sensitive keys, malformed Unicode, and unsupported numeric values. Draft validation does not issue a license, sign claims, or prove an issuer's authority.

### Issuance and recipient acceptance

```sh
mjklic issue ./license-draft.json --issuer-key ./issuer-key-ref --output ./pending.mjklic

mjklic accept ./pending.mjklic \
  --subject subject-123 \
  --audience com.publisher.desktop \
  --key ./recipient-key-ref \
  --trust-store ./publisher-trust.json \
  --output ./accepted.mjklic

mjklic collect ./pending.mjklic ./accepted.mjklic \
  --issuer-key ./issuer-key-ref \
  --output ./collected.mjklic

mjklic finalize ./collected.mjklic \
  --issuer-key ./issuer-key-ref \
  --output ./final.mjklic
```

**Phase 3 lifecycle operations are implemented.** The handlers parse drafts/documents, resolve the configured issuer or recipient context, call the existing `MajikLicenseIssuer` / `MajikLicenseRecipient` facades, and write the returned document as deterministic-CBOR `.mjklic` bytes. They do not implement signing, trust evaluation, recipient eligibility, collection, or finalization themselves.

The CLI remains provider-neutral. A host application supplies the private-key and trust-store integration through a trusted ESM provider module. Set `MJKLIC_CLI_PROVIDER_MODULE` to the absolute path of that module:

```powershell
$env:MJKLIC_CLI_PROVIDER_MODULE = "C:\\publisher\\majik-license-cli-provider.mjs"
mjklic issue .\\license-draft.json --issuer-key publisher-issuer-key --output .\\pending.mjklic
```

The module exports `createMajikLicenseCliHandlers()`. A typical module constructs the concrete SDK factory and supplies host-owned issuer, recipient, and verifier resolvers:

```typescript
import {
  CborXDeterministicCodec,
  MajikLicenseFactory,
  MajikLicenseVerifier,
  MajikLicenseVerifierV1Service,
  MajikLicenseActivationReceiptVerifierV1,
  MajikSignatureV2Adapter,
  StrictJsonCodecV1,
} from "@majikah/majik-license";
import { createLifecycleCliHandlers } from "@majikah/majik-license/cli";
import {
  resolveLocalIssuer,
  resolveLocalRecipient,
  loadIssuerTrustProvider,
  loadActivationAuthorityTrustProvider,
  loadActivationStateProvider,
  loadRevocationProvider,
  loadCriticalExtensionEvaluator,
} from "./secure-local-key-runtime.js";

const cbor = new CborXDeterministicCodec();
const factory = new MajikLicenseFactory({
  cbor,
  json: new StrictJsonCodecV1(),
});

export function createMajikLicenseCliHandlers() {
  return createLifecycleCliHandlers({
    factory,
    resolveIssuer: async ({ issuerKeyPath, issuer }) =>
      resolveLocalIssuer({ keyReference: issuerKeyPath, issuer, factory }),
    resolveRecipient: async ({
      keyPath,
      trustStorePath,
      issuer,
      subjectId,
      audience,
    }) => resolveLocalRecipient({
      keyReference: keyPath,
      trustStoreReference: trustStorePath,
      issuer,
      subjectId,
      audience,
      factory,
    }),
    resolveVerifier: async ({ trustStorePath }) =>
      new MajikLicenseVerifier(new MajikLicenseVerifierV1Service({
        factory,
        cbor,
        signatureAdapter: new MajikSignatureV2Adapter({ cbor }),
        issuerTrustProvider: await loadIssuerTrustProvider(trustStorePath),
        revocationProvider: await loadRevocationProvider(trustStorePath),
        criticalExtensionEvaluator: await loadCriticalExtensionEvaluator(),
        activationReceiptVerifier: new MajikLicenseActivationReceiptVerifierV1({
          cbor,
          signatureAdapter: new MajikSignatureV2Adapter({ cbor }),
          authorityTrustProvider: await loadActivationAuthorityTrustProvider(),
          activationStateProvider: await loadActivationStateProvider(),
        }),
      })),
  });
}
```

The `resolveLocalIssuer` host integration must return a configured `MajikLicenseIssuer` backed by the local issuer Majik Key and matching the supplied issuer descriptor. The `resolveLocalRecipient` integration must authenticate the local caller, confirm that the requested `--subject` is the caller's authenticated subject, and return a `MajikLicenseRecipient` configured with an independently sourced `IssuerTrustProvider`, plus a `MajikKeyProvider` bound to that same local subject key. The `--subject` argument is only a caller-supplied identifier; it is not authentication by itself. The provider must not build trust from key hints in the license document.

The CLI passes key and trust references to the provider module; it does not define how a host stores or unlocks keys. A provider should obtain authorization through a secure local mechanism such as an OS key store, an interactive secure prompt, or an application-managed vault. Passphrases, mnemonic phrases, private-key bytes, and unlocked key exports must never be command-line arguments or output.

The lifecycle handler factory is also available directly to applications. They may pass its result to `createProgram({ handlers })` or `main(argv, { handlers })` instead of using an environment-configured module.



**Subject-key enrollment requirement (Phase 3):** `MajikLicenseIssuerV1Service.issue()` enforces a fresh detached proof for every embedded subject key binding, regardless of `subjectProofPolicy`. A host that builds a custom CLI issue flow must configure a `SubjectEnrollmentStateProvider`, authenticate the publisher account before issuing each challenge, call `issuer.createSubjectEnrollmentChallenge(draft, { subjectId, keyFingerprint })`, create a proof with `createSubjectEnrollmentProofV1()` using the recipient's local non-exporting signing provider, and call `issuer.issue(draft, { subjectEnrollmentProofs })`. The challenge and detached proof are transient; only issuer-generated `enrolledAt` and `enrollmentProofId` metadata are added to the issued payload. Production challenge storage must be durable, shared, and atomic.

Required operation context:

- `issue` resolves an issuer service against the issuer identity in the validated draft. The SDK issuer now refuses to sign any key-bound draft without one valid enrollment proof per embedded binding. The built-in CLI handler has no interactive challenge/proof exchange or proof-input flag, so its standard `issue` command is suitable for keyless drafts; key-bound CLI workflows must use a custom host handler/issuer facade that authenticates each subject, obtains the SDK challenge, completes local signing, and supplies `subjectEnrollmentProofs` to the issuer API. Do not bypass the SDK gate or treat a supplied fingerprint as proof.
- `accept` requires the authenticated `--subject`, exact `--audience`, local `--key` reference, and independent `--trust-store` reference.
- `collect` requires `--issuer-key` so the host can resolve the issuer service that validates and merges the recipient response.
- `finalize` requires `--issuer-key` and delegates full revalidation, envelope sealing, and finalization-attestation creation to the issuer service.

Every lifecycle output is created as a new file. The CLI refuses to overwrite an existing output path; choose a new path before retrying. The process attempts to create output files with owner-only permissions where the operating system supports them.

### Inspection and verification

```sh
mjklic inspect ./final.mjklic
mjklic inspect ./final.mjklic --json
mjklic verify ./final.mjklic --trust-store ./publisher-trust.json --audience com.publisher.desktop
mjklic entitlements ./final.mjklic --trust-store ./publisher-trust.json --audience com.publisher.desktop --subject subject-123
mjklic verify ./final.mjklic --trust-store ./publisher-trust.json --audience com.publisher.desktop --subject subject-123 --activation-receipt ./activation-receipt.json
```

- `inspect` is **operational**. It parses the single-item deterministic-CBOR `.mjklic` document through `MajikLicenseFactory` and displays a bounded structural summary. The result explicitly says `verificationStatus: "unverified"`; inspection does not authenticate the issuer or verify signatures.
- `verify` is **implemented** when the host provider supplies `resolveVerifier`. It checks the issuer against independently configured trust, verifies each purpose-specific signature, the seal, and the detached finalization attestation, and reports `valid` separately from `usable`.
- `entitlements` is **implemented** through `MajikLicenseRuntime`. It displays effective grants only when the document is finalized, valid, and usable under activation, revocation, device, and constraint policy.
- Both commands support `--activation-receipt <path>` for a detached activation-receipt JSON file. The concrete verifier requires independently trusted authority keys **and** a host-provided `ActivationStateProvider`; it verifies the signature and then consumes the matching challenge through that provider.
- Load the state provider from a durable shared store. Its `issueChallenge()` operation must create an unpredictable, bound, single-use challenge and reserve a seat atomically; `consumeChallenge()` must atomically bind the receipt, consume the challenge, and commit that reservation. Do not use a process-local `Set`, cache, or mutex as production replay protection.
- Seat limits are loaded from trusted publisher/activation-service configuration, not from receipt fields. The provider returns an opaque `seatReference` and `activationScope` for the authority to include in the signed receipt. Expired unconsumed reservations must be reclaimed.
- The concrete verifier currently requires a pre-enrolled subject key binding in the finalized license. A receipt carrying `deviceKeyFingerprint` also requires a trusted device fingerprint in programmatic `VerificationOptions`; the current CLI does not collect that device context.
- Revocation-enabled licenses also require a host-loaded `RevocationProvider`. The verifier binds the returned status to the exact revocation reference/license/issuer, defaults to a five-minute maximum status age, caps configured age at 24 hours, and rejects stale, future-dated, expired, revoked, unknown, or mismatched statuses.
- Critical extensions require the host provider module to inject a trusted `CriticalExtensionEvaluator`. It must evaluate each exact signed extension value; a namespace allowlist is not sufficient. Without an evaluator, critical extensions fail closed.
- Issuer-delegated activation-authority chains, activation-time first-key enrollment, transfer/reactivation, and bounded offline policy remain future work. Pre-issuance subject-key proof is enforced by the SDK issuer; publisher account authentication and durable enrollment challenge storage remain host responsibilities.

## Output and exit behavior

- Pass `--json` for machine-readable command results where the command exposes the option.
- A successful operation sets exit code `0`.
- A command operation failure sets exit code `1`.
- Commander usage/argument errors set exit code `2`.
- If no provider module is configured, key lifecycle commands return `CLI_PROVIDER_NOT_CONFIGURED`; verification commands return `CLI_VERIFIER_NOT_CONFIGURED`. They never print success.
- `verify` may report a cryptographically valid but activation-pending license as `valid: true`, `usable: false`. This is not permission to use the license.
- `entitlements` fails closed unless `valid`, `finalized`, and `usable` all pass.

## Security rules

- CLI commands must call the library's factory, issuer, recipient, verifier, and runtime services. They must not implement separate licensing or cryptographic logic.
- The `.mjklic` file is CBOR-based: V1 is one RFC 8949 core-deterministic CBOR item. JSON is a secondary interchange/inspection format and an input format for unsigned drafts.
- `--issuer-key` and `--key` are local key or provider references, not passphrase or private-key-byte arguments.
- `--trust-store` is an independently configured issuer trust reference. The document cannot establish its own issuer trust.
- A provider module is executable code with the CLI process's permissions. Configure only a module that the operator trusts.
- Never put private keys, raw key bytes, seeds, mnemonics, passphrases, recovery phrases, or unlocked key exports in shell history, process arguments, CLI output, logs, URLs, or analytics.
- The issuer must explicitly select `activationPolicy: { mode: "none" }` or `activationPolicy: { mode: "required" }`. A required activation receipt is detached, bound to the exact finalized license bytes and authenticated subject, and must be checked by the host-provided activation verifier before `usable` becomes true.
- A license with a revocation reference requires a host-provided, independently trusted `RevocationProvider`; status evidence has a five-minute default maximum age and a 24-hour hard cap.
- Email notifications may contain a one-time claim link, never the plaintext recipient mnemonic.
- Inspection must clearly mark parsed data as untrusted until verification succeeds.
- No command may claim activation, validity, or successful verification unless the corresponding service operation has actually completed.
