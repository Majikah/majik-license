# MajikLicense CLI

The CLI manages `.mjklic` files using the same SDK services as the TypeScript API. The executable aliases are `mjklic` and `majik-license`.

## Requirements and installation

- Node.js 22.12.0 or newer.
- Install the package:

```bash
npm install @majikah/majik-license
```

Or use it without a global install:

```bash
npx mjklic --help
```

## Commands

| Command | Purpose |
|---|---|
| `mjklic --help` | Show commands and options. |
| `mjklic draft validate <input.json>` | Validate an unsigned JSON license draft. Does not issue a license. |
| `mjklic issue <draft.json> --issuer-key <ref> --output <file.mjklic>` | Issue a pending or immediately finalized license through the host issuer provider. |
| `mjklic accept <pending.mjklic> --subject <id> --audience <id> --key <ref> --trust-store <ref> --output <response.mjklic>` | Add the authenticated recipient's acceptance signature. |
| `mjklic collect <current-pending.mjklic> <response.mjklic> --issuer-key <ref> --output <updated.mjklic>` | Verify and collect one new acceptance response. |
| `mjklic finalize <pending.mjklic> --issuer-key <ref> --output <final.mjklic>` | Recheck acceptance, seal the signature envelope, and create the finalization attestation. |
| `mjklic inspect <file.mjklic>` | Parse and display bounded document information. Output is explicitly unverified. |
| `mjklic verify <file.mjklic> --trust-store <ref>` | Verify the finalized file against independent issuer trust. |
| `mjklic entitlements <file.mjklic> --trust-store <ref>` | Display effective grants only after verification and all required runtime gates pass. |

Add `--audience <id>` and `--subject <id>` to verification/entitlement commands when those checks are required. For activation-required licenses, pass the detached receipt with `--activation-receipt <path>`. Add `--json` to supported commands for machine-readable results.

## Quick issue and verify

Create an unsigned draft file called `license-draft.json` containing a valid V1 payload. A minimal example is:

```json
{
  "schema": "MJKLIC-PAYLOAD",
  "schemaVersion": 1,
  "licenseId": "license-2026-001",
  "issuer": {
    "issuerId": "publisher.example",
    "keyId": "publisher-signing-key",
    "signerId": "REPLACE_WITH_ISSUER_KEY_FINGERPRINT"
  },
  "audience": ["com.publisher.desktop"],
  "subjects": [{ "subjectId": "customer-123" }],
  "entitlements": [
    { "name": "app.pro", "scope": { "kind": "license" } }
  ],
  "validity": {
    "issuedAt": "2026-12-23T00:00:00.000Z",
    "expiresAt": "2027-12-23T00:00:00.000Z"
  },
  "acceptancePolicy": { "mode": "none" },
  "activationPolicy": { "mode": "none" }
}
```

Replace the issuer key fingerprint, IDs, and timestamps with your actual values. Then validate, issue, and inspect:

```bash
npx mjklic draft validate ./license-draft.json
npx mjklic issue ./license-draft.json --issuer-key publisher-key --output ./customer-123.mjklic
npx mjklic inspect ./customer-123.mjklic
```

To verify a license:

```bash
npx mjklic verify ./customer-123.mjklic \
  --trust-store ./publisher-trust.json \
  --audience com.publisher.desktop \
  --subject customer-123
```

To list usable entitlements:

```bash
npx mjklic entitlements ./customer-123.mjklic \
  --trust-store ./publisher-trust.json \
  --audience com.publisher.desktop \
  --subject customer-123
```

The CLI does not treat a parsed file as trusted. The issuer public key must come from the configured trust store or trust service. `inspect` is structural only and never substitutes for `verify`.

## Configure the host provider module

Issuance, acceptance, collection, finalization, verification, and entitlement commands call host-owned integrations. Configure an ESM module and set:

**PowerShell**

```powershell
$env:MJKLIC_CLI_PROVIDER_MODULE = "C:\publisher\license-cli-provider.mjs"
npx mjklic --help
```

**macOS / Linux**

```bash
export MJKLIC_CLI_PROVIDER_MODULE=/opt/publisher/license-cli-provider.mjs
npx mjklic --help
```

The module must export `createMajikLicenseCliHandlers()` or a `handlers` object implementing all `MajikLicenseCliHandlers` methods. The recommended helper is `createLifecycleCliHandlers()` from `@majikah/majik-license/cli`.

### Provider module outline

```js
// license-cli-provider.mjs
import {
  CborXDeterministicCodec,
  StrictJsonCodecV1,
  MajikLicenseFactory,
  MajikLicenseIssuer,
  MajikLicenseIssuerV1Service,
  MajikLicenseRecipient,
  MajikLicenseRecipientV1Service,
  MajikLicenseVerifier,
  MajikLicenseVerifierV1Service,
  MajikKeyProviderAdapter,
  MajikSignatureV2Adapter,
} from "@majikah/majik-license";
import { createLifecycleCliHandlers } from "@majikah/majik-license/cli";

// These functions belong to your host application. They must resolve
// authenticated local identities and keys from secure storage.
import {
  loadIssuerKeyFromSecureStorage,
  loadSubjectKeyFromSecureStorage,
  loadIssuerTrustStore,
} from "./host-key-storage.js";

const cbor = new CborXDeterministicCodec();
const json = new StrictJsonCodecV1();
const factory = new MajikLicenseFactory({ cbor, json });

export async function createMajikLicenseCliHandlers() {
  return createLifecycleCliHandlers({
    factory,

    resolveIssuer: async ({ issuerKeyPath, issuer }) => {
      const signingKey = await loadIssuerKeyFromSecureStorage(issuerKeyPath);
      const signatureAdapter = new MajikSignatureV2Adapter({ signingKey, cbor });
      const service = new MajikLicenseIssuerV1Service({
        issuerId: issuer.issuerId,
        issuerKeyId: issuer.keyId,
        signingKey,
        factory,
        cbor,
        signatureAdapter,
      });
      return new MajikLicenseIssuer(service);
    },

    resolveRecipient: async ({ keyPath, trustStorePath }) => {
      const trust = await loadIssuerTrustStore(trustStorePath);
      const keyProvider = new MajikKeyProviderAdapter({
        resolveKey: async (subjectId) => loadSubjectKeyFromSecureStorage(keyPath, subjectId),
      });
      const signatureAdapter = new MajikSignatureV2Adapter({ cbor });
      const service = new MajikLicenseRecipientV1Service({
        factory,
        cbor,
        signatureAdapter,
        issuerTrustProvider: trust,
      });
      return {
        recipient: new MajikLicenseRecipient(service),
        keyProvider,
      };
    },

    resolveVerifier: async ({ trustStorePath }) => {
      const trust = await loadIssuerTrustStore(trustStorePath);
      const signatureAdapter = new MajikSignatureV2Adapter({ cbor });
      const service = new MajikLicenseVerifierV1Service({
        factory,
        cbor,
        signatureAdapter,
        issuerTrustProvider: trust,
      });
      return new MajikLicenseVerifier(service);
    },
  });
}
```

The three `host-key-storage.js` functions are application-specific integration points, not MajikLicense exports. Implement them with your secure key store and trusted issuer configuration. The recipient resolver must bind the requested subject to an authenticated local account; do not accept the CLI's subject argument as proof of identity. For server deployments, ensure the issuer and trust resolvers are authorized for the command's caller.

## Key generation and custody

The MajikLicense CLI does **not** generate Majik Key accounts, recovery phrases, or private-key files. That is intentional: account creation, recovery format, unlocking, and storage belong to Majik Key and the host application.

Create or import the publisher's issuer key using the Majik Key tooling/API you already trust. Store it in secure local storage or a key-management service. Configure the provider to resolve a local reference such as `publisher-key`. Then run `mjklic issue`; the issuer service signs using the resolved key handle and never accepts a password or raw private key from a command-line argument.

## License lifecycle with recipient acceptance

When the signed acceptance policy is `all` or `threshold`, use this sequence:

```bash
# Publisher creates a pending license.
npx mjklic issue ./license-draft.json --issuer-key publisher-key --output ./pending.mjklic

# Recipient signs the pending grant using the designated local subject key.
npx mjklic accept ./pending.mjklic \
  --subject customer-123 \
  --audience com.publisher.desktop \
  --key customer-key \
  --trust-store ./publisher-trust.json \
  --output ./customer-response.mjklic

# Publisher verifies and collects the response.
npx mjklic collect ./pending.mjklic ./customer-response.mjklic \
  --issuer-key publisher-key \
  --output ./collected.mjklic

# Publisher finalizes after the acceptance policy is satisfied.
npx mjklic finalize ./collected.mjklic \
  --issuer-key publisher-key \
  --output ./final.mjklic
```

For threshold acceptance, repeat the accept/collect steps for distinct eligible subjects. Collect into the latest pending file each time. A finalized license cannot accept more signatures.

## Exit behavior and output

Commands return a success or failure result. Use non-zero exit codes to stop automated delivery when an operation fails. With `--json`, parse the structured result rather than scraping display text.

Keep these distinctions in automation:

- `draft validate` confirms draft structure and field rules only.
- `inspect` confirms that the file can be parsed and displays untrusted claims.
- `verify` performs cryptographic and policy verification against configured trust.
- `entitlements` returns grants only when the verified license is finalized and usable.

## Related documentation

- [Installation guide](INSTALLATION_GUIDE.md)
- [API reference](API_REFERENCE.md)
- [Security policy](SECURITY.md)
- [MJKLIC specification](MJKLIC_SPEC.md)
