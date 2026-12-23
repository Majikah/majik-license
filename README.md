# MajikLicense

**A provider-neutral software licensing SDK and command-line tool.**

[![Developed by Zelijah](https://img.shields.io/badge/Developed%20by-Zelijah-red?logo=github&logoColor=white&style=for-the-badge)](https://thezelijah.world) ![GitHub Sponsors](https://img.shields.io/github/sponsors/jedlsf?style=for-the-badge&label=Sponsors&link=https%3A%2F%2Fgithub.com%2Fsponsors%2Fjedlsf)

![npm](https://img.shields.io/npm/v/@majikah/majik-license) ![npm downloads](https://img.shields.io/npm/dm/@majikah/majik-license) [![Socket Badge](https://badge.socket.dev/npm/package/@majikah/majik-license)](https://badge.socket.dev/npm/package/@majikah/majik-license) [![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0) ![TypeScript](https://img.shields.io/badge/TypeScript-Ready-blue)

[![IANA MJKSIG](https://img.shields.io/badge/IANA-vnd.majikah.mjklic-green?style=for-the-badge)](https://www.iana.org/assignments/media-types/application/vnd.majikah.mjklic)

**Majik Signature** is an algorithm-agile TypeScript SDK for signing and verifying content. Its V2 protocol combines classical **Ed25519** with post-quantum **ML-DSA-87 (FIPS 204)** by default, while allowing applications to select other registered signature algorithms.

Sign raw content or streams, embed signatures into supported file formats, or keep them in portable detached envelopes. The SDK also provides multi-party signing, signer policies, envelope sealing, revision chains, batch manifests, and optional trusted-timestamp integration.

[![Click here for the full API reference](https://img.shields.io/badge/Click_here_for_the_full_API_reference-EA7F05?style=for-the-badge)](./API_REFERENCE.md)

MajikLicense helps software publishers create, issue, distribute, inspect, and verify cryptographically authenticated software licenses. It supports licenses for one end user or multiple end users, configurable feature rights, recipient acceptance, activation requirements, and runtime entitlement checks.

The portable license file uses the **`.mjklic`** extension. MJKLIC V1 uses RFC 8949 core-deterministic CBOR for its binary representation; strict JSON is supported for draft input and inspection.

> **Important boundary:** MajikLicense is not a DRM guarantee, account system, payment processor, activation server, revocation service, trusted clock, or device-attestation platform. Your application must authenticate users and provide trusted storage and service-side authorization for valuable operations. Local checks and `protect()` are defense in depth, not a way to make a client application impossible to modify.

## Start here

- [Installation and implementation guide](INSTALLATION_GUIDE.md) — copy-ready setup, issuance, end-user authorization, `protect()`, product examples, and CLI walkthrough.
- [API reference](API_REFERENCE.md) — public classes, methods, types, providers, and the main integration flow.
- [CLI guide](CLI_README.md) — issue, accept, finalize, inspect, verify, and entitlement commands.
- [Security policy](SECURITY.md) — security boundaries and vulnerability reporting.
- [MJKLIC protocol specification](MJKLIC_SPEC.md) — document format and protocol rules.
- [Architecture](docs/ARCHITECTURE.md) — SDK components and trust boundaries.
- [Issuance lifecycle](docs/ISSUANCE_LIFECYCLE.md) — publisher and recipient lifecycle.
- [Activation and seats](docs/ACTIVATION_STATE_AND_SEATS.md) — activation state, seats, and durable host storage.
- [Cryptographic adapters](docs/CRYPTO_ADAPTERS.md) — Majik Key and Majik Signature integration.
- [Threat model](docs/THREAT_MODEL.md) — assumptions, threats, and mitigations.
- [Contributing](CONTRIBUTING.md) — changes and local validation.
- [Release readiness](RELEASE_READINESS.md) — first-major-release validation and external assurance gates.

## Requirements

- Node.js **22.12.0 or newer**.
- A publisher-controlled issuer key managed through Majik Key.
- Majik Signature for signature operations (installed as a package dependency).
- An application-owned source of authenticated user identity.
- Independent issuer trust configuration wherever licenses are verified.

## Install

```bash
npm install @majikah/majik-license
```

The SDK includes the `mjklic` and `majik-license` executable aliases. It also depends on `@majikah/majik-key` and `@majikah/majik-signature` for the first-party key and signature adapters.

[![Full CLI guide](https://img.shields.io/badge/Read_the_Full_CLI_Guide-EA7F05?style=for-the-badge)](./CLI_README.md)


## Quick start

The following example shows the basic publisher setup. The `loadPublisherMajikKey()` function is intentionally supplied by the host application: key creation, account unlocking, storage, and recovery belong to Majik Key and the publisher, not to the licensing document.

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
import { writeFile } from "node:fs/promises";
import { loadPublisherMajikKey } from "./publisher-keys.js";

const cbor = new CborXDeterministicCodec();
const json = new StrictJsonCodecV1();
const codecs = { cbor, json };
const factory = new MajikLicenseFactory(codecs);

const issuerKey = await loadPublisherMajikKey();

const signatureAdapter = new MajikSignatureV2Adapter({
  signingKey: issuerKey,
  cbor,
});

const issuerService = new MajikLicenseIssuerV1Service({
  issuerId: "publisher.example",
  issuerKeyId: "publisher-signing-key",
  signingKey: issuerKey,
  factory,
  cbor,
  signatureAdapter,
});

const issuer = new MajikLicenseIssuer(issuerService);
const sdk = new MajikLicense({ codecs, issuer });

const now = new Date();
const draft = sdk.createSingleUserLicenseDraft({
  licenseId: crypto.randomUUID(),
  issuer: {
    issuerId: "publisher.example",
    keyId: "publisher-signing-key",
    signerId: issuerKey.fingerprint,
  },
  audience: ["com.publisher.desktop"],
  subject: { subjectId: "customer-123" },
  entitlements: [
    { name: "editor.export", scope: { kind: "license" } },
  ],
  validity: {
    issuedAt: now.toISOString(),
    expiresAt: new Date(now.getTime() + 365 * 24 * 60 * 60 * 1000).toISOString(),
  },
  acceptancePolicy: { mode: "none" },
  activationPolicy: { mode: "none" },
});

const license = await sdk.issue(draft);
await writeFile("customer-123.mjklic", license.toBytes());
```

For full end-user verification, host-owned providers, activation, and real application examples, continue to the [installation guide](INSTALLATION_GUIDE.md).

## Core concepts

| Term | Meaning |
|---|---|
| Issuer | The publisher that creates and signs a license. |
| Subject | The authenticated person, account, or organization receiving rights. |
| Audience | The exact application or product identifier allowed to use the license. |
| Entitlement | A named right such as export, a product tier, or a usage allowance. |
| Acceptance | An optional end-user signature accepting the issuer-signed grant. |
| Activation | A separate, optional gate represented by a signed activation policy and detached receipt. |
| Verification | Checks issuer trust, signatures, validity, audience, subject, and applicable policies. |
| Usable | A separate result that indicates all required runtime gates—including activation—have passed. |

## Security notes

- Never put private keys, recovery phrases, passwords, or other secrets in a `.mjklic` file.
- Never trust an issuer key merely because it appears inside a license. Resolve it from an independently configured trust source.
- Bind a license subject to the identity authenticated by your own application.
- Use durable, shared state for activation, challenge consumption, device registration, and replay prevention.
- Treat license metadata as display-only and unsigned.
- Enforce valuable server-side operations on a trusted publisher service.

Read [SECURITY.md](SECURITY.md) before production deployment.

## Project status

The repository provides the MJKLIC V1 SDK, lifecycle facades, first-party Majik Key and Majik Signature adapters, deterministic-CBOR and strict-JSON codecs, verifier/runtime helpers, and a provider-backed CLI.

The host application must still provide the production identity, key custody, issuer trust, activation and revocation sources, durable state, device registry, and platform attestation integrations that apply to its product. The MJKLIC document specification is maintained separately in [MJKLIC_SPEC.md](MJKLIC_SPEC.md). MJKLIC V1 is implemented, but the protocol specification remains a draft pending independent interoperability evidence and external protocol review. Review [RELEASE_READINESS.md](RELEASE_READINESS.md) and the [security policy](SECURITY.md) before production adoption.

---

## License

[Apache-2.0](LICENSE) — free for personal and commercial use.

---

## Author

Developed by **Josef Elijah Fabian (Zelijah)** | [Majikah Solutions OPC](https://majikah.solutions/about)

**Developer**: [Josef Elijah Fabian](https://github.com/jedlsf)
**GitHub**: [https://github.com/Majikah](https://github.com/Majikah)
**Project Repository**: [https://github.com/Majikah/majik-license](https://github.com/Majikah/majik-license)

---

## Contact

- **Business Email**: [business@majikah.solutions](mailto:business@majikah.solutions)
- **Official Website**: [https://www.thezelijah.world](https://www.thezelijah.world)
- **Majikah Ecosystem**: [https://majikah.solutions](https://majikah.solutions)

