# Security policy

MajikLicense processes signed software-license documents and integrates with cryptographic key providers. This page describes the project's security boundaries and how to report a vulnerability.

## Reporting a vulnerability

Please do not publish an unpatched vulnerability in a public issue.

Use GitHub's private vulnerability reporting or a private security advisory for this repository when that option is available. Include the affected version or commit, a clear description of the issue, the impact, and a minimal reproduction that does not contain real private keys, recovery phrases, customer data, or production license files.

Do not assume a response-time commitment. The maintainers will assess the report and coordinate any fix and disclosure with the reporter.

## Scope

Security reports are relevant to:

- Parsing and validating untrusted `.mjklic`, JSON, and CBOR input.
- Canonicalization and signature-envelope processing.
- Issuer trust resolution and signer policy enforcement.
- Recipient acceptance, activation receipts, session proofs, and device proofs.
- Replay protection, challenge freshness, revocation freshness, and seat allocation contracts.
- Secret handling in the Majik Key and Majik Signature adapters.
- CLI handling of files, provider modules, and sensitive key references.

## Security boundaries

MajikLicense is a licensing SDK and file format implementation. It is not a DRM guarantee, a complete licensing server, or an independently security-certified cryptographic protocol. It does not itself provide the publisher's account database, trusted clock, production activation/revocation API, shared challenge storage, device enrollment service, payment system, or hardware attestation service.

A local application can be modified by a person who controls the device. Runtime checks and `protect()` reduce accidental bypasses and improve application structure, but they cannot make local code unpatchable. Publishers should enforce valuable actions—such as cloud processing, shared data access, paid downloads, and account changes—on a trusted backend.

## Requirements for secure integrations

1. **Independent issuer trust.** Resolve issuer public keys from a configured trust store or trusted service. A license document cannot create its own trust anchor.
2. **Authenticated subjects.** Bind the `subjectId` used during verification to the user's authenticated account. Do not authorize based on a subject ID supplied only by a client.
3. **Secret-key custody.** Keep private keys, seeds, recovery phrases, and passphrases out of license files, source control, logs, crash reports, and command-line arguments.
4. **Separate metadata from trust.** `metadata` is unsigned display information. Never use its publisher name, URLs, software label, or custom fields for issuer trust or entitlement decisions.
5. **Durable state.** Use atomic, shared persistence for activation, seat reservation, enrollment challenges, session challenges, device registry, and replay prevention where these features are enabled.
6. **Fresh context.** Supply trusted time, application version, region, device count, and other contextual values from the host's trusted policy source.
7. **Revocation.** When required by policy, resolve revocation status from an independent source and enforce the freshness bounds.
8. **Critical extensions.** Evaluate critical extensions through a trusted evaluator. Unsupported critical extensions must fail closed.
9. **Server enforcement.** Repeat high-value authorization checks in the publisher's backend.

## Private-key and recovery-material handling

A `.mjklic` file must never contain private signing keys, secret key-agreement material, seeds, mnemonics, passphrases, unlocked account exports, symmetric keys, or derived secrets. Public key descriptors and verification proofs may appear in the document.

The optional generated-recipient-key provisioning flow can return provider-defined recovery material through a separate sensitive one-time handle. It is not part of the license. The publisher must deliver it through an authenticated, protected channel and dispose of it after use. Recipient-side key creation is preferred when appropriate.

## Verification result handling

Do not treat parsing as verification. Do not treat finalization as activation. Do not treat cryptographic validity as permission to use a feature.

Use `VerificationResult.valid`, `finalized`, `activationStatus`, and `usable` according to their separate meanings. Entitlements should only be used after the license is verified and usable for the authenticated subject and requested audience.

## Supported cryptographic integration

The first-party adapters use Majik Key for key identity/handles and Majik Signature V2 for signing and verification. Supported algorithm availability and policy are determined by the installed Majik Signature registry. Experimental algorithms require explicit opt-in; do not enable them casually in production.

## Release assurance

The repository includes unit, type-contract, CLI, lifecycle, parser-mutation, and end-to-end regression tests. These tests provide evidence for the specific cases they execute; they are not proof against all adversarial inputs and do not replace an independent cryptographic review, sustained coverage-guided fuzzing, a second protocol implementation, or production-host penetration and concurrency testing.

Before production use, review [RELEASE_READINESS.md](RELEASE_READINESS.md) and the [threat model](docs/THREAT_MODEL.md). Treat any claim of current test, coverage, dependency-audit, or interoperability status as valid only when it is tied to the exact release commit and recorded run output.

## Further reading

- [Threat model](docs/THREAT_MODEL.md)
- [Architecture](docs/ARCHITECTURE.md)
- [MJKLIC specification](MJKLIC_SPEC.md)
- [Installation guide](INSTALLATION_GUIDE.md)
- [CLI security notes](CLI_README.md)
