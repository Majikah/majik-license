# Contributing to MajikLicense

Thank you for helping improve MajikLicense. The project is provider-neutral: contributions must not assume that Majikah is the issuer or that a publisher uses a particular account, product, or entitlement system.

## Before making a change

1. Read the [README](README.md), [installation guide](INSTALLATION_GUIDE.md), [API reference](API_REFERENCE.md), [security policy](SECURITY.md), and the relevant sections of the [MJKLIC specification](MJKLIC_SPEC.md).
2. Review the [architecture](docs/ARCHITECTURE.md), [issuance lifecycle](docs/ISSUANCE_LIFECYCLE.md), and [threat model](docs/THREAT_MODEL.md) before changing protocol, trust, or lifecycle behavior.
3. Check the existing public API and exported TypeScript declarations before adding new entry points. Prefer a small, typed interface over duplicating a provider or cryptographic primitive.
4. For cryptographic changes, verify the exact Majik Signature and Majik Key contracts/version being targeted. Preserve explicit algorithm requirements and fail-closed behavior.

## Branches and pull requests

- Create a focused branch from `main`. Suggested prefixes are `docs/`, `feat/`, `fix/`, `test/`, and `security/`.
- Keep a pull request limited to one coherent change or a closely related set of changes.
- Use a conventional, descriptive title, for example: `docs: clarify activation setup`.
- Explain the motivation, affected modules, security implications, and any intentionally deferred work.
- Link related issues and pull requests when they exist.
- Do not merge a pull request merely because it is mergeable; review its design and validation record first.

## Documentation and API changes

- Update [API_REFERENCE.md](API_REFERENCE.md) and the relevant JSDoc when public names, parameters, return values, or provider requirements change.
- Update [INSTALLATION_GUIDE.md](INSTALLATION_GUIDE.md) when integration steps or copy-ready examples change.
- Update [CLI_README.md](CLI_README.md) when command behavior or the provider-module contract changes.
- Update [MJKLIC_SPEC.md](MJKLIC_SPEC.md) when wire-format, canonicalization, versioning, or proof semantics change.
- Update the architecture, lifecycle, and threat-model documents when module boundaries, trust assumptions, or security mitigations change.
- Keep examples consistent with the actual exported TypeScript API. Do not invent provider behavior or imply that unsigned metadata is authenticated.

## Security and privacy

- Never commit private keys, seeds, mnemonics, recovery phrases, passphrases, unlocked key exports, access tokens, production credentials, or real user secrets.
- License documents and examples must contain public verification material only.
- Treat every recipient-returned document as untrusted input. Do not weaken issuer revalidation, signer allowlists, exact algorithm requirements, expiry checks, sealing, or finalization attestation requirements for convenience.
- Do not describe proof of possession as proof of legal identity or exclusive ownership.
- Do not describe local verification, envelope sealing, or `protect()` wrappers as physical write protection or an unbreakable DRM guarantee.
- Report a suspected vulnerability through the private process in [SECURITY.md](SECURITY.md), not in a public issue.

## Validation expectations

State exactly which checks were run. Do not claim a test, build, cryptographic verification, or manual review was performed unless it was actually run.

The package provides these useful local commands:

```bash
npm run typecheck
npm run typecheck:test
npm run test:unit
npm run test:cli
npm run test:e2e
npm run test:phase6
npm run test:fuzz
npm run test:coverage
npm test
npm run build
npm run package:smoke
npm run release:check
```

For documentation-only changes, review every modified link and code example against the current source. For source changes, review exported declarations, TypeScript contracts, runtime compatibility, error behavior, and relevant Vitest coverage.

## Release hygiene

The published package name is `@majikah/majik-license`; the CLI aliases remain `mjklic` and `majik-license`. Before publication, follow [RELEASE_READINESS.md](RELEASE_READINESS.md), run `npm run release:check` on the exact release commit, inspect `npm pack --dry-run`, and record the results. Do not claim IANA registration until the proposed media type appears in the official registry.

Keep repository documentation focused on users and contributors. Do not add temporary implementation plans, generated audit reports, or phase checklists to the public documentation set. Put stable protocol and security guidance in the relevant maintained reference document.
