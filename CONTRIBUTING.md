# Contributing to MajikLicense

MajikLicense is developed through phase-gated design and implementation. Phase 1 provides the typed library scaffold and Commander CLI contracts; concrete CBOR encoding/parsing and cryptographic operations remain in later phases. The repository is provider-neutral: contributions must not assume that Majikah is the issuer or that a publisher uses a particular account, product, or entitlement system.

## Before making a change

1. Read the [README](README.md), [Master Plan](MASTERPLAN.md), [Phase 0 design decisions](docs/PHASE_0_DECISIONS.md), [MJKLIC specification](MJKLIC_SPEC.md), and the relevant architecture, lifecycle, and threat-model sections.
2. Identify the roadmap phase the change belongs to. Do not pull later-phase implementation into a documentation-baseline PR without explaining why.
3. Check the open-decision register in MJKLIC_SPEC.md and PHASE_0_DECISIONS.md. Resolve a decision only when the current phase has enough evidence; otherwise document its owner/gate and keep implementation from assuming an answer.
4. For cryptographic changes, verify the exact Majik Signature and Majik Key contracts/version being targeted. Prefer narrow adapters over duplicated primitives.

## Branches and pull requests

- Create a focused branch from main. Suggested prefixes are docs/, feat/, fix/, test/, and security/.
- Keep each pull request limited to one coherent phase deliverable or closely related set of changes.
- Use a conventional, descriptive title, for example: docs: record Phase 0 design baseline.
- Explain the motivation, design decisions, affected documents/modules, security implications, and any intentionally deferred work.
- Link related issues and pull requests when they exist. Do not merge unrelated work into the same pull request.
- Do not merge a pull request merely because it is mergeable; review the design and validation record first.

## Documentation and API changes

- Update the MJKLIC specification when wire-format, canonicalization, versioning, or proof semantics change.
- Update the architecture when module boundaries or public API responsibilities change.
- Update the threat model when trust assumptions, attack surfaces, or mitigations change.
- Update the lifecycle guide when issuance, recipient acceptance, collection, or finalization behavior changes.
- Keep the roadmap and checklist consistent with the actual completion state.
- Mark proposed API names and examples as provisional until the API-contract phase has approved their exact signatures.

## Security and privacy

- Never commit private keys, seeds, mnemonics, recovery phrases, passphrases, unlocked key exports, access tokens, production credentials, or real user secrets.
- License documents and examples must contain public verification material only.
- Treat every recipient-returned document as untrusted input. Do not weaken issuer revalidation, signer allowlists, exact algorithm requirements, expiry checks, sealing, or finalization attestation requirements for convenience.
- Do not describe proof of possession as proof of legal identity or exclusive ownership.
- Do not describe local verification, envelope sealing, or protect-style wrappers as physical write protection or an unbreakable DRM guarantee.
- Report a suspected vulnerability through a private security-reporting path rather than publishing exploit details in an ordinary issue.

## Validation expectations

Every pull request must state the validation actually performed. Do not claim a test, build, cryptographic verification, or manual review was performed unless it was actually run. The package provides `npm run typecheck`, `npm run typecheck:test`, `npm test`, `npm run test:unit`, `npm run test:contracts`, `npm run test:cli`, and `npm run build`. This Phase 1 PR adds the initial test suites but does not claim they passed; execution results must be recorded by whoever runs them.

For documentation-only changes, review consistency across the README, Master Plan, specification, architecture, lifecycle, threat model, roadmap, and checklist as applicable. For source changes, review exported declarations, TypeScript contracts, runtime compatibility, error behavior, and relevant Vitest coverage.

## CI policy

Phase 0 intentionally does not introduce GitHub Actions or another CI workflow. CI requirements, supported runtime matrix, dependency checks, and required validation jobs will be designed and reviewed in the later repository/implementation phases before workflows are added.