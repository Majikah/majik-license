# AGENTS.md — Repository guide for AI coding agents

This file is the repository-wide operating guide for AI assistants and other automated coding agents working in MajikLicense. It applies to the entire repository. Read it before changing code, tests, protocol documents, or public documentation.

## 1. Project identity

MajikLicense is a provider-neutral TypeScript SDK and CLI for creating, issuing, accepting, finalizing, serializing, inspecting, and verifying software-license documents in the `.mjklic` format.

- Package: `@majikah/majik-license`
- Module system: ESM (`"type": "module"`)
- Runtime: Node.js `>=22.12.0`
- Main implementation: `src/`
- Tests: `test/`
- Protocol specification: `MJKLIC_SPEC.md`
- Package root exports: `src/index.ts`
- CLI entry point: `src/cli.ts`; package subpath: `@majikah/majik-license/cli`

The SDK integrates with `@majikah/majik-key` and `@majikah/majik-signature`, but it must remain provider-neutral. Do not assume that Majikah is the issuer, that a publisher uses a particular account system, or that every application uses the same entitlement model.

## 2. Read the right references first

Choose references based on the work being done. Do not read every document for a small, isolated change.

| Work area | Read first |
|---|---|
| General orientation and public API | `README.md`, `API_REFERENCE.md` |
| SDK installation and integration examples | `INSTALLATION_GUIDE.md` |
| CLI behavior/provider contract | `CLI_README.md`, `src/cli.ts`, `src/cli-core/` |
| Module boundaries or cross-layer refactor | `docs/ARCHITECTURE.md` |
| Issuance, recipient acceptance, and finalization | `docs/ISSUANCE_LIFECYCLE.md`, issuer and recipient services |
| Activation, key enrollment, or seat-state changes | `docs/ACTIVATION_AND_KEY_PROVISIONING.md`, `docs/ACTIVATION_STATE_AND_SEATS.md`, `src/activation/` |
| Cryptographic adapters or algorithm policy | `docs/CRYPTO_ADAPTERS.md`, adapter contracts, relevant Majik Key/Majik Signature APIs |
| Security-sensitive behavior | `docs/THREAT_MODEL.md`, `SECURITY.md`, relevant verifier/provider code |
| Wire format, canonicalization, versioning, or proof semantics | Relevant sections of `MJKLIC_SPEC.md` and `src/protocol/v1/` |
| Contribution and validation workflow | `CONTRIBUTING.md`, `package.json` |

The source code, exported TypeScript declarations, tests, and current package scripts are authoritative for implemented behavior. Documentation may lag. When they disagree, investigate and update the relevant documentation rather than silently implementing an imagined API.

## 3. Repository map

The main implementation boundaries are:

| Path | Responsibility |
|---|---|
| `src/majik-license.ts` | Version-aware public orchestrator and protocol dispatch boundary |
| `src/index.ts` | Public package-root exports |
| `src/core/model/` | Drafts, immutable document models, and lifecycle model contracts |
| `src/core/types/` | Public domain, policy, provider, and result types |
| `src/core/validation/` | Runtime input guards and payload/document validation |
| `src/core/cbor/` | Deterministic-CBOR codec contract and implementation |
| `src/serialization/json/` | Strict JSON codec for secondary JSON input/interchange |
| `src/protocol/` | Version-neutral handler contract and strict version dispatcher |
| `src/protocol/v1/` | V1 payload semantics, canonicalization, proofs, validation, and wire mapping |
| `src/factory/` | Validated V1 construction and parsing primitives |
| `src/issuer/` | Issuance, acceptance collection, sealing, and finalization |
| `src/recipient/` | Recipient-side acceptance using independently trusted issuer identity and local key providers |
| `src/verifier/` | Detailed verification, trust resolution, proof checks, activation, and runtime policy outcomes |
| `src/activation/` | Detached activation receipt verification and challenge/seat-state contracts |
| `src/subject-enrollment/`, `src/subject-proof/`, `src/device/` | Enrollment and possession-proof statements, challenges, and provider contracts |
| `src/revocation/` | Revocation provider contracts and verifier integration |
| `src/runtime/` | Entitlement checks and protected callback helper |
| `src/adapters/majik-key/`, `src/adapters/majik-signature/` | Thin integration adapters for the external key/signature packages |
| `src/provisioning/` | Explicit recipient-key provisioning result/provider contracts |
| `src/cli-core/`, `src/cli.ts` | CLI commands, injected host handlers, and executable bootstrap |
| `test/unit/`, `test/e2e/`, `test/cli/` | Unit, lifecycle integration, end-to-end, and CLI tests |
| `test/type-contracts.test.ts` | Compile-time public API/type-contract assertions |

Keep protocol-specific semantics in the corresponding version directory. Do not move V1 canonicalization or proof rules into generic shared utilities.

## 4. Non-negotiable design and security invariants

These are architectural constraints, not optional implementation preferences.

### Versioning and parsing

1. Select exactly one protocol handler from the declared protocol, payload-schema, and container version tuple.
2. Fail closed for unknown or unsupported versions. Never retry the same bytes with an older parser or silently downgrade.
3. Keep runtime validation at every untrusted-data boundary. TypeScript types do not replace parsing, semantic validation, or input bounds.
4. Preserve strict JSON duplicate-key/prototype-sensitive-key defenses and deterministic-CBOR preflight/bounds.
5. MJKLIC V1 uses deterministic CBOR for the canonical signed payload and binary document. JSON is secondary input/interchange/inspection; never substitute JSON stringification or generic stable JSON text for the V1 signed-byte canonicalizer.

### Signatures, trust, and identity

1. Resolve issuer public keys from an independently configured `IssuerTrustProvider`. A license must never establish its own trust anchor using an embedded key.
2. Keep issuer and recipient private-key material inside their key-management providers. Pass key handles and typed signing capabilities; do not export private bytes into the SDK, document, logs, command-line arguments, or test fixtures.
3. Preserve the exact signer allowlist, purpose-specific domain separation, required algorithm set, validity timestamps, envelope seal, and detached finalization attestation.
4. Treat recipient-returned documents and all file/network input as untrusted. The issuer must verify and merge recipient acceptance responses into its own current pending document; do not blindly replace current state with a client response.
5. Do not describe proof of possession as proof of legal identity, account ownership, or exclusive control. The host authenticates the person/account; the proof demonstrates control of the relevant key.
6. Translate dependency failures into stable, safe SDK errors. Never include secrets, raw private data, or unnecessary untrusted payload fragments in error messages or logs.

### Lifecycle states are separate

Do not collapse these facts into a single `valid` boolean:

- **Parsed/structurally valid:** the input can be read and conforms to applicable structure. This does not authenticate it.
- **Cryptographically/trust valid:** required issuer, recipient, and finalization proofs and independent trust checks pass.
- **Finalized:** the issuer has sealed and attested the completed acceptance envelope.
- **Activation status:** `not-required`, `required`, `activated`, or `invalid`.
- **Usable:** all required verification, activation, validity, audience, subject, revocation, device, and proof gates pass.

A pending license is never usable. A finalized license requiring activation is not usable until its detached receipt verifies. Runtime authorization must check `VerificationResult.usable`, not merely parse success, finalization, the presence of entitlements, or `verify()` alone.

### Acceptance, activation, and session proof are distinct

- Acceptance policy `none` permits issuer-only finalization; `all` requires every subject's distinct designated acceptance signature; `threshold` requires the configured number of distinct eligible subjects.
- Acceptance is not activation. It records recipient acceptance of the exact issuer-signed grant.
- Activation is governed by the issuer-signed `activationPolicy` and uses a separate signed receipt bound to the exact finalized license bytes, issuer, subject, key, authority, and challenge state.
- Activation receipts are detached from the immutable `.mjklic`; never mutate or reopen the finalized document to store activation.
- Subject-session and device proofs establish current possession under their own policies. They do not replace acceptance or activation.
- Production activation, enrollment, subject-session, device replay/seat state must use durable shared storage and atomic state transitions. In-memory providers are test-only.

### Host-owned responsibilities

Do not invent or imply SDK-hosted services for responsibilities that belong to the publisher/application:

- User/account authentication and trusted subject mapping.
- Publisher key creation, unlocking, recovery, secure storage, and rotation.
- Independent issuer and activation-authority trust distribution.
- Authenticated activation API, activation-authority signing, durable challenge and seat services.
- Durable subject enrollment/session and device registration/replay state.
- Revocation database/status service, platform attestation, trusted clock, and account/device registry.
- Server-side authorization for valuable operations and cloud resources.

The SDK defines typed contracts and verification/integration boundaries. It does not supply a publisher database, identity provider, hosted activation endpoint, or a global online service.

### Entitlements and DRM wording

- `MajikLicenseRuntime` is a convenience and defense-in-depth boundary.
- `protect()` wraps local callbacks; it cannot stop a user who controls their device from modifying the client.
- Enforce valuable server-side operations independently on trusted publisher infrastructure.
- License metadata is unsigned and display-only. Never use it for authorization, trust, or verification.

### Critical extensions and policy

- Unknown critical extensions must fail closed.
- A `supports(namespace)` check is capability discovery only. A trusted evaluator must evaluate the exact authenticated extension and return a valid result.
- Never weaken a policy or silently ignore a required provider because a test or example becomes inconvenient.

## 5. Implementation workflow

For every task:

1. Inspect the current implementation, relevant public types/exports, tests, and documentation before editing.
2. Identify the actual public API and provider contracts. Do not invent method names, options, response fields, or service behavior.
3. Prefer the smallest coherent change. Keep shared primitives in one place and avoid duplicate validators, canonicalizers, policy evaluators, and crypto operations.
4. Preserve strict input validation, size limits, immutable document behavior, stable error codes, and fail-closed defaults.
5. Add or update tests for changed behavior. Include negative/adversarial cases for security boundaries, not only the happy path.
6. Add/update JSDoc for public exported classes, interfaces, types, enums, and methods. Explain purpose, parameters where non-obvious, result semantics, provider duties, and security-sensitive behavior.
7. Update the relevant maintained guide(s) whenever public API, CLI behavior, protocol semantics, lifecycle behavior, or security assumptions change.
8. Review the final diff for unrelated changes, stale examples, dead links, accidental generated files, and secrets.

Do not create new abstractions simply to make a one-off change look more generic. Do not add speculative future protocol versions, migration helpers, provider implementations, or public APIs without an explicit design need.

## 6. TypeScript and code style

- Preserve strict TypeScript typing. Avoid `any`, unnecessary assertions, non-null assertions, and broad unsafe casts.
- Use `unknown` at untrusted boundaries, then validate and narrow it explicitly.
- Prefer explicit, readonly public contracts and typed discriminated unions for lifecycle outcomes.
- Keep asynchronous provider operations explicit and propagate stable SDK errors.
- Avoid circular dependencies; core domain types must not depend on application facades.
- Use ESM imports with the existing `.js` specifier convention in TypeScript source.
- Follow existing formatting, naming, and test conventions. Do not reformat unrelated files.

## 7. Tests and manual validation

The repository uses TypeScript and Vitest. Useful commands from `package.json`:

```bash
npm run typecheck
npm run typecheck:test
npm run test:unit
npm run test:contracts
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

Run the narrowest relevant test first, then broaden validation when appropriate. For changes to public API types, run both `typecheck` and `typecheck:test`. For protocol/lifecycle/security changes, run the directly affected unit/integration suites and the full suite when feasible.

**Validation is currently a maintainer-run manual workflow.** Do not add GitHub Actions, CI workflows, or other automated CI infrastructure unless the maintainer explicitly asks for it. Do not claim a command passed unless it was actually executed; report skipped commands and environmental limitations clearly.

Do not remove, rename, or repurpose package scripts without checking the current repository workflow and explaining the consequence.

## 8. Documentation responsibilities

Keep the documentation set focused and complementary:

- `README.md`: concise project overview and navigation.
- `RELEASE_READINESS.md`: maintained manual validation, package publication, compatibility, and external assurance gates.
- `INSTALLATION_GUIDE.md`: copy-ready publisher/application integration and lifecycle examples.
- `API_REFERENCE.md`: exported SDK APIs, types, and provider contracts.
- `CLI_README.md`: CLI commands and host provider module contract.
- `MJKLIC_SPEC.md`: protocol/wire-format semantics and versioned requirements.
- `docs/ARCHITECTURE.md`: module boundaries and design rationale.
- `docs/ISSUANCE_LIFECYCLE.md`: issuance, recipient acceptance, collection, and finalization.
- `docs/ACTIVATION_AND_KEY_PROVISIONING.md` and `docs/ACTIVATION_STATE_AND_SEATS.md`: activation, key enrollment, durable state, and seats.
- `docs/CRYPTO_ADAPTERS.md`: Majik Key and Majik Signature adapter contracts.
- `docs/THREAT_MODEL.md` and `SECURITY.md`: threat assumptions, security guidance, and vulnerability reporting.
- `CONTRIBUTING.md`: contributor workflow and validation expectations.

Use consistent terms and copy examples from actual current APIs. Clearly label host-provided helper functions and pseudocode; never present them as package exports. Do not put temporary implementation plans, generated audit reports, or sprint checklists in the public documentation set.

## 9. Dependency, package, and release discipline

- Do not change dependency versions, package exports, binaries, Node.js engine requirements, or package metadata unless the task requires it.
- Published package identity is `@majikah/majik-license`; the CLI executable aliases remain `mjklic` and `majik-license`.
- Check `package.json` before referring to package entry points or scripts.
- Keep the root public API in sync with `src/index.ts` and the `exports` map in `package.json`.
- Check build output and declaration compatibility for public API changes.
- Do not publish, tag a release, change repository visibility, merge a PR, or alter release settings unless explicitly authorized.
- The MJKLIC V1 specification is a draft protocol specification, not a finalized external interoperability standard. Do not describe it as standardized or independently interoperable without conformance evidence.

## 10. Completion report

At the end of a task, report:

- What changed and which files were affected.
- Important design/security decisions and any host responsibilities.
- Tests and commands actually run, with results.
- Checks not run and why.
- Any known limitations, follow-up work, or API/documentation caveats.

Prefer a concise, factual report. Never claim code is tested, secure, compatible, mergeable, or release-ready without evidence.
