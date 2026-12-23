# MajikLicense 1.0.0 release readiness

This is the maintained release checklist for the first major release of `@majikah/majik-license`. It replaces temporary phase trackers with a release-oriented record of validation and residual assurance gates.

A checked item means the evidence exists for the exact candidate commit. Do not mark an item complete because a test file exists or an earlier commit passed.

## Release identity

- Package: `@majikah/majik-license`
- Initial major version: `1.0.0`
- Module format: ESM
- Supported runtime: Node.js `>=22.12.0`
- License: Apache-2.0
- License document extension: `.mjklic`
- Proposed media type: `application/vnd.majikah.mjklic`
- IANA status: pending. Keep the IANA registry reference; do not describe the media type as assigned until the exact subtype appears in the official registry.
- Protocol status: MJKLIC V1 is implemented by this SDK, while `MJKLIC_SPEC.md` remains a draft protocol specification pending independent interoperability evidence and external review.

## Maintainer-run release validation

Run these commands from a clean checkout of the exact candidate commit. Record the commit SHA, Node.js/npm versions, date, command output, and any skipped command.

```bash
npm ci

npm run typecheck
npm run typecheck:test

npm run test:contracts
npm run test:unit
npm run test:cli
npm run test:e2e
npm run test:phase6
npm run test:fuzz
npm test

npm run test:coverage

npm run build
npm pack --dry-run
npm run package:smoke

npm audit
npm audit --omit=dev
```

The consolidated command `npm run release:check` runs the release gate sequence, including TypeScript checks, the complete Vitest suite, the deterministic mutation suite, an on-demand coverage run, a production dependency audit, a clean build, and packed-package smoke tests. It is also wired to `prepublishOnly`.

Coverage is reported for the full `src/**/*.ts` source set using Vitest's V8 provider. The provider is fetched on demand at the exact Vitest version already locked by the project; it is not added to the runtime dependency tree. Review line, branch, function, and statement coverage output, especially for parser, validation, cryptographic adapter, issuer, verifier, activation, and CLI code. Establish numeric thresholds only after a reviewed baseline exists; do not invent a threshold that the current source has not demonstrated.

## Evidence matrix

| Area | Repository evidence | Release decision |
|---|---|---|
| Type safety | `npm run typecheck`, `npm run typecheck:test`, public type-contract tests | Must pass on the release commit |
| Unit and lifecycle behavior | Vitest unit and end-to-end suites | Must pass on the release commit |
| CLI behavior | CLI test suite and installed binary smoke tests | Must pass on the release commit |
| Parser and serialization hardening | Strict JSON, deterministic CBOR, bounded-input, conformance-vector, and mutation tests | Must pass on the release commit |
| Coverage | Vitest V8 line/branch/function/statement report | Review and record; do not infer coverage from test count |
| Build and declarations | TypeScript build output | Must pass on the release commit |
| Package exports | Clean install of the packed tarball; import root and every declared subpath | Must pass on the release commit |
| CLI package binaries | Run `mjklic --help` and `majik-license --help` from the installed tarball | Must pass on the release commit |
| Dependencies | Full and production-only npm audit output; SBOM retained by release operator | Review before publication |
| Protocol interoperability | Existing versioned deterministic-CBOR and purpose-domain vectors | A separate implementation must consume/produce compatible vectors before claiming independent interoperability |
| Security review | Internal threat model and adversarial regressions | Independent cryptographic/protocol review remains outstanding |
| Production host state | SDK provider contracts and in-memory test doubles | Real multi-worker/database transaction tests are publisher-owned |
| Secret delivery | One-time recovery-material provider contract and SDK-level secret isolation | Publisher delivery, logging, telemetry, email, support, and crash-report review remain host-owned |
| Device/key protection | Proof-of-possession contracts and verifier tests | Platform keystore and attestation integration remain host/platform-owned |
| Time and offline policy | Signed validity and provider freshness checks | Trusted time, clock rollback, lease/grace and offline policy must be defined by the host |
| Media type | Proposed IANA vendor-tree identifier | Do not claim registration until IANA publishes the exact subtype |

## Explicitly external or deferred assurance gates

These are not SDK-only release blockers for an initial provider-integrated SDK release, but they must remain visible and must not be described as delivered by this package:

- An independent cryptographic and protocol security review.
- A sustained coverage-guided fuzzing campaign and differential parser testing against external CBOR implementations.
- An independent MJKLIC implementation and expanded complete-document, canonical-payload, proof-statement, digest, and signature vectors.
- Production activation, seat, enrollment, session, device, and revocation persistence with multi-process atomicity, crash recovery, and race testing.
- Publisher authentication and trusted mapping from authenticated accounts to license subject identifiers.
- Protected subject/device private-key storage, optional platform attestation, and device registration/revocation.
- Recovery-material delivery, one-time claim UX, recipient notification, and operational review of logs, email, analytics, telemetry, crash reports, support tooling, caches, and backups.
- A trusted-time, clock-rollback, offline lease, and bounded grace policy.
- Portable issuer delegation/rotation, and any transfer/reactivation policy required by a publisher.
- IANA publication of `application/vnd.majikah.mjklic`.

## Manual result record

Copy this section into the release record for each candidate. Do not pre-fill results.

- Candidate commit: `[SHA]`
- Node.js: `[version]`
- npm: `[version]`
- Validation date: `[date]`
- `npm ci`: `[PASS/FAIL]`
- Typecheck and test typecheck: `[PASS/FAIL]`
- Full Vitest suite: `[PASS/FAIL]`
- Parser mutation suite: `[PASS/FAIL]`
- Coverage report reviewed: `[YES/NO]`
- Build: `[PASS/FAIL]`
- Packed-package import and CLI smoke tests: `[PASS/FAIL]`
- Dependency audits reviewed: `[YES/NO]`
- Outstanding findings and disposition: `[details]`
- Maintainer release decision: `[APPROVE/HOLD]`

## Publication and repository visibility

Keep the GitHub repository private until the maintainer explicitly makes it public. Before publishing to npm, confirm the scoped package name is available to the intended npm organization/account, the organization has publish access, provenance/access settings are understood, the package tarball contains the intended files, and the 1.0.0 release has been approved from a recorded validation result.

Do not publish a GitHub release, create a release tag, publish to npm, or change repository visibility as part of this checklist PR.
