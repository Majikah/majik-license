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

**Operational draft command.** Reads an unsigned JSON draft, validates it through `MajikLicenseFactory.createDraft()`, and prints a bounded summary including recipient acceptance mode and activation mode (`none` or `required`). The strict JSON interchange codec rejects duplicate object keys, prototype-sensitive keys, malformed Unicode, and unsupported numeric values. Draft validation does not issue a license, sign claims, or prove an issuer's authority.

### Issuance and recipient acceptance

```sh
mjklic issue ./license-draft.json --issuer-key ./issuer-key-ref --output ./pending.mjklic
mjklic accept ./pending.mjklic --subject subject-123 --key ./recipient-key-ref --output ./accepted.mjklic
mjklic collect ./pending.mjklic ./accepted.mjklic --output ./collected.mjklic
mjklic finalize ./collected.mjklic --issuer-key ./issuer-key-ref --output ./final.mjklic
```

**Phase 3 command contracts.** The options and injectable handlers are scaffolded. Their signing, acceptance, response collection, revalidation, envelope sealing and finalization-attestation operations are not yet implemented. These commands return `PHASE_NOT_IMPLEMENTED`, not success.

### Inspection and verification

```sh
mjklic inspect ./final.mjklic
mjklic inspect ./final.mjklic --json
mjklic verify ./final.mjklic --trust-store ./publisher-trust.json --audience com.publisher.desktop
mjklic entitlements ./final.mjklic --trust-store ./publisher-trust.json --audience com.publisher.desktop --subject subject-123
```

- `inspect` is **operational**. It parses the single-item deterministic-CBOR `.mjklic` document through `MajikLicenseFactory` and displays a bounded structural summary. The result explicitly says `verificationStatus: "unverified"`; inspection does not authenticate the issuer or verify signatures.
- `verify` remains a **Phase 4** command contract. It requires an independently provisioned trust store and expected application context.
- `entitlements` remains a **Phase 4** command contract. It requires the same independent issuer trust configuration and must display entitlements only after successful verification.

Only `verify` and `entitlements` currently return `PHASE_NOT_IMPLEMENTED` among these commands.

## Output and exit behavior

- Pass `--json` for machine-readable command results where the command exposes the option.
- A successful operation sets exit code `0`.
- A command operation failure sets exit code `1`.
- Commander usage/argument errors set exit code `2`.
- An unimplemented command returns a typed `PHASE_NOT_IMPLEMENTED` failure; it never prints a success message or creates an output file. `inspect` reads and summarizes an existing file but does not verify its signatures or trust.

The CLI's program factory and runner are exported from `majik-license/cli`. Tests use injected command handlers so routing and required options can be checked without spawning subprocesses or using real signing credentials.

## Security rules

- CLI commands must call the library's factory, issuer, recipient, verifier, and runtime services. They must not implement separate licensing or cryptographic logic.
- The `.mjklic` file is CBOR-based: V1 is one RFC 8949 core-deterministic CBOR item. JSON is a secondary interchange/inspection format and an input format for unsigned drafts.
- `--issuer-key` and `--key` identify a local Majik Key key handle/provider or encrypted local key reference. They are not passphrase or private-key-byte arguments.
- Never put private keys, raw key bytes, seeds, mnemonics, passphrases, recovery phrases, or unlocked key exports in shell history, process arguments, or CLI output. The planned issuer-generated recipient-key provisioning response is programmatic and sensitive; it must not be exposed through shell arguments or default terminal output.
- The issuer must explicitly select `activationPolicy: { mode: "none" }` or `activationPolicy: { mode: "required" }`. CLI verification/runtime commands must not treat a finalized license as usable when required activation is missing; activation receipt support is a later implementation phase.
- Email notifications may contain a one-time claim link, never the plaintext recipient mnemonic.
- The license file cannot establish its own issuer trust. Verification and entitlement commands require independently provisioned public trust.
- Inspection must clearly mark parsed data as untrusted until verification succeeds.
- No command may claim activation, validity, or successful verification unless the corresponding service operation has actually completed.

