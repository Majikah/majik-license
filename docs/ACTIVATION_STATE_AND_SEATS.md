# Stateful activation challenges and seat policy

This document describes the online state boundary used by the V1 detached activation-receipt verifier.

## Security model

A valid activation-authority signature proves that a trusted authority signed a receipt. By itself, it does not prove that the receipt's challenge is unused, that its activation ID is unique, or that an activation seat is available.

The concrete `MajikLicenseActivationReceiptVerifierV1` therefore requires an `ActivationStateProvider`. It verifies the detached signature and exact license/subject/key context first, then asks the state provider to consume the receipt's challenge. If durable state is unavailable or the state transition is rejected, activation fails closed and the license remains unusable.

The SDK defines the provider contract; it does not ship a database-specific provider. A production provider must use durable shared storage, transactionality or an equivalent atomic compare-and-swap, and unique constraints. A process-local `Set`, in-memory map, or mutex is not replay protection when a service has multiple workers, restarts, or multiple regions.

## Lifecycle

1. **Authenticate and validate.** The publisher service authenticates the subject independently, parses and verifies the finalized license, and computes the digest of the exact finalized `.mjklic` bytes. For the current SDK path it selects the pre-enrolled subject key binding. The first-time path may instead use a recipient-supplied public binding only after the host authenticates the subject and verifies that the issuer-signed subject has no key bindings; the candidate binding is not trusted until proof and receipt verification succeed. The challenge request must be derived from trusted context, not arbitrary receipt or client fields.
2. **Issue a challenge and reserve a seat.** The activation service calls `ActivationStateProvider.issueChallenge()`. The provider generates a high-entropy, unpredictable `challengeId`, persists all bindings and the challenge validity window, and atomically reserves a seat when its configured policy requires one. If no seat is available it returns `{ status: "seat-limit-exceeded" }`. The returned challenge includes `issuedAt`, `expiresAt`, and optional opaque `seatReference` / `activationScope`. In first-time mode, it also includes the first-time mode, 32-byte nonce, candidate key-set digest, and trusted recipient algorithm set.
3. **Verify recipient proof and create the signed receipt.** In first-time mode, the activation host verifies the transient recipient proof against the persisted challenge, complete public-key binding, exact recipient algorithm set, activation-enrollment domain, proof timestamp, challenge expiry, and authenticated subject. Only after that succeeds does the authority sign the existing `ActivationReceiptV1` statement containing the challenge ID, activation ID, exact license digest, issuer, subject, full recipient binding/fingerprint, activation time, and optional expiry. The transient proof is not embedded in the receipt. Copy the challenge's `seatReference` and `activationScope` exactly; do not invent or accept them from the client.
4. **Verify and consume.** The concrete receipt verifier verifies the authority trust, domain-separated canonical statement, detached signature, license digest, issuer, subject, recipient key binding, device context when configured, and time window. Only then does it call `consumeChallenge()`. The provider atomically compares every stored binding, confirms that the challenge is consumable, enforces activation-ID uniqueness and seat policy, consumes the challenge, and changes its seat reservation to an active seat.
5. **Re-verify idempotently.** Re-verification of the exact same still-active activation tuple may return `{ status: "already-active" }`. That result is valid and must not allocate another seat. A different activation ID or changed binding on a consumed challenge must return a replay/conflict result, not success.

## Provider contract

The public types are exported from the package root:

- `ActivationChallengeRequest`
- `ActivationChallengeV1`
- `ActivationChallengeIssueResult`
- `ActivationStateConsumptionRequest`
- `ActivationStateConsumptionResult`
- `ActivationStateProvider`

The `issueChallenge()` request carries the activation authority, exact finalized-license digest, issuer, authenticated subject, recipient key fingerprint, optional device-key fingerprint, license validity window, and optional service-defined scope selector. The first-time path also persists enrollment mode, key-set digest, required recipient algorithms, and a 32-byte nonce. The provider must validate the scope and first-time key context against trusted service configuration.

The SDK supports both pre-enrolled and first-time modes. First-time mode is derived by the outer verifier only when the selected issuer-signed subject has zero key bindings. The state provider must atomically compare the first-time mode, candidate fingerprint, complete key-set digest, exact recipient proof algorithm set, 32-byte nonce, and the remaining license/issuer/authority/subject/challenge context. The SDK does not authenticate the subject or provide production persistence; those remain host responsibilities.

The `consumeChallenge()` request is built by the SDK from the verified receipt and verifier-derived context. It includes the authority/key IDs, challenge/activation IDs, license digest, issuer, subject, recipient fingerprint, authority receipt-signature algorithm set, optional device fingerprint, activation timestamp/expiry, and optional seat/scope references. First-time requests additionally include `recipientKeyEnrollment: "first-time"`, the recomputed `recipientKeyBindingDigest`, and the exact sorted `recipientKeyAlgorithms` selected for the recipient proof. Pre-enrolled requests preserve the legacy omitted-mode shape. The provider compares these values against the challenge row persisted at issuance and treats exact idempotency as equality of the complete activation tuple. It intentionally does not ask the provider to trust a seat limit supplied by the receipt.

### Required storage invariants

A production implementation should enforce at least these invariants:

- `challengeId` is unpredictable and unique within the authority namespace.
- A challenge is bound to one authority/key, license ID and exact finalized digest, issuer, subject, recipient fingerprint, optional device fingerprint, scope, issue time, expiry, and reserved seat (when applicable).
- Challenge consumption is atomic. At most one distinct activation can consume a challenge.
- `activationId` is unique within the authority namespace. Reuse with different challenge/license/subject/seat data is a conflict.
- Issuing a challenge reserves capacity atomically. Concurrent requests cannot overbook a seat pool.
- Consuming a challenge commits its reservation and active activation in the same transaction.
- An expired, unconsumed reservation is reclaimable. An active seat remains allocated until its receipt/license expiry or an authenticated host-side deactivation operation.
- `already-active` is returned only when every activation binding matches the existing still-active record, including the exact algorithm set. It remains valid after the one-time challenge's issue window closes, provided the activation and license themselves are still current. It must not be a blanket response for any duplicate challenge ID.
- Provider infrastructure errors are surfaced by throwing; the concrete verifier translates them to `ACTIVATION_STATE_UNAVAILABLE` and fails closed.

Suggested database constraints include unique keys for `(authorityId, challengeId)` and `(authorityId, activationId)`, plus a transactionally locked seat-pool counter or unique seat-slot allocation. Implementations must also account for expiry cleanup without creating a race between seat release and challenge consumption.

## Seat policy

The V1 signed `activationPolicy` currently distinguishes only `mode: "none"` and `mode: "required"`. This PR does not change the V1 payload schema or add an unsigned seat limit to the receipt.

Seat limits and seat scopes are configured by the publisher/activation service and resolved from trusted license/service context. A provider may, for example, maintain a pool per issuer + license, per subject, or per named activation scope. The selected scope and opaque seat reservation are returned by `issueChallenge()` and copied into the authority-signed receipt; `consumeChallenge()` cross-checks them against its stored challenge. The receipt cannot increase the configured seat count or select an unapproved pool.

A pending reservation counts against the selected pool until consumed or expired. Once consumed, it counts as an active seat until the receipt/license expires or the host performs an authenticated deactivation. Transfer and reactivation workflows need their own authorization and audit semantics and remain separate work.

## Verifier configuration

The state provider is required; a verifier with only an authority trust store is no longer sufficient:

```ts
import {
  CborXDeterministicCodec,
  MajikLicenseActivationReceiptVerifierV1,
  MajikSignatureV2Adapter,
} from "@majikah/majik-license";

const cbor = new CborXDeterministicCodec();

const activationReceiptVerifier = new MajikLicenseActivationReceiptVerifierV1({
  cbor,
  signatureAdapter: new MajikSignatureV2Adapter({ cbor }),
  authorityTrustProvider: activationAuthorityTrustStore,
  activationStateProvider: durableActivationStateProvider,
});
```

The `activationStateProvider` must be shared by every service instance that can issue or verify receipts for the same seat pool. It should be loaded from the publisher's trusted server-side configuration, not from the license, receipt, CLI arguments, or recipient device.

The CLI's host provider module must resolve both the independent activation-authority trust source and the durable state provider. The current CLI does not create activation challenges itself.

## Failure reasons

The concrete verifier returns stable activation reason codes for state failures:

| State result | Verification reason |
|---|---|
| `challenge-not-found` | `ACTIVATION_CHALLENGE_NOT_FOUND` |
| `challenge-expired` | `ACTIVATION_CHALLENGE_EXPIRED` |
| `challenge-binding-mismatch` | `ACTIVATION_CHALLENGE_BINDING_MISMATCH` |
| `replay-detected` | `ACTIVATION_REPLAY_DETECTED` |
| `activation-id-conflict` | `ACTIVATION_ID_CONFLICT` |
| `seat-limit-exceeded` | `ACTIVATION_SEAT_LIMIT_EXCEEDED` |
| `seat-reservation-invalid` | `ACTIVATION_SEAT_RESERVATION_INVALID` |
| Provider throws / storage unavailable | `ACTIVATION_STATE_UNAVAILABLE` |

All of these keep `activationStatus: "invalid"` and `usable: false`.

## Boundaries and follow-on work

This is an online state-provider contract, not a reference database implementation. Offline activation cannot establish current seat occupancy, deactivation, or replay state and is not supported by this concrete stateful verifier. A host may design a separately scoped offline lease, but it must not silently treat a stateless signature check as equivalent to online activation.

The SDK supports both pre-enrolled and authenticated first-time recipient-key enrollment in the V1 activation receipt flow. The production activation authority, durable shared challenge/seat store, delegated trust deployment, cross-worker race testing, revocation, transfer/reactivation, and bounded offline-lease policy remain host and deployment responsibilities. The verifier derives first-time eligibility from the issuer-signed payload and fails closed on mismatched existing bindings.
