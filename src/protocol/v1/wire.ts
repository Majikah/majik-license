import { assertPlainRecord } from "../../core/validation/guards.js";
import type { CborValue } from "../../core/cbor/types.js";
import type { LicensePayloadV1 } from "../../core/types/payload.js";
import type { MjklicDocumentV1 } from "../../core/types/document.js";
import type { FinalizationAttestationV1 } from "../../core/types/proofs.js";
import { MajikSignatureV2CborWireCodec } from "../../adapters/majik-signature/v2-cbor-wire-codec.js";
import {
  toV1CborValue,
  v1PayloadFromCborWire,
  v1PayloadToCborWire,
} from "./payload-wire.js";

export { v1PayloadFromCborWire, v1PayloadToCborWire } from "./payload-wire.js";

/** V1's normative binary wire value is one top-level deterministic CBOR map. */
export type MjklicV1WireDocument = MjklicDocumentV1;

/** Binary codec contract for deterministic-CBOR MJKLIC V1 document bytes. */
export interface MjklicV1WireCodec {
/** Encode the normalized V1 document into its deterministic-CBOR wire representation. */
  encode(document: MjklicV1WireDocument): Uint8Array;
/** Decode MJKLIC V1 bytes and return a normalized outer document representation. */
  decode(bytes: Uint8Array): MjklicV1WireDocument;
}

function finalizationToWire(
  input: FinalizationAttestationV1,
  signatures: MajikSignatureV2CborWireCodec,
): CborValue {
  const statement = input.statement;
  return toV1CborValue({
    statement: {
      ...statement,
      payloadDigest: signatures.licenseDigestToWire(statement.payloadDigest),
      sealedEnvelopeDigest: signatures.licenseDigestToWire(statement.sealedEnvelopeDigest),
      sealHash: signatures.licenseDigestToWire(statement.sealHash),
    },
    issuerSignature: signatures.signatureRecordToWire(input.issuerSignature),
  }, "proofs.finalizationAttestation");
}

function finalizationFromWire(
  input: unknown,
  signatures: MajikSignatureV2CborWireCodec,
): unknown {
  const attestation = assertPlainRecord(input, "proofs.finalizationAttestation");
  const statement = assertPlainRecord(attestation.statement, "finalization.statement");
  return {
    statement: {
      ...statement,
      payloadDigest: signatures.licenseDigestFromWire(statement.payloadDigest),
      sealedEnvelopeDigest: signatures.licenseDigestFromWire(statement.sealedEnvelopeDigest),
      sealHash: signatures.licenseDigestFromWire(statement.sealHash),
    },
    issuerSignature: signatures.signatureRecordFromWire(attestation.issuerSignature),
  };
}

/**
 * Version-specific V1 JSON-to-CBOR mapping. The root CBOR codec owns generic
 * deterministic encoding; this mapper owns the allowlisted MJKLIC binary fields.
 */
export class MajikLicenseV1WireMapper {
  readonly #signatures: MajikSignatureV2CborWireCodec;

/** Create the V1 wire mapper using the Majik Signature V2 envelope wire mapper. */
  constructor(signatures: MajikSignatureV2CborWireCodec) {
    this.#signatures = signatures;
    Object.freeze(this);
  }

/** Map the validated V1 payload to the allowlisted CBOR wire value. */
  payloadToWire(payload: LicensePayloadV1): CborValue {
    return v1PayloadToCborWire(payload);
  }

/** Map a decoded V1 payload wire value to the normalized domain representation. */
  payloadFromWire(input: unknown): unknown {
    return v1PayloadFromCborWire(input);
  }

/** Map the complete normalized V1 document and its proofs to the binary wire value. */
  documentToWire(document: MjklicDocumentV1): CborValue {
    const signatureEnvelope = this.#signatures.envelopeToWire(document.proofs.signatureEnvelope);
    return toV1CborValue({
      format: document.format,
      protocolVersion: document.protocolVersion,
      containerVersion: document.containerVersion,
      payload: this.payloadToWire(document.payload),
      ...(document.metadata !== undefined ? { metadata: document.metadata } : {}),
      proofs: {
        signatureEnvelope,
        ...(document.proofs.finalizationAttestation !== undefined
          ? { finalizationAttestation: finalizationToWire(document.proofs.finalizationAttestation, this.#signatures) }
          : {}),
      },
    }, "document");
  }

  /** Wire parsing stays unknown until the document validator constructs the domain value. */
  documentFromWire(input: unknown): unknown {
    const document = assertPlainRecord(input, "document");
    const proofs = assertPlainRecord(document.proofs, "proofs");
    const normalizedProofs = {
      ...proofs,
      signatureEnvelope: this.#signatures.envelopeFromWire(proofs.signatureEnvelope),
      ...(proofs.finalizationAttestation !== undefined
        ? { finalizationAttestation: finalizationFromWire(proofs.finalizationAttestation, this.#signatures) }
        : {}),
    };
    return {
      ...document,
      payload: this.payloadFromWire(document.payload),
      proofs: normalizedProofs,
    };
  }
}
