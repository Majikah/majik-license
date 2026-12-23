import {
  MajikLicenseInputError,
  MajikLicenseParseError,
} from "../../core/errors/index.js";
import {
  MajikHash,
  MajikSignatureEnvelopeV2,
  MajikSignatureRecordV2,
  decodeCBOR as decodeMajikSignatureCBOR,
  encodeCBOR as encodeMajikSignatureCBOR,
} from "@majikah/majik-signature";
import type {
  MajikSignatureEnvelopeV2Data,
  LicenseDigest,
  JsonObject,
} from "../../core/types/index.js";
import type { CborValue } from "../../core/cbor/types.js";
import { toCborValue } from "../../core/cbor/value.js";
import { toMajikSignatureEnvelopeV2Data, toMajikSignatureRecordJsonObject } from "./sdk-data.js";

const LICENSE_DIGEST_TO_HASH_ALGORITHM: Readonly<Record<string, string>> = Object.freeze({
  "sha-256": "hash:sha-256",
  "sha-384": "hash:sha-384",
  "sha-512": "hash:sha-512",
  "sha3-256": "hash:sha3-256",
  "sha3-512": "hash:sha3-512",
  "hash:sha-256": "hash:sha-256",
  "hash:sha-384": "hash:sha-384",
  "hash:sha-512": "hash:sha-512",
  "hash:sha3-256": "hash:sha3-256",
  "hash:sha3-512": "hash:sha3-512",
});

function toMajikHashAlgorithm(algorithm: string): string {
  const normalized = LICENSE_DIGEST_TO_HASH_ALGORITHM[algorithm];
  if (!normalized) {
    throw new MajikLicenseInputError(`Unsupported MJKLIC digest algorithm: ${algorithm}`);
  }
  return normalized;
}

function toLicenseDigestAlgorithm(algorithm: string): string {
  return algorithm.startsWith("hash:") ? algorithm.slice(5) : algorithm;
}

/**
 * Version-2 Majik Signature wire conversion boundary used by MJKLIC V1.
 *
 * The dependency owns the nested signature record and envelope schema. This
 * adapter asks those versioned classes to validate and map the JSON-oriented
 * models to their CBOR-native data model. The outer MJKLIC codec then encodes
 * that model using its own strict core-deterministic map ordering. On decode,
 * a temporary dependency-native CBOR representation is used only to invoke
 * the dependency's V2 parser; those bytes are never emitted as MJKLIC output.
 */
export class MajikSignatureV2CborWireCodec {
  /** Create the Majik Signature V2 wire mapper. */
  constructor() {
    Object.freeze(this);
  }

  /** Convert the normalized JSON envelope to the V2 CBOR wire representation. */
  envelopeToWire(input: MajikSignatureEnvelopeV2Data): CborValue {
    try {
      const envelope = MajikSignatureEnvelopeV2.fromJSON(input);
      return toCborValue(decodeMajikSignatureCBOR(envelope.toCBOR()), "Majik Signature V2 envelope CBOR");
    } catch (error) {
      if (error instanceof MajikLicenseInputError) throw error;
      throw new MajikLicenseInputError("Invalid Majik Signature V2 envelope in MJKLIC document", { cause: error });
    }
  }

  /** Convert the decoded V2 CBOR envelope into normalized JSON data. */
  envelopeFromWire(input: unknown): MajikSignatureEnvelopeV2Data {
    // Internal adaptation only: this temporary dependency-native encoding is
    // never written into a .mjklic file. It lets the V2 parser receive the
    // record representation it expects after MJKLIC has validated the raw map.
    try {
      const bytes = encodeMajikSignatureCBOR(input);
      return toMajikSignatureEnvelopeV2Data(MajikSignatureEnvelopeV2.fromCBOR(bytes).toJSON());
    } catch (error) {
      throw new MajikLicenseParseError("Invalid Majik Signature V2 envelope in MJKLIC CBOR data", { cause: error });
    }
  }

  /** Convert one normalized V2 signature record into the supported MJKLIC CBOR wire shape. */
  signatureRecordToWire(input: JsonObject): CborValue {
    try {
      const signature = MajikSignatureRecordV2.fromJSON(input);
      return toCborValue(decodeMajikSignatureCBOR(signature.toCBOR()), "Majik Signature V2 record CBOR");
    } catch (error) {
      throw new MajikLicenseInputError("Invalid Majik Signature V2 record in MJKLIC document", { cause: error });
    }
  }

  /** Normalize one decoded V2 signature record into its JSON-oriented representation. */
  signatureRecordFromWire(input: unknown): JsonObject {
    try {
      const bytes = encodeMajikSignatureCBOR(input);
      return toMajikSignatureRecordJsonObject(MajikSignatureRecordV2.fromCBOR(bytes).toJSON());
    } catch (error) {
      throw new MajikLicenseParseError("Invalid Majik Signature V2 record in MJKLIC CBOR data", { cause: error });
    }
  }

  /** MJKLIC LicenseDigest uses the MajikHash canonical hex JSON form. */
  licenseDigestToWire(input: LicenseDigest): CborValue {
    try {
      const hash = MajikHash.fromJSON({
        alg: toMajikHashAlgorithm(input.algorithm),
        hash: input.value,
      });
      return toCborValue(hash.toCBOR(), "MajikHash CBOR");
    } catch (error) {
      if (error instanceof MajikLicenseInputError) throw error;
      throw new MajikLicenseInputError("Invalid MJKLIC finalization digest", { cause: error });
    }
  }

  /** Convert a decoded MajikHash wire value into a normalized license digest. */
  licenseDigestFromWire(input: unknown): LicenseDigest {
    try {
      const hash = MajikHash.fromCBOR(input).toJSON();
      return {
        algorithm: toLicenseDigestAlgorithm(hash.alg),
        value: hash.hash,
      };
    } catch (error) {
      throw new MajikLicenseParseError("Invalid MJKLIC finalization digest byte-string", { cause: error });
    }
  }
}
