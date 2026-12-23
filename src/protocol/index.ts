export * from "./protocol-handler.js";
export * from "./dispatch.js";

export { MajikLicenseV1Handler } from "./v1/handler.js";
export { activationReceiptStatementToCborWire, encodeActivationReceiptStatementV1 } from "./v1/activation-receipt.js";
export { DeterministicCborV1PayloadCanonicalizer } from "./v1/canonical.js";
export type { V1PayloadCanonicalizer } from "./v1/canonical.js";
export { MajikLicenseV1CborWireCodec } from "./v1/cbor-wire-codec.js";
export { MajikLicenseV1WireMapper, v1PayloadFromCborWire, v1PayloadToCborWire } from "./v1/wire.js";
export { createV1Payload } from "./v1/payload.js";
export { validateV1Payload, validateV1Document } from "./v1/validator.js";
export {
  MJKLIC_V1_LICENSE_PAYLOAD_DOMAIN,
  MJKLIC_V1_ACCEPTANCE_DOMAIN,
  MJKLIC_V1_FINALIZATION_DOMAIN,
  MJKLIC_V1_ACTIVATION_RECEIPT_DOMAIN,
  MJKLIC_V1_SUBJECT_SESSION_DOMAIN,
  MJKLIC_V1_DEVICE_SESSION_DOMAIN,
  MJKLIC_V1_SUBJECT_ENROLLMENT_DOMAIN,
} from "./v1/canonical.js";
export {
  RECIPIENT_ACCEPTANCE_PURPOSE,
  FINALIZATION_PURPOSE,
} from "./v1/proofs.js";
export type {
  MjklicV1WireDocument,
  MjklicV1WireCodec,
} from "./v1/wire.js";
