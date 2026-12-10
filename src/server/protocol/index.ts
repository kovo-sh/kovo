/**
 * V10-P1 protocol barrel — the public, pure Operation IR surface (`decodeProtocolRequest`,
 * `decodeProtocolResponse`, semantic-outcome predicates, canonical `OperationKey` formatting).
 * Codecs stay internal to `./codecs/*`; every consumer imports through this module (incl. THE RFC 2046 multipart decoder).
 */
export {
  decodeProtocolRequest, decodeProtocolResponse, formatOperationKey, isProtocolReadOperation, isSemanticDenial, isSemanticSuccess,
  semanticHttpStatus,
} from './operation-ir.ts'
export type {
  ArgSlot, DecodedRequest, DecodedResponse, OperationKey, ProtocolRequestInput, ProtocolResponseInput, ProtocolTransport, SemanticOutcome,
} from './operation-ir.ts'
export { decodeMultipartEnvelope } from './codecs/rest.ts'
export { encodeWsFramesJson } from './codecs/jsonrpc-ws.ts'
export type { MultipartEnvelope, MultipartPart } from './codecs/rest.ts'
