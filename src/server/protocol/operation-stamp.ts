/**
 * C42-W1-09 `OperationStamp`: the canonical operation semantics of ONE recorded exchange, stamped exactly once at the
 * host custody boundary (`HostFactLog.recordExchange`) so downstream verifiers and oracles read one frozen structure
 * instead of re-deriving verb tables (`READ_METHODS` copies) or re-decoding the wire request per consumer.
 *
 * - `safeRead`: RFC 9110 replay-safe read method (`core/http/method-semantics.ts`), method semantics only.
 * - `transport` / `operationKey` / `isReadOperation`: the Operation IR decode (`decodeProtocolRequest`) of the exact
 *   kernel request plane (method, path, headers, raw body); multiplexed transports keep their protocol opId.
 *
 * Pure and total: the decoder never throws on malformed bodies (it falls back to REST), so stamping can never drop a
 * fact. The stamp is derived, never worker-supplied, and is not part of the signed host entry projection.
 */
import { isReplaySafeReadMethod } from '../core/http/method-semantics.ts'
import { decodeProtocolRequest, type ProtocolTransport } from './operation-ir.ts'
import type { CanonicalOperationKey } from './operation-key-serializer.ts'

export interface OperationStamp {
  /** Replay-safe read method (`GET` / `HEAD` / `OPTIONS`). */
  readonly safeRead: boolean
  /** Protocol class of the decoded operation. */
  readonly transport: ProtocolTransport
  /** Canonical serialized operation identity (REST `METHOD /path`, multiplexed `METHOD /path#<opId>`). */
  readonly operationKey: CanonicalOperationKey
  /** Protocol-level read (GraphQL query, tRPC query, read-shaped REST verb, ...). */
  readonly isReadOperation: boolean
}

export interface OperationStampInput {
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  /** `null`: the request header plane is unrecorded; the operation decodes from the request line and body alone. */
  readonly requestHeaders: Readonly<Record<string, string>> | null
  readonly rawRequestBody: string | null
}

/** Stamp one exchange's canonical operation semantics (frozen). */
export function stampOperation(input: OperationStampInput): OperationStamp {
  const decoded = decodeProtocolRequest({
    origin: input.origin,
    method: input.method,
    path: input.pathAndQuery,
    ...(input.requestHeaders !== null ? { headers: input.requestHeaders } : {}),
    ...(input.rawRequestBody !== null ? { body: input.rawRequestBody } : {}),
  })
  return Object.freeze({
    safeRead: isReplaySafeReadMethod(input.method),
    transport: decoded.transport,
    operationKey: decoded.operationKey,
    isReadOperation: decoded.isReadOperation,
  })
}
