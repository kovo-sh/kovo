/**
 * C60-S5C cycle-free leaf: the ONE "two decoded requests name the same protocol operation" predicate.
 *
 * It lived in `invariants/victim-setup-idor.ts`, so the EvidenceView seal's import chain (`seal.ts` ->
 * `v8-family-evidence.ts` -> `observed-operation.ts`, and `seal.ts` -> `impact-step-binding.ts`) reached that invariant
 * and closed an import cycle the moment the invariant read through the seal. This leaf depends only on the decoded
 * request type and the Next.js server-action header agreement, never on an invariant or the seal.
 *
 * Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
import { nextActionHeadersAgree } from '../../core/http/next-flight.ts'
import type { DecodedRequest } from '../../protocol/operation-ir.ts'
import type { HostTranscriptEntryLike } from '../ir/transcript-entry.ts'

/**
 * Two decoded requests name one protocol operation: a structured transport (GraphQL / tRPC / JSON-RPC / ...) on either
 * side needs the same transport and canonical operation key, and when both host entries are given their Next.js
 * server-action headers must agree. Two REST requests always agree here (callers bind method and path separately).
 */
export const protocolOperationsAgree = (
  aReq: DecodedRequest,
  bReq: DecodedRequest,
  aEntry?: HostTranscriptEntryLike,
  bEntry?: HostTranscriptEntryLike,
): boolean =>
  !(
    aEntry &&
    bEntry &&
    !nextActionHeadersAgree(aEntry.step.requestHeaders, bEntry.step.requestHeaders)
  ) &&
  (aReq.transport !== 'rest' || bReq.transport !== 'rest'
    ? aReq.transport === bReq.transport && aReq.operationKey === bReq.operationKey
    : true)
