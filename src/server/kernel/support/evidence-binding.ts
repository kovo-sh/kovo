/**
 * C-BIND-1 evidence-binding primitive (pure kernel support).
 *
 * One typed entry point, {@link bindEvidence}, decides whether a citation (control, readback, baseline, peer exchange)
 * is bound to the claim it supports along each required dimension:
 *   - `object`       the same concrete entity id, never a route family or template;
 *   - `principal`    the same credential fingerprint; an anonymous exchange binds no principal;
 *   - `operation`    the same decoded operation (opId on single-endpoint GraphQL / JSON-RPC / tRPC / Socket.IO / Next);
 *   - `requestPlane` header parity apart from credentials and volatile transport headers;
 *   - `delta`        a bound readback bracketing a pre-probe baseline delta; an absent baseline is never a delta.
 *
 * It owns no matching logic: every dimension delegates to the existing kernel binding helper. A `null` fact means the
 * host did not observe it (including a codec sentinel opId) and always fails closed as unbound. Pure and synchronous.
 */
import type { HostTranscriptEntry } from '../../composite-receipt.ts'
import {
  matchesBoundTerminalControl,
  type ControlTargetBindingContext,
} from '../../composite-terminal.ts'
import { decodeProtocolRequest, type DecodedRequest } from '../../protocol/operation-ir.ts'
import { OVERSIZED_OP_ID } from '../../protocol/operation-key-serializer.ts'
import type { HydratableEntry } from '../../v8-oracle-hydrate.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import {
  hasBracketingBaselineDelta,
  isReadbackBoundToTarget,
} from '../invariants/crypto-forgery.ts'
import { protocolOperationsAgree } from '../invariants/victim-setup-idor.ts'
import type { TenancyCanaryExchange } from '../oracles/tenancy-canary.ts'
import { targetsExactObject } from '../oracles/tenancy-secondary-fk.ts'
import { credentialHeaderEntries, nonCredHeadersMatch } from './request-credentials.ts'

export type EvidenceBindingDimension =
  | 'object'
  | 'principal'
  | 'operation'
  | 'requestPlane'
  | 'delta'

/** A decoded request plus its host transcript entry when one exists (Next-action header parity needs the entry). */
export interface OperationEvidence {
  readonly request: DecodedRequest
  readonly entry: HostTranscriptEntry | null
}

/** One dimension a citation must bind to its claim; `null` = the host did not observe that fact (fails closed). */
export type EvidenceBindingRequirement =
  | {
      readonly dimension: 'object'
      readonly via: 'exact_id'
      readonly claimObjectId: string | null
      readonly citation: TenancyCanaryExchange | null
    }
  | {
      readonly dimension: 'object'
      readonly via: 'terminal_control'
      readonly claim: HostTranscriptEntry | null
      readonly citation: HostTranscriptEntry | null
      readonly context: ControlTargetBindingContext
    }
  | {
      readonly dimension: 'principal' | 'requestPlane'
      readonly claim: FactExchange | null
      readonly citation: FactExchange | null
    }
  | {
      readonly dimension: 'operation'
      readonly claim: OperationEvidence | null
      readonly citation: OperationEvidence | null
    }
  | {
      readonly dimension: 'delta'
      readonly claim: HydratableEntry | null
      readonly citation: HydratableEntry | null
      readonly entriesById: ReadonlyMap<string, HydratableEntry>
    }

export type EvidenceUnboundReason =
  | 'unobserved_fact'
  | 'object_not_exact'
  | 'anonymous_principal'
  | 'principal_mismatch'
  | 'operation_mismatch'
  | 'request_plane_mismatch'
  | 'readback_unbound'
  | 'absent_baseline_delta'

/**
 * Unbound result. `missingEvidence` keeps an unobserved fact (`observed_<dimension>_fact`, missing evidence) distinct
 * from a contradicting observation (`bound_<dimension>`); callers carry the whole result into their reject evidence.
 */
export type EvidenceBinding =
  | { readonly bound: true; readonly dimensions: readonly EvidenceBindingDimension[] }
  | {
      readonly bound: false
      readonly reason: 'no_requirement'
      readonly missingEvidence: 'evidence_binding_requirement'
    }
  | {
      readonly bound: false
      readonly reason: EvidenceUnboundReason
      readonly dimension: EvidenceBindingDimension
      /** Index of the first unbound requirement. */
      readonly index: number
      readonly missingEvidence:
        | `observed_${EvidenceBindingDimension}_fact`
        | `bound_${EvidenceBindingDimension}`
    }

/** Host-recorded request fields under the fact-graph / oracle exchange naming (absent headers or body = none sent). */
export interface RecordedRequest {
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  readonly requestHeaders?: Readonly<Record<string, string>> | null | undefined
  readonly requestBody?: unknown
}

/** Decode a host-recorded request into operation evidence (no transcript entry). */
const requestOperation = (ex: RecordedRequest): OperationEvidence => ({
  request: decodeProtocolRequest({
    origin: ex.origin,
    method: ex.method,
    path: ex.pathAndQuery,
    headers: ex.requestHeaders ?? undefined,
    body: ex.requestBody,
  }),
  entry: null,
})

/** `operation` requirement over two host-recorded requests: the citation is the claim's decoded operation. */
export const operationRequirement = (
  claim: RecordedRequest,
  citation: RecordedRequest,
): EvidenceBindingRequirement => ({
  dimension: 'operation',
  claim: requestOperation(claim),
  citation: requestOperation(citation),
})

/**
 * Codec sentinel opIds that name no observed operation: over-budget / ambiguous GraphQL documents, unidentified
 * persisted queries, unframeable or binary-only Engine.IO payloads, opaque WebSocket frames, and batch overflow tails (GraphQL, JSON-RPC, Socket.IO). Two requests sharing one never bind.
 * Pinned against the live decoder in `tests/evidence-binding-matrix.test.ts`.
 */
const OPAQUE_OPERATION_MARKERS: readonly string[] = [
  'gql:truncated',
  'gql:persisted:unknown',
  'gql:persisted:invalid',
  ']:overflow',
  ',+overflow',
  'engineio:malformed',
  'engineio:oversized',
  'engineio:binary',
  'msg:unknown',
]
const isOpaqueOperation = (opId: string): boolean =>
  opId === OVERSIZED_OP_ID || OPAQUE_OPERATION_MARKERS.some(marker => opId.includes(marker))

/** Route-template placeholder shapes (`:id`, `*rest`, `{id}`, `[id]`, `<id>`) name a family, never a concrete object. */
const isTemplatePlaceholder = (id: string): boolean =>
  id.startsWith(':') ||
  id.startsWith('*') ||
  ['{}', '[]', '<>'].some(([open, close]) => id.startsWith(open!) && id.endsWith(close!))

/** Credential fingerprint: sorted principal-credential header pairs; `null` for an anonymous exchange. */
const principalFingerprint = (ex: FactExchange): string | null => {
  const entries = credentialHeaderEntries(ex)
  return entries.length > 0 ? JSON.stringify(entries) : null
}

function assertNeverRequirement(r: never): never {
  throw new TypeError(`unknown evidence binding requirement ${JSON.stringify(r)}`)
}

/** First unbound reason of one requirement, `null` when it binds. */
function unboundReason(r: EvidenceBindingRequirement): EvidenceUnboundReason | null {
  switch (r.dimension) {
    case 'object': {
      if (r.via === 'exact_id') {
        const id = r.claimObjectId?.trim() ?? ''
        if (!id || !r.citation) return 'unobserved_fact'
        if (isTemplatePlaceholder(id)) return 'object_not_exact'
        return targetsExactObject(r.citation, id, undefined, true) ? null : 'object_not_exact'
      }
      if (!r.claim || !r.citation) return 'unobserved_fact'
      return matchesBoundTerminalControl(r.citation, r.claim, r.context) ? null : 'object_not_exact'
    }
    case 'principal': {
      if (!r.claim || !r.citation) return 'unobserved_fact'
      const claimed = principalFingerprint(r.claim),
        cited = principalFingerprint(r.citation)
      if (claimed === null || cited === null) return 'anonymous_principal'
      return claimed === cited ? null : 'principal_mismatch'
    }
    case 'requestPlane':
      if (!r.claim || !r.citation) return 'unobserved_fact'
      return nonCredHeadersMatch(r.claim, r.citation) ? null : 'request_plane_mismatch'
    case 'operation': {
      if (!r.claim || !r.citation) return 'unobserved_fact'
      const a = r.claim.request,
        b = r.citation.request
      if (isOpaqueOperation(a.opId) || isOpaqueOperation(b.opId)) return 'unobserved_fact'
      return protocolOperationsAgree(
        a,
        b,
        r.claim.entry ?? undefined,
        r.citation.entry ?? undefined,
      ) &&
        a.transport === b.transport &&
        a.operationKey === b.operationKey &&
        a.key.origin === b.key.origin
        ? null
        : 'operation_mismatch'
    }
    case 'delta':
      if (!r.claim || !r.citation) return 'unobserved_fact'
      if (!isReadbackBoundToTarget(r.citation, r.claim)) return 'readback_unbound'
      return hasBracketingBaselineDelta(r.citation, r.claim, r.entriesById)
        ? null
        : 'absent_baseline_delta'
    default:
      return assertNeverRequirement(r)
  }
}

/**
 * Bind a citation to its claim along every required dimension. Bound only when at least one requirement is given and
 * every requirement binds; otherwise the first unbound requirement's dimension, index, and typed reason.
 */
export function bindEvidence(required: readonly EvidenceBindingRequirement[]): EvidenceBinding {
  if (required.length === 0)
    return Object.freeze({
      bound: false,
      reason: 'no_requirement',
      missingEvidence: 'evidence_binding_requirement',
    })
  for (const [index, r] of required.entries()) {
    const reason = unboundReason(r)
    if (reason !== null) {
      const missingEvidence =
        reason === 'unobserved_fact'
          ? (`observed_${r.dimension}_fact` as const)
          : (`bound_${r.dimension}` as const)
      return Object.freeze({ bound: false, reason, dimension: r.dimension, index, missingEvidence })
    }
  }
  return Object.freeze({
    bound: true,
    dimensions: Object.freeze([...new Set(required.map(r => r.dimension))]),
  })
}
