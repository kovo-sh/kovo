/**
 * C-BIND-1 evidence-binding primitive (pure kernel support).
 *
 * One typed entry point, {@link bindEvidence}, decides whether a citation (control, readback, baseline, peer exchange)
 * is bound to the claim it supports along each required dimension:
 *   - `object`       the same concrete entity id, never a route family or template (`impact_step`: the same method,
 *                    exact target, decoded operation and canonical arguments, REST body included);
 *   - `principal`    the same credential fingerprint (or host-attested actor id); an anonymous exchange binds none;
 *   - `operation`    the same decoded operation (opId on single-endpoint GraphQL / JSON-RPC / tRPC / Socket.IO / Next);
 *   - `requestPlane` header parity apart from credentials and volatile transport headers;
 *   - `delta`        a bound readback bracketing a pre-probe baseline delta; an absent baseline is never a delta;
 *   - `origin`       the same normalized http(s) origin (for citations that carry no decodable request, e.g. browser
 *                    navigations or host-projected flow facts); an unparseable origin is unobserved.
 *
 * It owns no matching logic: every dimension delegates to the existing kernel binding helper. A `null` fact means the
 * host did not observe it (including a codec sentinel opId) and always fails closed as unbound. Pure and synchronous.
 */
import type { HostTranscriptEntry } from '../../composite-receipt.ts'
import {
  matchesBoundTerminalControl,
  type ControlTargetBindingContext,
} from '../../composite-terminal.ts'
import {
  decodeMultipartEnvelope,
  decodeProtocolRequest,
  type DecodedRequest,
} from '../../protocol/operation-ir.ts'
import { OVERSIZED_OP_ID } from '../../protocol/operation-key-serializer.ts'
import type { HydratableEntry } from '../../v8-oracle-hydrate.ts'
import {
  hasBracketingBaselineDelta,
  isReadbackBoundToTarget,
} from '../invariants/crypto-forgery.ts'
import { sameImpactTarget, type BindingStep } from '../invariants/impact-step-binding.ts'
import { protocolOperationsAgree } from '../invariants/victim-setup-idor.ts'
import { normalizeHttpOrigin } from '../oracles/sca-corroborated-cve.ts'
import type { TenancyCanaryExchange } from '../oracles/tenancy-canary.ts'
import { targetsExactObject } from '../oracles/tenancy-secondary-fk.ts'
import {
  credentialHeaderEntries,
  isVolatileTransportHeader,
  nonCredHeadersMatch,
  type HeaderPlane,
} from './request-credentials.ts'

export type EvidenceBindingDimension =
  | 'object'
  | 'principal'
  | 'operation'
  | 'requestPlane'
  | 'delta'
  | 'origin'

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
      readonly dimension: 'object'
      readonly via: 'impact_step'
      readonly claim: BindingStep | null
      readonly citation: BindingStep | null
    }
  | {
      readonly dimension: 'principal' | 'requestPlane'
      readonly claim: HeaderPlane | null
      readonly citation: HeaderPlane | null
    }
  | {
      /** C-BIND-2B: host-attested actor ids (records that carry no credential headers); blank = unobserved. */
      readonly dimension: 'principal'
      readonly via: 'actor_id'
      readonly claimActorId: string | null
      readonly citationActorId: string | null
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
  | {
      readonly dimension: 'origin'
      readonly claim: string | null
      readonly citation: string | null
    }

/** Missing evidence: the host never observed a fact the binding needs, so nothing was judged. Never a refutation. */
export type EvidenceGapReason =
  | 'unobserved_fact'
  | 'object_not_exact'
  | 'anonymous_principal'
  | 'readback_unbound'
  | 'absent_baseline_delta'

/** Contradiction: both facts were observed and decoded, and they disagree. The only refuting unbound reasons. */
export type EvidenceContradictionReason =
  | 'principal_mismatch'
  | 'operation_mismatch'
  | 'request_plane_mismatch'
  | 'origin_mismatch'

export type EvidenceUnboundReason = EvidenceGapReason | EvidenceContradictionReason

/** Total reason -> kind table: a new reason cannot compile until it is classified as missing evidence or contradiction. */
const UNBOUND_REASON_KIND: Readonly<Record<EvidenceUnboundReason, 'missing' | 'contradicted'>> =
  Object.freeze({
    unobserved_fact: 'missing',
    object_not_exact: 'missing',
    anonymous_principal: 'missing',
    readback_unbound: 'missing',
    absent_baseline_delta: 'missing',
    principal_mismatch: 'contradicted',
    operation_mismatch: 'contradicted',
    request_plane_mismatch: 'contradicted',
    origin_mismatch: 'contradicted',
  })
const isContradiction = (r: EvidenceUnboundReason): r is EvidenceContradictionReason =>
  UNBOUND_REASON_KIND[r] === 'contradicted'

/**
 * Unbound result, discriminated by `kind`: `missing` (missing evidence, `missingEvidence` names the unobserved fact
 * `observed_<dimension>_fact` or the unbound `bound_<dimension>`) versus `contradicted` (a decoded contradicting
 * observation). Callers map it to a reject code only through {@link evidenceBindingRejectSuffix}.
 */
export type UnboundEvidence =
  | {
      readonly bound: false
      readonly kind: 'missing'
      readonly reason: 'no_requirement'
      readonly missingEvidence: 'evidence_binding_requirement'
    }
  | {
      readonly bound: false
      readonly kind: 'missing'
      readonly reason: EvidenceGapReason
      readonly dimension: EvidenceBindingDimension
      /** Index of the first unbound requirement. */
      readonly index: number
      readonly missingEvidence:
        | `observed_${EvidenceBindingDimension}_fact`
        | `bound_${EvidenceBindingDimension}`
    }
  | {
      readonly bound: false
      readonly kind: 'contradicted'
      readonly reason: EvidenceContradictionReason
      readonly dimension: EvidenceBindingDimension
      /** Index of the first unbound requirement. */
      readonly index: number
      readonly missingEvidence: `bound_${EvidenceBindingDimension}`
    }

export type EvidenceBinding =
  | { readonly bound: true; readonly dimensions: readonly EvidenceBindingDimension[] }
  | UnboundEvidence

/**
 * Reject-code suffix for an unbound result (the oracle adds its own prefix). The one shared mapping every migrated
 * oracle uses: a contradiction is `<dimension>_unbound` (classified refuted), missing evidence is
 * `<dimension>_unobserved` / `requirement_unobserved` (classified flash_suppliable, never a refutation, so a retest
 * can never read missing evidence as `fixed`). Register both spellings in the reject lattice.
 */
/** Lower snake_case code token per dimension (the reject lattice lowercases codes before lookup). */
const DIMENSION_CODE = Object.freeze({
  object: 'object',
  principal: 'principal',
  operation: 'operation',
  requestPlane: 'request_plane',
  delta: 'delta',
  origin: 'origin',
} as const satisfies Record<EvidenceBindingDimension, string>)
type DimensionCode = (typeof DIMENSION_CODE)[EvidenceBindingDimension]

export type EvidenceBindingRejectSuffix =
  | `${DimensionCode}_unbound`
  | `${DimensionCode | 'requirement'}_unobserved`

function assertNeverUnbound(b: never): never {
  throw new TypeError(`unknown unbound evidence kind ${JSON.stringify(b)}`)
}

export function evidenceBindingRejectSuffix(b: UnboundEvidence): EvidenceBindingRejectSuffix {
  switch (b.kind) {
    case 'contradicted':
      return `${DIMENSION_CODE[b.dimension]}_unbound`
    case 'missing':
      return b.reason === 'no_requirement'
        ? 'requirement_unobserved'
        : `${DIMENSION_CODE[b.dimension]}_unobserved`
    default:
      return assertNeverUnbound(b)
  }
}

/** {@link evidenceBindingRejectSuffix} of an operation-only binding (`null` when bound); any other suffix is missing. */
export function operationBindingSuffix(
  b: EvidenceBinding,
): 'operation_unbound' | 'operation_unobserved' | null {
  if (b.bound) return null
  return evidenceBindingRejectSuffix(b) === 'operation_unbound'
    ? 'operation_unbound'
    : 'operation_unobserved'
}

/** Host-recorded request fields under the fact-graph / oracle exchange naming (absent headers or body = none sent). */
export interface RecordedRequest {
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  readonly requestHeaders?: Readonly<Record<string, string>> | null | undefined
  readonly requestBody?: unknown
}

/**
 * True when a raw JSON body text repeats a decoded key inside one object. The codec's `JSON.parse` folds it last-wins,
 * while a first-wins server or gateway may route on the shadowed value (an operation selector such as `method`,
 * `operationName`, or `query`), so the body names no single observed operation. Keys are JSON-decoded, so an escaped
 * spelling of the same key also counts; an undecodable key literal fails closed as a repeat.
 */
function repeatsJsonKey(body: unknown): boolean {
  if (typeof body !== 'string') return false
  const s = body.trim()
  if (!s.startsWith('{') && !s.startsWith('[')) return false
  const stack: Array<Set<string> | null> = []
  for (let i = 0; i < s.length; i += 1) {
    const ch = s[i]
    if (ch === '{') stack.push(new Set<string>())
    else if (ch === '[') stack.push(null)
    else if (ch === '}' || ch === ']') stack.pop()
    else if (ch === '"') {
      let j = i + 1
      while (j < s.length && s[j] !== '"') j += s[j] === '\\' ? 2 : 1
      let k = j + 1
      while (s[k] === ' ' || s[k] === '\t' || s[k] === '\n' || s[k] === '\r') k += 1
      const keys = stack[stack.length - 1]
      if (s[k] === ':' && keys) {
        let key: unknown
        try {
          key = JSON.parse(s.slice(i, j + 1))
        } catch {
          return true
        }
        if (typeof key !== 'string' || keys.has(key)) return true
        keys.add(key)
      }
      i = j
    }
  }
  return false
}

/**
 * Every JSON-bearing text the codecs may parse from a recorded request: the raw body, each part of any multipart
 * envelope a declared content type frames (a superset of the codec's fields, e.g. a GraphQL `operations` envelope), and
 * each decoded query value (GET GraphQL `extensions`, tRPC `input`).
 */
function jsonCarriers(ex: RecordedRequest): unknown[] {
  const q = ex.pathAndQuery.indexOf('?'),
    bodyText = typeof ex.requestBody === 'string' ? ex.requestBody : undefined
  const parts = Object.entries(ex.requestHeaders ?? {})
    .filter(([k, v]) => k.trim().toLowerCase() === 'content-type' && typeof v === 'string')
    .flatMap(([, ct]) => decodeMultipartEnvelope(ct, bodyText)?.parts ?? [])
  const query = q >= 0 ? [...new URLSearchParams(ex.pathAndQuery.slice(q + 1).split('#')[0])] : []
  return [ex.requestBody, ...parts.map(p => p.rawBody), ...query.map(([, v]) => v)]
}

/** Decode a host-recorded request into operation evidence (no transcript entry); a repeated-key carrier is unobserved. */
const requestOperation = (ex: RecordedRequest): OperationEvidence | null =>
  jsonCarriers(ex).some(repeatsJsonKey)
    ? null
    : {
        request: decodeProtocolRequest({
          origin: ex.origin,
          method: ex.method,
          path: ex.pathAndQuery,
          headers: ex.requestHeaders ?? undefined,
          body: ex.requestBody,
        }),
        entry: null,
      }

/** `operation` requirement over two host-recorded requests: the citation is the claim's decoded operation. */
export const operationRequirement = (
  claim: RecordedRequest,
  citation: RecordedRequest,
): EvidenceBindingRequirement => ({
  dimension: 'operation',
  claim: requestOperation(claim),
  citation: requestOperation(citation),
})

/** A host transcript record as the structured-claims evaluator keeps it: request headers, no request body. */
export interface HeaderedTranscriptRecord {
  readonly exchangeId: string
  readonly seq: number
  readonly request?: Omit<RecordedRequest, 'requestHeaders' | 'requestBody'> & {
    readonly headers?: Readonly<Record<string, string>>
    readonly personaHandle?: string | null
    readonly bodySha256?: string
  }
}

/**
 * A present/absent body differential: the absent arm is an EARLIER, distinct record of the present arm's exact request
 * (same decoded operation, `pathAndQuery`, request-body digest and non-credential header plane) by the same
 * host-attested actor. The header plane drops volatile transport headers, so those must also repeat verbatim (a
 * reflected correlation id is otherwise the whole differential); only the broker-stamped trace id may differ. An
 * anonymous or missing request is unobserved and never binds.
 */
export function recordsBindDifferential(
  present: HeaderedTranscriptRecord | undefined,
  absent: HeaderedTranscriptRecord | undefined,
): boolean {
  const [a, b] = [present?.request, absent?.request]
  if (!a || !b || !(absent!.seq < present!.seq) || a.pathAndQuery !== b.pathAndQuery) return false
  if (!a.bodySha256 || a.bodySha256 !== b.bodySha256) return false
  const volatile = (r: typeof a): string =>
    JSON.stringify(
      Object.entries(r.headers ?? {})
        .map(([k, v]) => [k.trim().toLowerCase(), v.trim()])
        .filter(([k]) => isVolatileTransportHeader(k!) && k !== 'x-kovo-trace-id')
        .sort(([x], [y]) => (x! < y! ? -1 : x! > y! ? 1 : 0)),
    )
  if (volatile(a) !== volatile(b)) return false
  const req = (r: typeof a): RecordedRequest => ({ ...r, requestHeaders: r.headers ?? null })
  const plane = (r: typeof a): HeaderPlane => ({
    requestHeaders: r.headers ?? {},
    attestedAuthHeaders: [],
  })
  return bindEvidence([
    operationRequirement(req(a), req(b)),
    actorIdRequirement(a.personaHandle, b.personaHandle),
    { dimension: 'requestPlane', claim: plane(a), citation: plane(b) },
  ]).bound
}

/** `principal` requirement over host-attested actor ids: the citation was issued by the claim's actor. */
export const actorIdRequirement = (
  claimActorId: string | null | undefined,
  citationActorId: string | null | undefined,
): EvidenceBindingRequirement => ({
  dimension: 'principal',
  via: 'actor_id',
  claimActorId: claimActorId ?? null,
  citationActorId: citationActorId ?? null,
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
const principalFingerprint = (ex: HeaderPlane): string | null => {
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
      if (r.via === 'impact_step')
        return sameImpactTarget(r.citation, r.claim) ? null : 'object_not_exact'
      return matchesBoundTerminalControl(r.citation, r.claim, r.context) ? null : 'object_not_exact'
    }
    case 'principal': {
      if ('via' in r) {
        const [claimed = '', cited = ''] = [r.claimActorId, r.citationActorId].map(a =>
          (a ?? '').trim().toLowerCase(),
        )
        if (!claimed || !cited) return 'unobserved_fact'
        return claimed === cited ? null : 'principal_mismatch'
      }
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
    case 'origin': {
      const claimed = normalizeHttpOrigin(r.claim),
        cited = normalizeHttpOrigin(r.citation)
      if (claimed === null || cited === null) return 'unobserved_fact'
      return claimed === cited ? null : 'origin_mismatch'
    }
    default:
      return assertNeverRequirement(r)
  }
}

/**
 * Bind a citation to its claim along every required dimension. Bound only when at least one requirement is given and
 * every requirement binds; otherwise the first missing-evidence requirement if any (never order-dependent), else the
 * first contradicting one, with its dimension, index, and typed reason.
 */
export function bindEvidence(required: readonly EvidenceBindingRequirement[]): EvidenceBinding {
  if (required.length === 0)
    return Object.freeze({
      bound: false,
      kind: 'missing',
      reason: 'no_requirement',
      missingEvidence: 'evidence_binding_requirement',
    })
  // Missing evidence wins over a contradiction anywhere in the list (order-free): an unobserved fact never refutes.
  let contradiction: UnboundEvidence | null = null
  for (const [index, r] of required.entries()) {
    const reason = unboundReason(r)
    if (reason === null) continue
    const dimension = r.dimension
    if (!isContradiction(reason)) {
      const missingEvidence =
        reason === 'unobserved_fact'
          ? (`observed_${dimension}_fact` as const)
          : (`bound_${dimension}` as const)
      return Object.freeze({
        bound: false,
        kind: 'missing',
        reason,
        dimension,
        index,
        missingEvidence,
      })
    }
    contradiction ??= Object.freeze({
      bound: false,
      kind: 'contradicted',
      reason,
      dimension,
      index,
      missingEvidence: `bound_${dimension}` as const,
    })
  }
  if (contradiction) return contradiction
  return Object.freeze({
    bound: true,
    dimensions: Object.freeze([...new Set(required.map(r => r.dimension))]),
  })
}
