/**
 * EP-W0 (Move M2a, R3-05): the ONE clean wire refusal predicate shared by the tenancy handle veto (issuer + redeemer planes)
 * and the authz causal bridge (refused prior-round hops). A refusal is CLEAN only when the wire itself says nothing was
 * fulfilled: a single-operation exchange (`isSingleOperation`: REST or one path-encoded RPC procedure, never a batch,
 * `#opId`-multiplexed or framed transport whose error envelope may carry a partial `data` / `result`, and never a
 * surviving RPC `result`) with no method override, an integer status in the caller's {@link RefusalScope}, no `Location` / `Refresh` /
 * `Authorization` response header, and a complete response envelope. A cut, flagged or lossy envelope is `blind`.
 *
 * Cookie names never decide standing: a caller that cannot scan `Set-Cookie` values (redeemer / bridge planes) fails closed
 * on any `Set-Cookie`; the issuer plane scans every `Set-Cookie` value as an issued token.
 *
 * Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
import type { EnvelopeCompleteness } from '../evidence-view/types.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import { isSingleOperation } from './declared-policy-binding.ts'
import { isMethodOverridden } from './tenancy-visibility-helpers.ts'
import { respHdr } from './tenancy-static-media.ts'
import { foldStatus, outcomeIsClientRejection, outcomeIsDeniedOrNotFound } from './typed-outcome.ts'
import { BROKER_CUT_MARK_HEADER } from '../../core/http/stream-horizon.ts'

/** Which refusal statuses count: denied / not-found (integer 401 / 403 / 404) or the whole client-rejection band. */
export type RefusalScope = 'denied_or_not_found' | 'client_rejection'
/**
 * How an exchange stands as a handle issuer: a `full_issuer` (request arguments + response), a `refused_complete` wire
 * refusal (its complete response only: the refused request handed nothing over), or a `blind` refusal-shaped exchange
 * whose response envelope is not provably whole.
 */
export type IssuerStanding =
  | { readonly kind: 'full_issuer' }
  | { readonly kind: 'refused_complete' }
  | { readonly kind: 'blind'; readonly cause: string }
/** The sealed response envelope as the caller's view reads it (`unobserved`: the seal did not admit the exchange). */
export type ResponseEnvelope = EnvelopeCompleteness['kind'] | 'unobserved'

const FULL_ISSUER: IssuerStanding = Object.freeze({ kind: 'full_issuer' })
const REFUSED_COMPLETE: IssuerStanding = Object.freeze({ kind: 'refused_complete' })

/** Surviving GraphQL / tRPC / JSON-RPC result payload: a partial-execution response is never a denied error page. */
export const hasStructuredResult = (f: FactExchange): boolean =>
  (f.transport === 'graphql' || f.transport === 'trpc' || f.transport === 'jsonrpc') &&
  (Array.isArray(f.responseJson) ? f.responseJson : [f.responseJson]).some(r => {
    if (!r || typeof r !== 'object') return false
    const o = r as { data?: unknown; result?: unknown }
    return (
      (f.transport === 'graphql' &&
        !!o.data &&
        typeof o.data === 'object' &&
        Object.values(o.data).some(v => v != null)) ||
      (f.transport !== 'graphql' && o.result != null)
    )
  })

const inScope = (f: FactExchange, scope: RefusalScope): boolean => {
  if (typeof f.status !== 'number' || !Number.isInteger(f.status)) return false
  const o = foldStatus(f.status)
  return scope === 'denied_or_not_found'
    ? outcomeIsDeniedOrNotFound(o)
    : outcomeIsClientRejection(o)
}

/** Why a refusal-shaped response is not provably whole (`null`: complete, or no body with no declared non-HEAD length). */
function envelopeGap(f: FactExchange, envelope: ResponseEnvelope): string | null {
  // The broker's reserved cut mark (any case, any value) flags the capture even when the seal saw no body text.
  if (respHdr(f, BROKER_CUT_MARK_HEADER).length) return 'capture_flagged'
  if (envelope === 'complete') return null
  if (envelope !== 'absent') return envelope
  // No body text: a non-HEAD response declaring any non-zero length lost its body (RFC 9110 §8.6).
  return f.method.toUpperCase() !== 'HEAD' &&
    respHdr(f, 'content-length').some(v => v.trim() !== '0')
    ? 'declared_length_mismatch'
    : null
}

/** {@link IssuerStanding} of `f` under `scope` and its sealed response `envelope`. */
export function wireRefusalStanding(
  f: FactExchange,
  scope: RefusalScope,
  envelope: ResponseEnvelope,
): IssuerStanding {
  if (
    !isSingleOperation(f) ||
    isMethodOverridden(f) ||
    !inScope(f, scope) ||
    hasStructuredResult(f) ||
    respHdr(f, 'location').length > 0 ||
    respHdr(f, 'refresh').length > 0 ||
    respHdr(f, 'authorization').length > 0
  )
    return FULL_ISSUER
  const gap = envelopeGap(f, envelope)
  return gap === null ? REFUSED_COMPLETE : Object.freeze({ kind: 'blind', cause: gap })
}

/** Whether `f` is a clean, complete wire refusal under `scope` (see {@link wireRefusalStanding}). */
export const isCleanWireRefusal = (
  f: FactExchange,
  scope: RefusalScope,
  envelope: ResponseEnvelope,
): boolean => wireRefusalStanding(f, scope, envelope).kind === 'refused_complete'
