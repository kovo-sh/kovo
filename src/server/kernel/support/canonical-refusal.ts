/**
 * c60-4dbb02aa5b (R3-05): the ONE exchange-level refusal reading. Every oracle that credits "this control was refused"
 * or "this act did not land" asks {@link exchangeRefusal} (anonymous arms go through `anonReplayRefusal`, which adds
 * the credential-free identity, method-override bar and leak veto on top of this reading).
 *
 *   - Wire-attested status first: `401` / `403` / non-gone `404` is a refusal on any method.
 *   - A `2xx` "semantic denial" (body code, envelope or typed error) is credited on a side-effect-free read only when
 *     nothing was served: a code-basis typed structured denial or bare denial envelope (no data beside the error), or a
 *     GraphQL result its own response grammar marks as producing no data; a GraphQL read that served any root (partial
 *     data beside a sibling's field error) never refuses. Message text never refuses.
 *   - A tRPC `2xx` (read or write) that served a `result` in any sealed reading never refuses, whatever error rides
 *     beside it (c60-7447775396).
 *   - A state-changing request is refused only when the C47 commit reading ({@link mutationMayHaveCommitted}) proves
 *     nothing committed: a REST `2xx` soft denial never does, and a GraphQL `2xx` mutation does only when every root is
 *     cleanly refused (a partial-data response whose sibling root committed is no refusal: fail closed).
 *   - A non-`2xx`, non-wire-denial status refuses only on a code-basis (never text) denied / not-found reading; a denied
 *     one without a typed structured denial error reads `untyped_denial`, never `auth_denied`, and so does a login / IdP
 *     bounce on any status (a Server Action redirect to its login page included, typed flag or not).
 *
 * Every body reading goes through the sealed JSON readings ({@link sealedResponseJsonReadings}): a repeated JSON key
 * (a served `data` root shadowed by a later `data: null`) refuses only when every reading refuses (fail closed).
 *
 * Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
import { ENVELOPE_SLOT_FOLD } from '../../protocol/operation-ir.ts'
import { mutationMayHaveCommitted } from '../fact-graph/builder.ts'
import { gqlCleanlyRefused } from '../fact-graph/bounded-json-walk.ts'
import {
  isHttp2xx,
  isNotFoundOutcome,
  isRefusalOutcome,
  isSubstantiveMetaKey,
  decodesNotFound,
  decodesRefusal,
  jsonSubstantiveness,
} from '../fact-graph/predicates.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import { isLoginBounce } from './login-bounce.ts'
import {
  principalPlanesOf,
  sealedResponseJsonReadings,
  structuredResultOf,
} from './principal-planes.ts'
import { isMethodOverridden } from './tenancy-visibility-helpers.ts'
import { foldStatus, outcomeIsAuthDenial, outcomeIsDeniedOrNotFound } from './typed-outcome.ts'

/**
 * The refusal reading of one exchange: an authorization denial attested on the wire (`401` / `403`) or by a `2xx` /
 * typed structured denial, a not-found answer, an untyped non-`2xx` denial (a code-basis denied reading with no typed
 * structured denial error: in practice a `3xx` to a login / IdP page), or no refusal at all. An untyped denial is a
 * refusal (the request was not served) but never an attested authorization denial: a login-form round trip redirected
 * back to its login page is no denied baseline or negative control.
 */
export type ExchangeRefusal = 'auth_denied' | 'not_found' | 'untyped_denial' | 'none'

/**
 * A scalar member the REST envelope grammar reads as an envelope slot ({@link ENVELOPE_SLOT_FOLD}, case- and `_` / `-`
 * -insensitive: `msg`, `correlation_id`, `trace-id`), never under the wire-body member `data` (`data_` stays wire body).
 */
const envelopeSlotScalar = (k: string, v: unknown): boolean => {
  const fold = k.toLowerCase().replaceAll('_', '').replaceAll('-', '')
  return (
    (typeof v === 'string' || typeof v === 'number') &&
    fold !== 'data' &&
    ENVELOPE_SLOT_FOLD.has(fold)
  )
}

/**
 * A bare denial envelope: a JSON object whose every member is `null`, a scalar under a registered envelope-meta key or
 * an envelope slot ({@link envelopeSlotScalar}: a gateway's `{ code: 401, msg, correlation_id }`), or a nested value the
 * bounded walk proves `empty` (a `truncated` walk fails closed). Unlike the record-level substance reading, data riding
 * beside the error (`data`, `item`, a non-slot sibling scalar) is never hidden by the error carrier.
 */
function bareDenialEnvelope(json: unknown): boolean {
  if (json === null || typeof json !== 'object' || Array.isArray(json)) return false
  return Object.entries(json).every(([k, v]) =>
    v === null
      ? true
      : typeof v === 'object'
        ? jsonSubstantiveness(v) === 'empty'
        : isSubstantiveMetaKey(k) || envelopeSlotScalar(k, v),
  )
}

/**
 * A GraphQL result the protocol itself marks as producing nothing: every (batch) item carries errors with no nested
 * path and `data` is absent / `null` / only error-named `null` roots ({@link gqlCleanlyRefused} over any error object).
 * The basis is the GraphQL response grammar, never the error message text.
 */
const gqlNoDataResult = (f: FactExchange): boolean =>
  f.transport === 'graphql' && everyReading(f, r => gqlCleanlyRefused(r, () => true))

/**
 * c60-9ec9e66aef: whether `p` holds in EVERY sealed JSON reading of `f`'s response ({@link sealedResponseJsonReadings}:
 * both readings of a repeated key, never the last-wins fold alone); a cut wire text may hold anything, so never.
 */
function everyReading(f: FactExchange, p: (json: unknown) => boolean): boolean {
  const sealed = sealedResponseJsonReadings(f)
  return sealed.kind === 'read' && sealed.readings.every(p)
}

/**
 * A GraphQL read whose (batch) result served a root: `data` (any item) is a non-object, or holds a non-`null` root
 * besides `__typename` (partial data beside field errors). A served root is never hidden by a sibling's error.
 */
const gqlServedRoot = (json: unknown): boolean =>
  (Array.isArray(json) ? json : [json]).some(item => {
    const data: unknown =
      item !== null && typeof item === 'object' ? (item as { data?: unknown }).data : undefined
    if (data === undefined || data === null) return false
    if (typeof data !== 'object' || Array.isArray(data)) return true
    return Object.entries(data).some(([k, v]) => k !== '__typename' && v !== null)
  })

/** A state-changing request: not a read, or a read-typed method the request overrides into a write. */
const stateChanging = (f: FactExchange): boolean => !f.isReadOperation || isMethodOverridden(f)

/** Whether `f` is refused (see module doc). */
function refused(f: FactExchange): boolean {
  if (outcomeIsDeniedOrNotFound(foldStatus(f.status))) return true
  const two = isHttp2xx(f.status)
  const write = stateChanging(f)
  // c60-7447775396: a tRPC 2xx whose (batch) item serves a `result` in ANY sealed reading refuses nothing (read or
  // write): a typed FORBIDDEN `error` beside it, an `error: null` shadowed by a later error, or a served `result` shadowed
  // by a later `result: null` never hides it; a cut body may serve one, so it fails closed too.
  if (two && f.transport === 'trpc' && structuredResultOf(f, principalPlanesOf(f)) !== 'none')
    return false
  // A committed write (a GraphQL partial-data mutation whose sibling root committed included) refuses nothing.
  if (write && mutationMayHaveCommitted(f)) return false
  // A GraphQL 2xx read that served any root refuses nothing.
  if (!write && two && f.transport === 'graphql' && !everyReading(f, r => !gqlServedRoot(r)))
    return false
  return decodesRefusal(f) && decodedRefusalHolds(f, two, write)
}

/** C70-W1A: a non-wire decoded refusal counts only on a structured-code basis (or the GraphQL no-data grammar), never prose. */
function decodedRefusalHolds(f: FactExchange, two: boolean, write: boolean): boolean {
  const code = f.semanticOutcomeBasis === 'code'
  if (!two) return code
  if (f.isSubstantive) return false
  const typed = isRefusalOutcome(f)
  if (write) return code && typed
  return gqlNoDataResult(f) || (code && (typed || everyReading(f, bareDenialEnvelope)))
}

/**
 * The canonical refusal reading of one exchange (see module doc). A refusal reads `not_found` when the wire status or
 * the attested semantic outcome is not-found; a non-`2xx` denial without a typed structured denial error reads
 * `untyped_denial`; else `auth_denied`.
 */
export function exchangeRefusal(f: FactExchange): ExchangeRefusal {
  if (!refused(f)) return 'none'
  const wire = foldStatus(f.status)
  if (outcomeIsAuthDenial(wire)) return decodesNotFound(f) ? 'not_found' : 'auth_denied'
  // Label only: `refused` above already settled the strict credit, so the loose decode names the refusal kind.
  if (wire.kind === 'not_found' || decodesNotFound(f) || isNotFoundOutcome(f)) return 'not_found'
  // kernel-r305 P0: a login / IdP bounce (a REST `3xx`, or a Server Action redirect whose codec flags it typed, `2xx`
  // or `3xx`) is never an attested authz denial; nor is any other non-`2xx` code-basis denial without a typed error.
  if (isLoginBounce(f)) return 'untyped_denial'
  return isHttp2xx(f.status) || f.hasTypedDenialError ? 'auth_denied' : 'untyped_denial'
}

/**
 * Whether `f` is an attested refusal a negative control may credit: an authorization denial or a not-found answer under
 * {@link exchangeRefusal}. An `untyped_denial` (a login / IdP bounce) is refused but never credits a control.
 */
export function isAttestedRefusal(f: FactExchange): boolean {
  const r = exchangeRefusal(f)
  return r === 'auth_denied' || r === 'not_found'
}

/** Whether `f` is refused under the canonical reading ({@link exchangeRefusal} is not `none`). */
export const isRefusedExchange = (f: FactExchange): boolean => exchangeRefusal(f) !== 'none'
