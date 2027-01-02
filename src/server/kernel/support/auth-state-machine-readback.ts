/**
 * What the readback R of `auth_state_machine` proves (pure, fail closed). A read that is now a clean `2xx` proves access by
 * itself. A state-changing R needs a baseline refused with an explicit `403` (a `400` / `422` is workflow state, a `401` a
 * missing session), then a clean, completed `2xx` with a JSON or empty body. A page may be the rejected form shown again,
 * and a rejected form is redirected back exactly like an accepted one, so neither ever proves that the write persisted.
 */
import { writeAccepted } from '../../protocol/wire-outcome.ts'
import type { FactCustodyView } from '../evidence-view/custody-view.ts'
import { isHttp2xx, isHttpDeniedOrNotFound } from '../fact-graph/predicates.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import { exchangeRefusal, isRefusedExchange } from './canonical-refusal.ts'
import { sealedResponseJsonReadings } from './principal-planes.ts'
import { exchangeIsPostRedirectGet } from './typed-outcome.ts'

/** A request as the sealed view decodes it. `ex` is the header / target projection (its body fields are the sealed ones);
 * `body: null` = kept only pre-parsed or unobservable, so its signature never matches and it never carries a parameter. */
export interface SealedReq {
  readonly ex: FactExchange
  readonly body: { readonly json: unknown; readonly text: string } | null
}
export function sealedReq(v: FactCustodyView, ex: FactExchange): SealedReq {
  const b = v.requestPayload(ex)
  const body =
    b.kind === 'wire'
      ? { json: b.json, text: b.text }
      : b.kind === 'none'
        ? { json: undefined, text: '' }
        : null
  return { ex: { ...ex, requestBody: body?.text ?? null, requestJson: body?.json }, body }
}
export const isCleanOk = (ex: FactExchange): boolean =>
  isHttp2xx(ex.status) &&
  ex.semanticOutcome === 'ok' &&
  !ex.hasTypedDenialError &&
  !ex.isMasked &&
  !ex.isJobStub
/**
 * Canonical refusal (`canonical-refusal.ts`, c60-4dbb02aa5b) on a wire `401` / `403` / `404` or code basis (C70-W1A): a
 * soft-200 write error, message text (a prose-only GraphQL `data: null` included) or a partially committed GraphQL
 * mutation never manufactures a denied baseline / control or excuses an in-window exchange.
 */
const wireOrCode = (ex: FactExchange): boolean =>
  isHttpDeniedOrNotFound(ex.status) || ex.semanticOutcomeBasis === 'code'
export const HTTP_ACCEPTED = 202
export const isDenied = (ex: FactExchange): boolean => isRefusedExchange(ex) && wireOrCode(ex)
/** BH51: B / N custody denial of an existing object; a not-found baseline is an absent object, never a delta. */
export const isAuthzDenied = (ex: FactExchange): boolean =>
  exchangeRefusal(ex) === 'auth_denied' && wireOrCode(ex)

export type ReadbackCapability =
  | { readonly kind: 'read'; readonly r: FactExchange }
  | { readonly kind: 'mutating_2xx'; readonly r: FactExchange }
type ReadbackGap = {
  readonly kind: 'gap'
  readonly code: 'readback_not_ok' | 'readback_not_read' | 'readback_persistence_unwitnessed'
  readonly reason: string
}

const EXPLICIT_DENIAL_STATUS = 403

const gap = (code: ReadbackGap['code'], reason: string): ReadbackGap => ({
  kind: 'gap',
  code,
  reason,
})
const unwitnessed = (): ReadbackGap =>
  gap(
    'readback_persistence_unwitnessed',
    'a redirect or a page also answers a rejected form: use a readback that is a read, or a write answered 2xx JSON',
  )

export function readbackCapabilityOf(
  v: FactCustodyView,
  b: FactExchange,
  r: FactExchange,
): ReadbackCapability | ReadbackGap {
  if (r.isReadOperation)
    return isCleanOk(r) ? { kind: 'read', r } : gap('readback_not_ok', 'readback not a clean 2xx')
  if (b.status !== EXPLICIT_DENIAL_STATUS)
    return gap(
      'readback_not_read',
      'readback is not a read, and its baseline was not refused with 403',
    )
  if (isCleanOk(r) && writeAccepted(r).kind === 'acknowledged') {
    const json = sealedResponseJsonReadings(r)
    return (json.kind === 'read' && json.readings.some(x => x !== undefined)) ||
      v.responseText(r) === ''
      ? { kind: 'mutating_2xx', r }
      : unwitnessed()
  }
  const isCleanRedirect =
    exchangeIsPostRedirectGet(r) && !r.hasTypedDenialError && !r.isMasked && !r.isJobStub
  return isCleanRedirect
    ? unwitnessed()
    : gap('readback_not_ok', 'a state-changing readback was not answered with a clean 2xx')
}
