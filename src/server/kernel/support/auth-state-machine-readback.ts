/**
 * What the readback R of `auth_state_machine` proves (pure, fail closed). A read that is now a clean `2xx` proves access by
 * itself. A state-changing R needs a baseline refused with an explicit `403` (a `400` / `422` is workflow state, a `401` a
 * missing session), then either a clean, completed `2xx` with a JSON or empty body (a page may be the rejected form shown
 * again), or a Post-Redirect-Get `302` / `303` plus a persistence witness
 * `verify`: a rejected form is redirected back exactly like an accepted one. The witness follows a host-minted canary only
 * B and R sent, in one of two shapes:
 *   - `stored_canary`: a `200` read by the same principal shows the canary its own request never carries. The same read
 *     between T and R lacked it (so R stored it, not the refused B), and another one between R and `verify` already showed
 *     it (so it is no one-shot flash of the rejected form input);
 *   - `fresh_login`: a request with no session submits the canary as a password and is accepted, after the byte-identical
 *     request with another value was refused (so the endpoint does check the value).
 */
import { isPlainOkStatus, writeAccepted } from '../../protocol/wire-outcome.ts'
import type { FactCustodyView } from '../evidence-view/custody-view.ts'
import { isHttp2xx, isHttpDeniedOrNotFound } from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import { requestSends } from './canary-request-planes.ts'
import { exchangeRefusal, isRefusedExchange } from './canonical-refusal.ts'
import { bindEvidence, operationRequirement } from './evidence-binding.ts'
import { sealedResponseJsonReadings } from './principal-planes.ts'
import { principalCredParity } from './request-credentials.ts'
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

/** A redirected write is a readback only together with the exchange that shows it persisted. */
export type ReadbackCapability =
  | { readonly kind: 'read'; readonly r: FactExchange }
  | { readonly kind: 'mutating_2xx'; readonly r: FactExchange }
  | { readonly kind: 'mutating_prg'; readonly r: FactExchange; readonly verify: FactExchange }
type ReadbackGap = {
  readonly kind: 'gap'
  readonly code: 'readback_not_ok' | 'readback_not_read' | 'readback_persistence_unwitnessed'
  readonly reason: string
}
interface ReadbackArms {
  readonly b: FactExchange
  readonly t: FactExchange
  readonly r: FactExchange
  readonly verify: FactExchange | undefined
}

const EXPLICIT_DENIAL_STATUS = 403
/** The value a refused login sent in place of the canary: one token, so it closes no string, field or parameter. */
// @syntactic-regex: rfc RFC 3986 2.3 unreserved characters
const isPlainToken = (s: string): boolean => /^[\w.~-]+$/.test(s)

/** The oracle's own request comparisons (one definition, passed in: a support module never imports an oracle). */
export interface RequestComparison {
  readonly sameOp: (a: FactExchange, b: FactExchange) => boolean
  readonly sameShape: (a: FactExchange, b: FactExchange) => boolean
  /** The canonical request, credentials included; `null` when it cannot be read whole. */
  readonly signature: (q: SealedReq) => string | null
  readonly isInertRead: (x: FactExchange) => boolean
}

const gap = (code: ReadbackGap['code'], reason: string): ReadbackGap => ({
  kind: 'gap',
  code,
  reason,
})

export function readbackCapabilityOf(
  v: FactCustodyView,
  graph: EvidenceFactGraph,
  arms: ReadbackArms,
  compare: RequestComparison,
): ReadbackCapability | ReadbackGap {
  const { b, r, verify } = arms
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
      : gap(
          'readback_persistence_unwitnessed',
          'a page or text answered 2xx may be the rejected form shown again',
        )
  }
  if (!exchangeIsPostRedirectGet(r) || r.hasTypedDenialError || r.isMasked || r.isJobStub)
    return gap('readback_not_ok', 'readback neither a clean 2xx nor a same-origin 302 / 303')
  if (verify === undefined || !isPersisted(v, graph, { ...arms, verify }, compare))
    return gap(
      'readback_persistence_unwitnessed',
      'a redirected write proves nothing alone: send a minted canary in it, then bind as verify either a read that ' +
        'shows the canary (the same read lacked it between transition and readback, and showed it once before), or a ' +
        'signed-out login with it (after the same login with a wrong value was refused)',
    )
  return { kind: 'mutating_prg', r, verify }
}

type WitnessArms = ReadbackArms & { readonly verify: FactExchange }

/** `verify` shows that R stored a host-minted canary no exchange but B and R submitted before it. */
function isPersisted(
  v: FactCustodyView,
  graph: EvidenceFactGraph,
  arms: WitnessArms,
  compare: RequestComparison,
): boolean {
  const { b, r, verify } = arms
  if (verify.origin !== r.origin || !v.before(r, verify)) return false
  // Any other act that may land between R and the witness may have stored or activated the value itself.
  const isQuiet = graph.exchanges.every(
    x =>
      x === r ||
      x === verify ||
      !v.mayLieIn(x, r, verify, []) ||
      compare.isInertRead(x) ||
      isDenied(x) ||
      isLoginRefusal(x),
  )
  if (!isQuiet) return false
  return graph.mintedCanaries.some(({ value }) => {
    if (!isPlainToken(value) || !requestSends(r, value)) return false
    const isSoleWrite = graph.exchanges.every(
      x => x === b || x === r || x === verify || v.before(verify, x) || !requestSends(x, value),
    )
    if (!isSoleWrite) return false
    return verify.isReadOperation
      ? showsStoredCanary(v, graph, arms, value, compare)
      : isFreshLogin(v, graph, arms, value, compare)
  })
}

function showsStoredCanary(
  v: FactCustodyView,
  graph: EvidenceFactGraph,
  { t, r, verify }: WitnessArms,
  canary: string,
  compare: RequestComparison,
): boolean {
  if (verify.canonicalActor !== r.canonicalActor || requestSends(verify, canary)) return false
  const sig = compare.signature(sealedReq(v, verify))
  /** Whether `x`, a served `200`, shows the canary; `null` when its body cannot be read whole. */
  const shows = (x: FactExchange): boolean | null =>
    isPlainOkStatus(x.status) && isCleanOk(x) ? (v.responseText(x)?.includes(canary) ?? null) : null
  const isSameRead = (x: FactExchange): boolean =>
    x !== verify &&
    x.canonicalActor === verify.canonicalActor &&
    principalCredParity(x, verify) === 'same' &&
    compare.sameShape(x, verify) &&
    compare.signature(sealedReq(v, x)) === sig &&
    bindEvidence([operationRequirement(verify, x)]).bound
  if (sig === null) return false
  const twins = graph.exchanges.filter(isSameRead)
  return (
    shows(verify) === true &&
    twins.some(x => v.before(t, x) && v.before(x, r) && shows(x) === false) &&
    twins.some(x => v.before(r, x) && v.before(x, verify) && shows(x) === true)
  )
}

/** A login answered `401` / `403`, or bounced back to the login page. */
const isLoginRefusal = (x: FactExchange): boolean =>
  isAuthzDenied(x) || exchangeRefusal(x) === 'untyped_denial'

function isFreshLogin(
  v: FactCustodyView,
  graph: EvidenceFactGraph,
  { r, verify }: WitnessArms,
  canary: string,
  compare: RequestComparison,
): boolean {
  if (verify.canonicalActor !== null || compare.sameOp(verify, r)) return false
  const isAccepted =
    exchangeIsPostRedirectGet(verify) ||
    (isCleanOk(verify) && writeAccepted(verify).kind === 'acknowledged')
  const login = sealedReq(v, verify)
  const [head, tail, ...more] = login.body?.text.split(canary) ?? []
  if (!isAccepted || head === undefined || tail === undefined || more.length > 0) return false
  const sig = compare.signature(login)
  if (sig === null) return false
  return graph.exchanges.some(x => {
    if (x.canonicalActor !== null || !v.before(r, x) || !v.before(x, verify)) return false
    const refused = sealedReq(v, x),
      text = refused.body?.text ?? ''
    return (
      isLoginRefusal(x) &&
      compare.sameOp(x, verify) &&
      text.length > head.length + tail.length &&
      text.startsWith(head) &&
      text.endsWith(tail) &&
      isPlainToken(text.slice(head.length, text.length - tail.length)) &&
      compare.signature({ ex: refused.ex, body: login.body }) === sig
    )
  })
}
