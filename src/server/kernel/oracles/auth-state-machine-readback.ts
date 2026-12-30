/**
 * What the readback R of `auth_state_machine` proves (pure, fail closed). A read that is now a clean `2xx` proves access by
 * itself. A state-changing R needs a baseline refused with an explicit `403` (a `400` / `422` is workflow state, a `401` a
 * missing session), then either a clean, completed `2xx`, or a Post-Redirect-Get `302` / `303` plus a persistence witness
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
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import { requestSends } from '../support/canary-request-planes.ts'
import { exchangeRefusal } from '../support/canonical-refusal.ts'
import { bindEvidence, operationRequirement } from '../support/evidence-binding.ts'
import { principalCredParity } from '../support/request-credentials.ts'
import { exchangeIsPostRedirectGet } from '../support/typed-outcome.ts'
import {
  isAuthzDenied,
  isCleanOk,
  isDenied,
  NO_SKIP,
  requestSig,
  sameOp,
  sameShape,
  sealedReq,
  sigEq,
} from './auth-state-machine-request.ts'
import { isInertRead } from './identity-binding.ts'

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
const NO_PARAM = '\u0000'
/** The value a refused login sent in place of the canary: one token, so it closes no string, field or parameter. */
const isPlainToken = (s: string): boolean => /^[\w.~-]+$/.test(s)

const gap = (code: ReadbackGap['code'], reason: string): ReadbackGap => ({
  kind: 'gap',
  code,
  reason,
})

export function readbackCapabilityOf(
  v: FactCustodyView,
  graph: EvidenceFactGraph,
  arms: ReadbackArms,
): ReadbackCapability | ReadbackGap {
  const { b, r, verify } = arms
  if (r.isReadOperation)
    return isCleanOk(r) ? { kind: 'read', r } : gap('readback_not_ok', 'readback not a clean 2xx')
  if (b.status !== EXPLICIT_DENIAL_STATUS)
    return gap(
      'readback_not_read',
      'readback is not a read, and its baseline was not refused with 403',
    )
  if (isCleanOk(r) && writeAccepted(r).kind === 'acknowledged') return { kind: 'mutating_2xx', r }
  if (!exchangeIsPostRedirectGet(r) || r.hasTypedDenialError || r.isMasked || r.isJobStub)
    return gap('readback_not_ok', 'readback neither a clean 2xx nor a same-origin 302 / 303')
  if (verify === undefined || !isPersisted(v, graph, { ...arms, verify }))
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
function isPersisted(v: FactCustodyView, graph: EvidenceFactGraph, arms: WitnessArms): boolean {
  const { b, r, verify } = arms
  if (verify.origin !== r.origin || !v.before(r, verify)) return false
  // Any other act that may land between R and the witness may have stored or activated the value itself.
  const isQuiet = graph.exchanges.every(
    x =>
      x === r ||
      x === verify ||
      !v.mayLieIn(x, r, verify, []) ||
      isInertRead(graph, x) ||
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
      ? showsStoredCanary(v, graph, arms, value)
      : isFreshLogin(v, graph, arms, value)
  })
}

function showsStoredCanary(
  v: FactCustodyView,
  graph: EvidenceFactGraph,
  { t, r, verify }: WitnessArms,
  canary: string,
): boolean {
  if (verify.canonicalActor !== r.canonicalActor || requestSends(verify, canary)) return false
  const sig = requestSig(sealedReq(v, verify), NO_PARAM, NO_SKIP)
  /** Whether `x`, a served `200`, shows the canary; `null` when its body cannot be read whole. */
  const shows = (x: FactExchange): boolean | null =>
    isPlainOkStatus(x.status) && isCleanOk(x) ? (v.responseText(x)?.includes(canary) ?? null) : null
  const isSameRead = (x: FactExchange): boolean =>
    x !== verify &&
    x.canonicalActor === verify.canonicalActor &&
    principalCredParity(x, verify) === 'same' &&
    sameShape(x, verify) &&
    sigEq(requestSig(sealedReq(v, x), NO_PARAM, NO_SKIP), sig) &&
    bindEvidence([operationRequirement(verify, x)]).bound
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
): boolean {
  if (verify.canonicalActor !== null || sameOp(verify, r)) return false
  const isAccepted =
    exchangeIsPostRedirectGet(verify) ||
    (isCleanOk(verify) && writeAccepted(verify).kind === 'acknowledged')
  const login = sealedReq(v, verify)
  const [head, tail, ...more] = login.body?.text.split(canary) ?? []
  if (!isAccepted || head === undefined || tail === undefined || more.length > 0) return false
  const sig = requestSig(login, NO_PARAM, NO_SKIP)
  return graph.exchanges.some(x => {
    if (x.canonicalActor !== null || !v.before(r, x) || !v.before(x, verify)) return false
    const refused = sealedReq(v, x),
      text = refused.body?.text ?? ''
    return (
      isLoginRefusal(x) &&
      sameOp(x, verify) &&
      text.length > head.length + tail.length &&
      text.startsWith(head) &&
      text.endsWith(tail) &&
      isPlainToken(text.slice(head.length, text.length - tail.length)) &&
      sigEq(requestSig({ ex: refused.ex, body: login.body }, NO_PARAM, NO_SKIP), sig)
    )
  })
}
