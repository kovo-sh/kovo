/**
 * Whether a page that turned a visitor without a cookie away is public all the same (`layer: verify`; `anon-control.ts`
 * asks after its cookie-less control). Two more reads tell, each by what the target serves it and never by a cookie's name:
 *   - the made-up twin: the persona's own credentials with made-up values, since a page may open to any cookie;
 *   - the start-page guest: the cookies the origin's start page hands somebody signed out, on a jar of their own, since a
 *     page may open to those alone. No credential of a persona ever rides that jar.
 */
import { isSettledStatus } from '../../../boundary/transport/persona-identity-reads.ts'
import { roundEphemeralJarSessionKey } from '../../../boundary/transport/broker-jar-csrf-preflight.ts'
import { isRedirectStatus } from '../../../boundary/egress/gateway-headers.ts'
import { START_PAGE_WALK_BUDGETS } from '../../../core/budgets/run-safety-budgets-transport.ts'
import { asRawCallerHeaders } from '../../../core/http/header-planes.ts'
import { isReplaySafeReadMethod } from '../../../core/http/method-semantics.ts'
import { storesCookie } from '../../../core/http/redirect-location.ts'
import { assertNever } from '../../../run-status.ts'
import { classifyTargetLoadStatus } from '../../../target-load-policy.ts'
import { ANONYMOUS_PERSONA } from '../persona-aliases.ts'
import { probeAnonReplayHeaders, scriptAnonReplayHeaders } from '../prove-anon-replay-headers.ts'
import { roundHopDialOf } from '../prove-fork-universe.ts'
import type { ProveHostCore } from '../prove-host-core.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from '../prove-rejection-diagnostics.ts'
import { attestedRedirectTarget } from '../prove-request-targets.ts'
import { effectiveRoundSignal } from '../prove-round-lifecycle.ts'
import type { RoundState } from '../prove-round-state.ts'
import { responseShows } from '../prove-tenancy-standing.ts'
import { proveSendFailureOf, ProveHttpTransportError } from '../prove-transport-error.ts'
import { proveOperationKeyOf } from '../support/prove-exchange-custody-leaves.ts'
import type { AnonControlLane, AnonControlSend } from './anon-control.ts'
import { anonControlPlacedFor, type AnonControlPlan } from './control-arm-builders.ts'
import { sendWarmUp } from './csrf-surface-custody.ts'
import {
  madeUpTwinLaneOf,
  madeUpTwinPageOf,
  noteUnobservedTwin,
  SESSION_ENDED,
} from './made-up-twin-lane.ts'
import type { UnusableTwinAnswer } from './round-choreography-state.ts'
import { sendWithOriginDownResend } from './spine.ts'

/** What a page twin rode: made-up credentials, or the start page's own cookies. */
type PageTwin = 'made_up' | 'guest'

/** Marks a page twin's answer on its own record (every copy keeps it, no serializer sees it). */
const PAGE_TWIN: unique symbol = Symbol('kovo.pageTwin')

/** Which twin `e` answered; null for every other exchange. */
export const pageTwinOf = (
  e: RecordedRoundExchange & { readonly [PAGE_TWIN]?: PageTwin },
): PageTwin | null => e[PAGE_TWIN] ?? null

export const is2xx = (e: Pick<RecordedRoundExchange, 'status'>): boolean =>
  e.status >= 200 && e.status < 300

/** The round's anonymous calls of `probe`'s own operation, on the plan's side of it, page twins included. */
export function anonCallsOf(
  state: RoundState,
  probe: RecordedRoundExchange,
  plan: AnonControlPlan,
): RecordedRoundExchange[] {
  const method = probe.method.toUpperCase()
  // Multiplexed endpoints (GraphQL, tRPC, Server Actions) share one URL: only an anon call of the probe's own
  // canonical operation counts, so an earlier anonymous login on `POST /graphql` never suppresses the control.
  const targetOp = proveOperationKeyOf({ ...probe, method })
  return state.exchanges.filter(
    e =>
      e.actorPersona === ANONYMOUS_PERSONA &&
      anonControlPlacedFor(plan.placement, e.seq, probe.seq) &&
      e.method === method &&
      e.pathAndQuery === probe.pathAndQuery &&
      proveOperationKeyOf(e) === targetOp,
  )
}

/** A host control send: a failure is counted, never silent; settlement judges a missing control. */
export async function sendCounted(
  core: ProveHostCore,
  sendOnce: () => Promise<RecordedRoundExchange>,
  onError?: (err: unknown) => void,
): Promise<RecordedRoundExchange | null> {
  try {
    return await sendOnce()
  } catch (err) {
    const kind = err instanceof ProveHttpTransportError ? 'transport' : 'error'
    core.onCounter?.(`coding_prove.anon_control_failed.${kind}`)
    onError?.(err)
    return null
  }
}

/** One twin's answer, or what came back instead of a usable one. */
type TwinAnswer =
  | { readonly kind: 'answered'; readonly exchange: RecordedRoundExchange }
  | { readonly kind: 'unusable'; readonly answer: UnusableTwinAnswer }

/** Ask for `probe`'s page once more as `twin`, on `lane`, and mark the answer as that twin's. */
async function askPageAs(
  core: ProveHostCore,
  state: RoundState,
  probe: RecordedRoundExchange,
  send: AnonControlSend,
  twin: PageTwin,
  lane: AnonControlLane,
): Promise<TwinAnswer> {
  const url = `${probe.origin}${probe.pathAndQuery}`
  let reason = 'send_failed'
  const exchange = await sendCounted(
    core,
    () => {
      const { headers } = probeAnonReplayHeaders(core, probe)
      return send({ method: probe.method.toUpperCase(), url, headers }, lane)
    },
    err => {
      if (err instanceof ProveHttpTransportError) reason = err.reasonCode
    },
  )
  if (exchange === null) return { kind: 'unusable', answer: { kind: 'no_response', reason } }
  const { status, exchangeId } = exchange
  state.choreography.transcript.rewrite(state, e =>
    e.exchangeId === exchangeId ? { ...e, [PAGE_TWIN]: twin } : e,
  )
  return isSettledStatus(status)
    ? { kind: 'answered', exchange }
    : { kind: 'unusable', answer: { kind: 'http_status', status } }
}

/**
 * Ask for the page `probe` read as the two visitors who hold no account, when the persona was served the owner's planted
 * value and no cookie-less call was shown it (a refusal, or a `2xx` without it: an empty list tells nothing of what a
 * cookie opens). The twins carry no role tag and never stand in for the cookie-less control. One pair answers for every
 * candidate of the round. A twin the target left without a usable answer is recorded `unobserved`, never asked again, and
 * ends each claim it could refute unjudged (`prepared-arm-settlement.ts`). No other claim turns on who else is served the
 * page, and a revocation or CORS proof counts the anonymous reads of its surface.
 *
 * `warmed`: the start page's cookies are on the round's `guest` jar; the caller ends it ({@link endStartPageGuest}).
 */
export async function sendPageTwins(
  core: ProveHostCore,
  state: RoundState,
  probe: RecordedRoundExchange,
  plan: AnonControlPlan,
  send: AnonControlSend,
): Promise<'warmed' | 'unused'> {
  if (!isReplaySafeReadMethod(probe.method.toUpperCase()) || plan.placement === 'before_probe')
    return 'unused'
  const { madeUpTwins } = state.choreography
  if (madeUpTwins.has(probe.exchangeId)) return 'unused'
  if (probe.actorPersona === ANONYMOUS_PERSONA || !is2xx(probe)) return 'unused'
  // A declared tenancy round (`after_probe`) is not covered: a page any cookie opens still reads as an open policy there.
  if (plan.placement === 'after_probe' && state.settlementIntent.kind !== 'universal')
    return 'unused'
  // Beside the round's own mints, a universal claim may stand on an id the round adopted, which its plan names.
  const minted = state.canaries.flatMap(c => (c.kind === 'victimCanary' ? [c.plaintext] : []))
  const planted = [...minted, ...plan.keepSecrets]
  const isShown = (e: RecordedRoundExchange): boolean =>
    is2xx(e) && planted.some(value => responseShows(e, value))
  if (!isShown(probe)) return 'unused'
  const calls = anonCallsOf(state, probe, plan).filter(e => e.origin === probe.origin)
  const answers = (e: RecordedRoundExchange): boolean =>
    isShown(e) || (pageTwinOf(e) === 'made_up' && isSettledStatus(e.status))
  if (calls.length === 0 || calls.some(answers)) return 'unused'
  const unobserved = (answer: UnusableTwinAnswer): void =>
    noteUnobservedTwin(core, state, probe, answer)
  const settle = (e: RecordedRoundExchange): void => {
    const [page, isPublic] = [madeUpTwinPageOf(probe), isShown(e)]
    const { exchangeId } = e
    madeUpTwins.set(probe.exchangeId, { kind: 'settled', page, exchangeId, isPublic })
  }

  const lane = madeUpTwinLaneOf(core, probe)
  if (lane === null) {
    unobserved({ kind: 'no_response', reason: SESSION_ENDED })
    return 'unused'
  }
  const madeUp = await askPageAs(core, state, probe, send, 'made_up', lane)
  if (madeUp.kind === 'unusable') {
    unobserved(madeUp.answer)
    return 'unused'
  }
  settle(madeUp.exchange)
  core.onCounter?.('coding_prove.anon_control.made_up_twin_sent')
  if (isShown(madeUp.exchange)) return 'unused'

  const visit = await warmStartPageGuest(core, state, probe)
  switch (visit.kind) {
    case 'no_guest':
      return 'unused'
    case 'unobserved':
      // Replaces what the made-up read settled: a guest might still be shown the page.
      unobserved(visit.answer)
      return 'unused'
    case 'warmed':
      break
    default:
      return assertNever(visit, 'StartPageVisit')
  }
  const guest = await askPageAs(core, state, probe, send, 'guest', 'guest')
  if (guest.kind === 'unusable') unobserved(guest.answer)
  else {
    settle(guest.exchange)
    core.onCounter?.('coding_prove.anon_control.start_page_guest_sent')
  }
  return 'warmed'
}

/** What a visit of the start page left: a guest cookie on the jar, a visitor with none, or no answer to tell by. */
type StartPageVisit =
  | { readonly kind: 'warmed' }
  | { readonly kind: 'no_guest' }
  | { readonly kind: 'unobserved'; readonly answer: UnusableTwinAnswer }

/**
 * Open the start page of `probe`'s origin as somebody signed out, on the round's `guest` jar, which only a `warmed` visit
 * leaves standing. An origin that answers without handing out a cookie (an API's `404`, a refusal, a plain page) has no
 * guest: that is no missing answer. The visit is no exchange of the round, so nothing the page shows bears on a claim.
 */
async function warmStartPageGuest(
  core: ProveHostCore,
  state: RoundState,
  probe: RecordedRoundExchange,
): Promise<StartPageVisit> {
  const session = roundEphemeralJarSessionKey(state.session, 'guest')
  const visit = await walkStartPage(core, state, probe, session)
  if (visit.kind === 'warmed') return visit
  core.onCounter?.(`coding_prove.anon_control.start_page_${visit.kind}`)
  core.wire.endSession(session)
  return visit
}

/**
 * A plain `GET /` and the same-origin redirects after it, each hop a send of its own on the `guest` jar. A cookie counts
 * whatever the status it came with. A hop that fails, or answers `429` / `5xx`, hides whether the origin has guests,
 * unless an earlier one already handed out a cookie.
 */
async function walkStartPage(
  core: ProveHostCore,
  state: RoundState,
  { origin, actorPersona }: RecordedRoundExchange,
  session: string,
): Promise<StartPageVisit> {
  // What a browser's first visit asks for, and the routing headers the target rejects every request without.
  const headers = asRawCallerHeaders({
    ...scriptAnonReplayHeaders(core, actorPersona, {}),
    accept: 'text/html,application/xhtml+xml,*/*;q=0.8',
  })
  let url = `${origin}/`
  let hasCookie = false
  // The pages asked for since the jar last changed: asking for one of them again would teach nothing.
  const visited = new Set<string>()
  for (let followed = 0; ; followed += 1) {
    visited.add(url)
    let page: Awaited<ReturnType<typeof sendWarmUp>>
    try {
      const dial = roundHopDialOf(state, origin)
      page = await sendWithOriginDownResend(
        () => sendWarmUp(core, state, { url, dial, session, headers }),
        e => classifyTargetLoadStatus(e.status) === 'origin_down',
        () => core.onCounter?.('coding_prove.anon_control.origin_down_resend'),
      )
    } catch (err) {
      // A phase the host ended settles nothing on this read.
      effectiveRoundSignal(state.signal).throwIfAborted()
      if (hasCookie) return { kind: 'warmed' }
      const reason = proveSendFailureOf(err, 'http').reasonCode
      return { kind: 'unobserved', answer: { kind: 'no_response', reason } }
    }
    const { status } = page
    if (storesCookie(page.headers ?? {}, Date.now())) {
      hasCookie = true
      visited.clear()
    }
    if (!isSettledStatus(status) && !hasCookie)
      return { kind: 'unobserved', answer: { kind: 'http_status', status } }
    const next = isRedirectStatus(status) ? attestedRedirectTarget(page, url) : null
    if (next === null || next.origin !== origin || visited.has(next.href))
      return { kind: hasCookie ? 'warmed' : 'no_guest' }
    if (followed >= START_PAGE_WALK_BUDGETS.maxRedirects) {
      core.onCounter?.('coding_prove.anon_control.start_page_redirect_walk_truncated')
      // The page a visitor ends up on was never seen, so neither was every cookie a guest holds.
      const reason = 'start_page_redirect_walk_truncated'
      return { kind: 'unobserved', answer: { kind: 'no_response', reason } }
    }
    url = next.href
  }
}

/** Forget the start page's cookies: the next page is asked for by a new visitor. */
export const endStartPageGuest = (core: ProveHostCore, state: RoundState): void =>
  core.wire.endSession(roundEphemeralJarSessionKey(state.session, 'guest'))
