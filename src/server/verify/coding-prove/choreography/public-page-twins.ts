/**
 * Whether a page that turned a visitor without a cookie away is public all the same (`layer: verify`; `anon-control.ts`
 * asks after its cookie-less control). Two more reads tell, each by what the target serves it and never by a cookie's name:
 *   - the made-up twin: the persona's own credentials with made-up values, since a page may open to any cookie;
 *   - the guest: the cookies the app hands somebody signed out, on its start page or on another page the wire showed to
 *     give one (`guest-entry-pages.ts`), on a jar of their own, since a page may open to those alone. The host opens those
 *     pages anew; no cookie of a persona is ever copied there, since an app may sign a guest's own cookie in.
 */
import { isSettledStatus } from '../../../boundary/transport/persona-identity-reads.ts'
import { roundEphemeralJarSessionKey } from '../../../boundary/transport/broker-jar-csrf-preflight.ts'
import { isRedirectStatus } from '../../../boundary/egress/gateway-headers.ts'
import { START_PAGE_WALK_BUDGETS } from '../../../core/budgets/run-safety-budgets-transport.ts'
import { err, isErr, type Result } from '../../../core/fx/result.ts'
import { asRawCallerHeaders } from '../../../core/http/header-planes.ts'
import { isReplaySafeReadMethod } from '../../../core/http/method-semantics.ts'
import { reachesHost, storedCookiesOf } from '../../../core/http/guest-entry-page.ts'
import { assertNever } from '../../../run-status.ts'
import { classifyTargetLoadStatus } from '../../../target-load-policy.ts'
import { ANONYMOUS_PERSONA } from '../persona-aliases.ts'
import { probeAnonReplayHeaders, scriptAnonReplayHeaders } from '../prove-anon-replay-headers.ts'
import { type HopDial, roundHopDialOf } from '../prove-fork-universe.ts'
import type { ProveHostCore } from '../prove-host-core.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from '../prove-rejection-diagnostics.ts'
import { attestedRedirectTarget } from '../prove-request-targets.ts'
import { effectiveRoundSignal } from '../prove-round-lifecycle.ts'
import type { RoundState } from '../prove-round-state.ts'
import type { ReplayFailure } from '../prove-control-replay.ts'
import { proveSendFailureOf } from '../prove-transport-error.ts'
import { proveOperationKeyOf } from '../support/prove-exchange-custody-leaves.ts'
import type { AnonControlLane, AnonControlSend } from './anon-control.ts'
import { anonControlPlacedFor, type AnonControlPlan } from './control-arm-builders.ts'
import { PAGE_VISIT_ACCEPT, sendWarmUp } from './csrf-surface-custody.ts'
import { type GuestEntry, guestEntriesOf } from './guest-entry-pages.ts'
import {
  madeUpTwinLaneOf,
  madeUpTwinPageOf,
  noteUnobservedTwin,
  SESSION_ENDED,
} from './made-up-twin-lane.ts'
import { ownerPlantedOf, showsOwnerPlanted } from './owner-planted.ts'
import type { UnusableTwinAnswer } from './round-choreography-state.ts'
import { sendWithOriginDownResend } from './spine.ts'

/** Whether the round's `guest` jar was used, so that somebody has to end it. */
type GuestJar = 'opened' | 'unopened'

/** What a page twin rode: made-up credentials, or the cookies a guest is given. */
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

/** No control was recorded: no answer, a body that could not be built, or a throw (a refused call shape, our bug). */
type ControlFailure = ReplayFailure | { readonly kind: 'send_threw' }

/** A host control send: a failure is counted, never silent; settlement judges a missing control. */
export async function sendCounted(
  core: ProveHostCore,
  sendOnce: () => Promise<Result<RecordedRoundExchange, ReplayFailure>>,
  counter = 'coding_prove.anon_control_failed',
): Promise<Result<RecordedRoundExchange, ControlFailure>> {
  try {
    const sent = await sendOnce()
    if (!isErr(sent)) return sent
    switch (sent.error.kind) {
      case 'no_answer':
        core.onCounter?.(`${counter}.transport`)
        return sent
      case 'body_not_built':
        core.onCounter?.(`${counter}.body_not_built`)
        return sent
      default:
        return assertNever(sent.error, 'ReplayFailure')
    }
  } catch {
    core.onCounter?.(`${counter}.error`)
    return err({ kind: 'send_threw' })
  }
}

/** What a visitor's request or a page twin without an answer is recorded with. */
export function twinFailureReasonOf(failure: ControlFailure): string {
  switch (failure.kind) {
    case 'no_answer':
    case 'body_not_built':
      return failure.reasonCode
    case 'send_threw':
      return 'send_failed'
    default:
      return assertNever(failure, 'ControlFailure')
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
  const sent = await sendCounted(core, () => {
    const { headers } = probeAnonReplayHeaders(core, probe)
    return send({ method: probe.method.toUpperCase(), url, headers }, lane)
  })
  if (isErr(sent)) {
    const reason = twinFailureReasonOf(sent.error)
    return { kind: 'unusable', answer: { kind: 'no_response', reason } }
  }
  const exchange = sent.value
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
 * `opened`: a guest went looking for cookies on the round's `guest` jar, which the caller ends ({@link endGuest}).
 */
export async function sendPageTwins(
  core: ProveHostCore,
  state: RoundState,
  probe: RecordedRoundExchange,
  plan: AnonControlPlan,
  send: AnonControlSend,
): Promise<GuestJar> {
  if (!isReplaySafeReadMethod(probe.method.toUpperCase()) || plan.placement === 'before_probe')
    return 'unopened'
  const { madeUpTwins } = state.choreography
  // The twins follow an answered visitor, once: with that answer lost the claim ends unjudged whatever they are served.
  const held = madeUpTwins.get(probe.exchangeId)
  if (held !== undefined && (held.kind === 'unobserved' || held.asked !== 'visitor'))
    return 'unopened'
  if (probe.actorPersona === ANONYMOUS_PERSONA || !is2xx(probe)) return 'unopened'
  // A declared tenancy round (`after_probe`) is not covered: a page any cookie opens still reads as an open policy there.
  if (plan.placement === 'after_probe' && state.settlementIntent.kind !== 'universal')
    return 'unopened'
  const planted = ownerPlantedOf(state, plan)
  const isShown = (e: RecordedRoundExchange): boolean => showsOwnerPlanted(e, planted)
  if (!isShown(probe)) return 'unopened'
  const calls = anonCallsOf(state, probe, plan).filter(e => e.origin === probe.origin)
  const answers = (e: RecordedRoundExchange): boolean =>
    isShown(e) || (pageTwinOf(e) === 'made_up' && isSettledStatus(e.status))
  if (calls.length === 0 || calls.some(answers)) return 'unopened'
  const unobserved = (answer: UnusableTwinAnswer): void =>
    noteUnobservedTwin(core, state, probe, answer)
  const settle = (e: RecordedRoundExchange): void => {
    const [page, isPublic] = [madeUpTwinPageOf(probe), isShown(e)]
    const { exchangeId } = e
    madeUpTwins.set(probe.exchangeId, {
      ...{ kind: 'settled', asked: 'page_twin' },
      ...{ page, exchangeId, isPublic },
    })
  }

  const lane = madeUpTwinLaneOf(core, probe)
  if (lane === null) {
    unobserved({ kind: 'no_response', reason: SESSION_ENDED })
    return 'unopened'
  }
  const madeUp = await askPageAs(core, state, probe, send, 'made_up', lane)
  if (madeUp.kind === 'unusable') {
    unobserved(madeUp.answer)
    return 'unopened'
  }
  settle(madeUp.exchange)
  core.onCounter?.('coding_prove.anon_control.made_up_twin_sent')
  if (isShown(madeUp.exchange)) return 'unopened'

  try {
    await askAsGuest(core, state, probe, send, { settle, isShown, unobserved })
  } catch (cause) {
    // The caller never learns of the jar then.
    endGuest(core, state)
    throw cause
  }
  return 'opened'
}

/** What a guest's read of the page settles. */
interface GuestVerdict {
  readonly settle: (e: RecordedRoundExchange) => void
  readonly isShown: (e: RecordedRoundExchange) => boolean
  readonly unobserved: (answer: UnusableTwinAnswer) => void
}

/**
 * Ask for the page as one signed-out visitor who opens each page that may hand out a cookie, in turn, and again after each
 * one that did: a page may open to one of those cookies, or only to several together. The first read that is shown the
 * planted value settles the page as public. An entry page that hides whether it has guests leaves the claim unjudged,
 * whatever an earlier one gave.
 */
async function askAsGuest(
  core: ProveHostCore,
  state: RoundState,
  probe: RecordedRoundExchange,
  send: AnonControlSend,
  { settle, isShown, unobserved }: GuestVerdict,
): Promise<void> {
  const opened = new Set<string>()
  const held = new Set<string>()
  for (const entry of guestEntriesOf(core, probe)) {
    if (opened.has(entry.url) || entry.refusalCookies?.every(name => held.has(name))) continue
    const visit = await walkEntryPage(core, state, probe, entry, { opened, held })
    switch (visit.kind) {
      case 'no_guest':
        continue
      case 'unobserved':
        core.onCounter?.('coding_prove.anon_control.start_page_unobserved')
        // Replaces what an earlier read settled: a guest might still be shown the page.
        return unobserved(visit.answer)
      case 'warmed':
        break
      default:
        return assertNever(visit, 'EntryPageVisit')
    }
    const guest = await askPageAs(core, state, probe, send, 'guest', 'guest')
    if (guest.kind === 'unusable') return unobserved(guest.answer)
    settle(guest.exchange)
    core.onCounter?.('coding_prove.anon_control.start_page_guest_sent')
    if (isShown(guest.exchange)) return
  }
  if (held.size === 0) core.onCounter?.('coding_prove.anon_control.start_page_no_guest')
}

/** What a visit of an entry page left: a new guest cookie on the jar, none, or no answer to tell by. */
type EntryPageVisit =
  | { readonly kind: 'warmed' }
  | { readonly kind: 'no_guest' }
  | { readonly kind: 'unobserved'; readonly answer: UnusableTwinAnswer }

/** What one signed-out visitor has done so far: the pages it asked for, and the names of the cookies it was given. */
interface GuestVisitor {
  readonly opened: Set<string>
  readonly held: Set<string>
}

/** An entry page the host itself could not ask for, or that gave no answer. */
const unansweredEntry = (code: string): EntryPageVisit => ({
  kind: 'unobserved',
  answer: { kind: 'no_response', reason: `start_page_${code}` },
})

/**
 * A plain `GET` of `entry` and the same-origin redirects after it, each hop a send of its own on the round's `guest` jar. A
 * cookie counts when it reaches the probed host, whatever the status it came with; a page that hands out none (an API's
 * `404`, a refusal, a plain page) has no guest, which is no missing answer. A hop that fails, or answers `429` / `5xx`,
 * hides whether the page has guests, unless an earlier hop of it already handed out a cookie. The visit is no exchange of
 * the round, so nothing the page shows bears on a claim.
 */
async function walkEntryPage(
  core: ProveHostCore,
  state: RoundState,
  probe: RecordedRoundExchange,
  entry: GuestEntry,
  { opened, held }: GuestVisitor,
): Promise<EntryPageVisit> {
  const session = roundEphemeralJarSessionKey(state.session, 'guest')
  const { origin } = new URL(entry.url)
  const { hostname } = new URL(probe.origin)
  // What a browser's first visit asks for, and the routing headers the target rejects every request without.
  const headers = asRawCallerHeaders({
    ...scriptAnonReplayHeaders(core, probe.actorPersona, {}),
    accept: PAGE_VISIT_ACCEPT,
  })
  let dial: HopDial
  try {
    dial = roundHopDialOf(state, origin)
  } catch (cause) {
    // A copy of the target serves the target's origin alone. That matters only where a cookie is known to come from there.
    if (entry.isKnownToReach) return unansweredEntry(proveSendFailureOf(cause, 'http').reasonCode)
    core.onCounter?.('coding_prove.anon_control.entry_page_off_fork')
    return { kind: 'no_guest' }
  }
  let url = entry.url
  let hasCookie = false
  // The pages asked for since the jar last changed: asking for one of them again would teach nothing.
  const visited = new Set<string>()
  for (let followed = 0; ; followed += 1) {
    visited.add(url)
    opened.add(url)
    let answer: Awaited<ReturnType<typeof sendWarmUp>>
    try {
      answer = await sendWithOriginDownResend(
        () => sendWarmUp(core, state, { url, dial, session, headers }),
        e => !isErr(e) && classifyTargetLoadStatus(e.value.status) === 'origin_down',
        () => core.onCounter?.('coding_prove.anon_control.origin_down_resend'),
      )
    } catch (cause) {
      // A phase the host ended settles nothing on this read.
      effectiveRoundSignal(state.signal).throwIfAborted()
      if (hasCookie) return { kind: 'warmed' }
      return unansweredEntry(proveSendFailureOf(cause, 'http').reasonCode)
    }
    if (isErr(answer)) {
      effectiveRoundSignal(state.signal).throwIfAborted()
      return hasCookie ? { kind: 'warmed' } : unansweredEntry(answer.error.code)
    }
    const page = answer.value
    const { status } = page
    const given = storedCookiesOf(page.headers ?? {}, new URL(url), Date.now()).filter(cookie =>
      reachesHost([cookie.domain], hostname),
    )
    if (given.length > 0) {
      hasCookie = true
      for (const { name } of given) held.add(name)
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
      return unansweredEntry('redirect_walk_truncated')
    }
    url = next.href
  }
}

/** Forget the guest's cookies: the next page is asked for by a new visitor. */
export const endGuest = (core: ProveHostCore, state: RoundState): void =>
  core.wire.endSession(roundEphemeralJarSessionKey(state.session, 'guest'))
