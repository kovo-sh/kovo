/**
 * A probed page read as a guest (`layer: verify`; `anon-control.ts` asks for it). An app that hands every visitor a session
 * on its start page may refuse both a visitor without a cookie and a cookie it never issued, yet serve the page to anybody
 * who came in through the front door: what a signed-in account reads there is public. So the host opens the start page
 * signed out on an empty jar and reads the probed page with the cookies that visit set, and no others.
 */
import { headerCI } from '../../../core/http/header-read.ts'
import { setCookiePairs } from '../../../core/http/html-wire-codec.ts'
import { isSettledStatus } from '../../../boundary/transport/persona-identity-reads.ts'
import { roundEphemeralJarSessionKey } from '../../../boundary/transport/broker-jar-csrf-preflight.ts'
import type { ProveHostCore } from '../prove-host-core.ts'
import type { RecordedProveExchange } from '../prove-rejection-diagnostics.ts'
import type { RoundState } from '../prove-round-state.ts'
import type { MadeUpTwinLane } from './made-up-twin-lane.ts'

/** Whose cookies a signed-out read carried in place of none: made-up ones, or a guest's. */
export type StandIn = 'made_up' | 'guest'

/** Marks such a read on its own record (every copy keeps it, no serializer sees it). */
const STAND_IN: unique symbol = Symbol('kovo.standIn')

export const standInOf = (
  e: RecordedProveExchange & { readonly [STAND_IN]?: StandIn },
): StandIn | null => e[STAND_IN] ?? null

export const markStandIn = (
  state: RoundState,
  { exchangeId }: RecordedProveExchange,
  standIn: StandIn,
): void =>
  state.choreography.transcript.rewrite(state, e =>
    e.exchangeId === exchangeId ? { ...e, [STAND_IN]: standIn } : e,
  )

/** One signed-out request to the probe's origin. */
export type VisitorAsk = (
  path: string,
  lane: MadeUpTwinLane | 'guest',
) => Promise<
  | { readonly kind: 'answered'; readonly exchange: RecordedProveExchange }
  | { readonly kind: 'failed'; readonly reason: string }
>

/**
 * `no_guests`: the start page did not answer, or set no cookie, so there is no guest to read as and nothing is learned
 * (an API without a start page). `unobserved`: guests exist, but the target gave this one no usable answer.
 */
export type GuestVisit =
  | { readonly kind: 'no_guests' }
  | { readonly kind: 'unobserved'; readonly reason: string }
  | { readonly kind: 'read'; readonly exchange: RecordedProveExchange }

const COUNTER = 'coding_prove.anon_control.guest_visit'

/** Read `probe`'s page as a guest; `whileGuest` runs before the guest's jar is released. */
export async function guestVisitOf(
  core: ProveHostCore,
  state: RoundState,
  probe: RecordedProveExchange,
  ask: VisitorAsk,
  whileGuest: () => Promise<void>,
): Promise<GuestVisit> {
  try {
    const start = await ask('/', 'guest')
    if (start.kind === 'failed' || !handsOutCookie(start.exchange)) {
      core.onCounter?.(`${COUNTER}.no_guests`)
      return { kind: 'no_guests' }
    }
    const page = await ask(probe.pathAndQuery, 'guest')
    if (page.kind === 'failed') return { kind: 'unobserved', reason: `guest_${page.reason}` }
    const { exchange } = page
    markStandIn(state, exchange, 'guest')
    if (!isSettledStatus(exchange.status))
      return { kind: 'unobserved', reason: `guest_http_${exchange.status}` }
    core.onCounter?.(`${COUNTER}.sent`)
    await whileGuest()
    return { kind: 'read', exchange }
  } finally {
    core.wire.endSession(roundEphemeralJarSessionKey(state.session, 'guest'))
  }
}

/** Whether a start page that answered (`2xx` / `3xx`) set a cookie; one it clears has no value. */
const handsOutCookie = ({ status, responseHeaders }: RecordedProveExchange): boolean =>
  status >= 200 &&
  status < 400 &&
  setCookiePairs(headerCI(responseHeaders, 'set-cookie')).some(([, value]) => value !== '')
