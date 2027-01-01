/**
 * A probed page read as a guest (`layer: verify`; `anon-control.ts` asks for it). An app that hands every visitor a session
 * on its start page may refuse both a visitor without a cookie and a cookie it never issued, yet serve the page to anybody
 * who came in through the front door: what a signed-in account reads there is public. So the host opens the start page
 * signed out on an empty jar, follows its redirects as a browser would while they stay on its origin, and reads the probed
 * page with the cookies that visit set, and no others.
 */
import { storesCookie } from '../../../core/http/redirect-location.ts'
import { maxRedirects } from '../../../boundary/transport/broker-types.ts'
import { isSettledStatus } from '../../../boundary/transport/persona-identity-reads.ts'
import { roundEphemeralJarSessionKey } from '../../../boundary/transport/broker-jar-csrf-preflight.ts'
import type { ProveHostCore } from '../prove-host-core.ts'
import type { RecordedProveExchange } from '../prove-rejection-diagnostics.ts'
import { attestedRedirectTarget } from '../prove-request-targets.ts'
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

/**
 * One signed-out request to the probe's origin. `start_page`: a plain `GET` on the guest's jar, whatever page was probed.
 * `probe`: the probed read itself, as recorded but for its credentials.
 */
export type VisitorRequest =
  | { readonly kind: 'start_page'; readonly path: string }
  | { readonly kind: 'probe'; readonly lane: MadeUpTwinLane | 'guest' }

export type VisitorAsk = (
  request: VisitorRequest,
) => Promise<
  | { readonly kind: 'answered'; readonly exchange: RecordedProveExchange }
  | { readonly kind: 'failed'; readonly reason: string }
>

/**
 * `no_guests`: the start page answered and set no cookie, so there is no guest to read as (an API without a start page).
 * `unobserved`: the start page, or the probed page asked for as a guest, gave no usable answer.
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
    const entry = await enterAsGuest(core, state, ask)
    if (entry.kind !== 'guest') {
      core.onCounter?.(`${COUNTER}.${entry.kind}`)
      return entry
    }
    const page = await ask({ kind: 'probe', lane: 'guest' })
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

/**
 * Open the start page and walk its redirects, each hop a recorded send of its own on the guest's jar. A cookie counts
 * whatever the status it came with: a start page that answers `401` still signs its visitor in as a guest. A visit that
 * got none and was lost, throttled, answered `5xx` or redirected without end leaves open whether the app has guests.
 */
async function enterAsGuest(
  core: ProveHostCore,
  state: RoundState,
  ask: VisitorAsk,
): Promise<{ readonly kind: 'guest' } | Exclude<GuestVisit, { readonly kind: 'read' }>> {
  let isGuest = false
  const cutShort = (reason: string) =>
    isGuest ? ({ kind: 'guest' } as const) : ({ kind: 'unobserved', reason } as const)
  let path = '/'
  for (let hops = 0; ; hops += 1) {
    const hop = await ask({ kind: 'start_page', path })
    if (hop.kind === 'failed') return cutShort(`start_page_${hop.reason}`)
    const { exchange } = hop
    const { status, responseHeaders: headers, headerCustody, origin, pathAndQuery } = exchange
    // A later hop carries the cookies of the earlier ones, and may be the probed page itself.
    if (isGuest) markStandIn(state, exchange, 'guest')
    isGuest ||= storesCookie(headers, Date.now())
    if (!isSettledStatus(status)) return cutShort(`start_page_http_${status}`)
    const next = attestedRedirectTarget(
      { status, headers, headerCustody },
      `${origin}${pathAndQuery}`,
    )
    if (next === null || next.origin !== origin) return { kind: isGuest ? 'guest' : 'no_guests' }
    if (hops === maxRedirects) {
      core.onCounter?.(`${COUNTER}.redirect_walk_truncated`)
      return cutShort('start_page_redirects')
    }
    path = `${next.pathname}${next.search}`
  }
}
