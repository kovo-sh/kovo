/**
 * C105 W0 (`w0-csrf-surface`): the round's pre-window anti-forgery bootstrap for its anonymous control.
 *
 * An anonymous replay of an authenticated write can only present the persona's (foreign) anti-forgery carriers, which a
 * public CSRF-protected endpoint refuses for the token, not for the caller: a control "denied" that way is no boundary
 * witness. Before the round's first window opens on an origin (no lease held there yet), the host warms the round's
 * ephemeral `control` jar with credential-free `GET`s (walking same-origin redirects hop by hop), so the broker harvests
 * the anonymous principal's OWN pair into that jar and CSRF-binds it on the control (the probe's foreign carriers are
 * already stripped from the replay plane).
 * The warm-up is never a round exchange (zero custody): a safe credential-free `GET` on the control jar. When the round
 * already holds the origin's quiesce lease (a script read opened the window first), the warm-up rides that held lease
 * (counted `csrf_surface_lease_ridden`) instead of skipping, so the control never falls back to the foreign plane.
 */
import { attestedCsrfDigestOf } from '../../../boundary/transport/broker-csrf-attestation.ts'
import { CSRF_RESPONSE_HEADER_NAMES } from '../../../core/http/csrf-extract.ts'
import { asRawCallerHeaders, type RawCallerHeaders } from '../../../core/http/header-planes.ts'
import { isReplaySafeReadMethod } from '../../../core/http/method-semantics.ts'
import { headerCI, type HeaderBag } from '../../../core/http/header-read.ts'
import {
  csrfSurfaceStatus,
  roundEphemeralJarSessionKey,
  type CsrfSurfaceStatus,
} from '../../../boundary/transport/broker-jar-csrf-preflight.ts'
import { ANONYMOUS_PERSONA } from '../persona-aliases.ts'
import { scriptAnonReplayHeaders } from '../prove-anon-replay-headers.ts'
import { personaInfoOf, type ProveHostCore } from '../prove-host-core.ts'
import { roundHoldOn } from '../prove-round-origin-lease.ts'
import type { RoundState } from '../prove-round-state.ts'
import { effectiveRoundSignal } from '../prove-round-lifecycle.ts'
import { CSRF_SURFACE_WARM_BUDGETS } from '../../../core/budgets/run-safety-budgets-transport.ts'
import { diffArmJarForkRole } from '../prove-diff.ts'
import { attestedRedirectTarget } from '../prove-request-targets.ts'
import { assertNever } from '../../../run-status.ts'
import {
  forkDialWireOf,
  hopCustodyOf,
  hopUniverseKeyOf,
  roundHopDialOf,
  type HopDial,
} from '../prove-fork-universe.ts'

/** The hop about to reach the wire (its resolved target, headers and the universe it dials). */
export interface CsrfSurfaceHop {
  readonly persona: string
  readonly method: string
  readonly resolvedUrl: URL
  readonly resolvedHeaders: HeaderBag
  readonly dial: HopDial
}

/** What the pre-window warm-up of one (round, origin) did. */
export type CsrfSurfaceOutcome =
  | { readonly kind: 'acquired'; readonly status: Exclude<CsrfSurfaceStatus, { kind: 'unarmed' }> }
  | { readonly kind: 'unarmed' }
  | { readonly kind: 'failed'; readonly code: string }

/**
 * Warm the round's `control` jar on `hop`'s origin before the round's first unsafe authenticated hop there. Method-keyed:
 * every settling round (tenancy of any mode, intra-tenant RBAC) warms before an unsafe (`POST` / `PUT` / `PATCH` /
 * `DELETE`) hop its anonymous control may replay. A tenancy `read` round's control replays only its probe, so it warms
 * on an unsafe hop of its `kovo.diff` probe phase (riding the held lease), never on its setup writes; a write / delete /
 * RBAC round warms before any unsafe hop. Non-settling rounds, anonymous hops, safe (`GET` / `HEAD` / `OPTIONS`) hops
 * and already-warmed origins are no-ops.
 */
export function acquireSurfaceCsrfPreWindow(
  core: ProveHostCore,
  state: RoundState,
  hop: CsrfSurfaceHop,
): Promise<CsrfSurfaceOutcome> | null {
  if (!needsControlPair(core, state, hop)) return null
  if (readRoundOffProbe(state)) return null
  return warmOnce(core, state, hop)
}

/**
 * The control-time warm-up of an unsafe probe's origin the round never warmed before its window: a tenancy `read`
 * round's probe bound outside `kovo.diff` (`kovo.bind({ probe })`) is indistinguishable from a setup write until it
 * is bound, so the pre-window warm-up skipped it. Its anonymous control (an unsafe replay of the probe) warms the
 * `control` jar right before it is sent, so the broker binds the anonymous principal's own pair and the probe's foreign
 * carriers are stripped. Same gates and the same one-warm-up-per-(round, origin) memo as the pre-window warm-up. A
 * recorded probe carries no prepared dial, so this one resolves the round's (a live warm-up of a forked round, or one
 * off its target, fails closed).
 */
export function acquireSurfaceCsrfForControl(
  core: ProveHostCore,
  state: RoundState,
  hop: Omit<CsrfSurfaceHop, 'dial'>,
): Promise<CsrfSurfaceOutcome> | null {
  if (!needsControlPair(core, state, hop)) return null
  return warmOnce(core, state, { ...hop, dial: roundHopDialOf(state, hop.resolvedUrl.origin) })
}

/** An unsafe authenticated hop of a settling round: the only hop whose anonymous control needs its own pair. */
const needsControlPair = (
  core: ProveHostCore,
  state: RoundState,
  hop: Pick<CsrfSurfaceHop, 'persona' | 'method'>,
): boolean =>
  state.settlementIntent.kind !== 'none' &&
  !isReplaySafeReadMethod(hop.method) &&
  personaInfoOf(core, hop.persona).authenticated

/**
 * The one warm-up of `hop`'s origin in the universe the hop itself dials, held on the round (`choreography.csrfSurfaces`).
 * A `kovo.fork` / `kovo.prove({ twins })` round warms on the fork its hop dials: a pair the live target (or a sibling fork)
 * minted is unknown to the fork's own `S_0` copy, so its token refusal would pass as an anonymous denial.
 */
function warmOnce(
  core: ProveHostCore,
  state: RoundState,
  hop: CsrfSurfaceHop,
): Promise<CsrfSurfaceOutcome> {
  const origin = hop.resolvedUrl.origin
  const { dial } = hop
  const key = surfaceKeyOf(dial, origin)
  const { csrfSurfaces } = state.choreography
  const prior = csrfSurfaces.get(key)
  if (prior) return prior
  const pending = warmControlJar(core, state, hop).then(outcome => {
    core.onCounter?.(`coding_prove.auto_armer.csrf_surface_${outcomeCounter(outcome)}`)
    return outcome
  })
  csrfSurfaces.set(key, pending)
  return pending
}

const surfaceKeyOf = (dial: HopDial, origin: string): string =>
  `${hopUniverseKeyOf(dial)}\0${origin}`

/** The round's settled warm-up on `origin` in `dial`'s universe (`null` = never warmed: no unsafe authenticated hop reached it). */
export function csrfSurfaceOutcomeOf(
  state: RoundState,
  origin: string,
  dial: HopDial,
): Promise<CsrfSurfaceOutcome> | null {
  return state.choreography.csrfSurfaces.get(surfaceKeyOf(dial, origin)) ?? null
}

/**
 * DJ-7 S2b: the ephemeral jar an anonymous control-jar send to `origin` rides. A warm-up that armed the `control` jar
 * keeps it (the broker binds the anonymous principal's own pair there), as does an origin never warmed. A warm-up that
 * armed nothing (`unarmed`, or `failed` part-way) left only the cookies its `GET`s collected in that jar (analytics,
 * load-balancer routing), which the broker seals as guest atoms, so the control would no longer be credential-free:
 * the send rides the round's `unarmed` jar instead, which no warm-up hop ever touched.
 */
export async function anonControlJarOf(
  state: RoundState,
  origin: string,
  dial: HopDial,
): Promise<'control' | 'unarmed'> {
  const surface = await csrfSurfaceOutcomeOf(state, origin, dial)
  if (surface === null) return 'control'
  switch (surface.kind) {
    case 'acquired':
      return 'control'
    case 'unarmed':
    case 'failed':
      return 'unarmed'
    default:
      return assertNever(surface)
  }
}

/** A tenancy `read` round's hop outside its `kovo.diff` probe phase (a setup write its control never replays). */
function readRoundOffProbe(state: RoundState): boolean {
  const intent = state.settlementIntent
  return intent.kind === 'tenancy' && intent.mode === 'read' && diffArmJarForkRole() !== 'probe'
}

function outcomeCounter(outcome: CsrfSurfaceOutcome): string {
  return outcome.kind === 'failed' ? `failed.${outcome.code}` : outcome.kind
}

/**
 * Warm-up targets: the hop's own same-origin `Referer` (the document that framed the write), then the origin root (the
 * layout most frameworks seed the anti-forgery pair on). Never the write URL itself (a GET there may act).
 */
function csrfSurfaceTargets(hop: CsrfSurfaceHop): readonly string[] {
  const origin = hop.resolvedUrl.origin
  const out: string[] = []
  const referer = headerCI(hop.resolvedHeaders, 'referer')
  if (URL.canParse(referer)) {
    const ref = new URL(referer)
    if (ref.origin === origin) out.push(`${ref.origin}${ref.pathname}${ref.search}`)
  }
  const root = `${origin}/`
  if (!out.includes(root)) out.push(root)
  return out
}

/** Same-origin `3xx` hops one warm-up target follows (a registered physical bound; a cut walk is counted). */
const MAX_WARM_REDIRECTS = CSRF_SURFACE_WARM_BUDGETS.maxRedirects

/**
 * Warm the control jar from each target in turn, walking its same-origin redirects (a layout root that bounces a guest
 * to its login page, which seeds the pair): every hop is its own credential-free `GET` on the control jar (never the
 * broker's `followRedirects`), so each hop's `Set-Cookie` lands in the jar and is recorded on its own. Only a single
 * attested `Location` on the hop's own origin is followed (stricter than the round's scope); a cross-origin, unattested,
 * self or revisited target ends that target's walk.
 *
 * A page whose only carrier is a generic `<meta>` token (maybe a map key) never ends the walk, but when no target hands
 * out a better one the jar keeps it: for an app that reads `<meta name="token">` it is the guest's real token, and a
 * control sent without it would meet a token refusal that passes for a sign-in denial.
 */
async function warmControlJar(
  core: ProveHostCore,
  state: RoundState,
  hop: CsrfSurfaceHop,
): Promise<CsrfSurfaceOutcome> {
  const session = roundEphemeralJarSessionKey(state.session, 'control')
  const headers = warmUpHeadersOf(core, hop)
  const { dial } = hop
  const origin = hop.resolvedUrl.origin
  let fallback: CsrfSurfaceOutcome | null = null
  for (const target of csrfSurfaceTargets(hop)) {
    const visited = new Set<string>([new URL(target).href])
    let current = target
    for (let hops = 0; ; hops++) {
      let res: { readonly status: CsrfSurfaceStatus; readonly next: URL | null }
      try {
        const sent = await sendWarmUp(core, state, { url: current, dial, session, headers })
        res = {
          status: csrfSurfaceStatus({ headers: sent.headers ?? {}, body: sent.body ?? '' }),
          next: attestedRedirectTarget(sent, current),
        }
      } catch (err) {
        const code = (err as { code?: unknown } | null)?.code
        return fallback ?? { kind: 'failed', code: typeof code === 'string' ? code : 'error' }
      }
      if (res.status.kind === 'armed') return { kind: 'acquired', status: res.status }
      if (res.status.kind === 'generic_meta') fallback = { kind: 'acquired', status: res.status }
      const next = res.next
      if (next === null || next.origin !== origin || visited.has(next.href)) break
      if (hops >= MAX_WARM_REDIRECTS) {
        core.onCounter?.('coding_prove.auto_armer.csrf_surface_redirect_walk_truncated')
        break
      }
      core.onCounter?.('coding_prove.auto_armer.csrf_surface_redirect_followed')
      visited.add(next.href)
      current = next.href
    }
  }
  return fallback ?? { kind: 'unarmed' }
}

/** One credential-free `GET` on the round's ephemeral jar `session`, never recorded as an exchange of the round. */
export async function sendWarmUp(
  core: ProveHostCore,
  state: RoundState,
  hop: {
    readonly url: string
    readonly dial: HopDial
    readonly session: string
    readonly headers: RawCallerHeaders
  },
): ReturnType<ProveHostCore['sendFn']> {
  const { url, dial, session, headers } = hop
  // Re-read per send: the round's own hop may take the origin's lease while an earlier send was in flight.
  const lease = await heldLeaseOf(core, state, new URL(url).origin, dial)
  return core.sendFn(
    ANONYMOUS_PERSONA,
    {
      ...{ method: 'GET', url, headers, session, caller: state.caller },
      round: { kind: 'round', session: state.session },
      ...{ ...lease, ...forkDialWireOf(dial) },
      // The warm-up rides its round's custody (an explore round's canonical warm-up is shared recon).
      hopCustody: hopCustodyOf(core, state.explore, dial),
    },
    effectiveRoundSignal(state.signal),
  )
}

/** The round's held quiesce lease on `origin` (the warm-up rides it: a held exclusive hold never admits a lease-less send). */
async function heldLeaseOf(
  core: ProveHostCore,
  state: RoundState,
  origin: string,
  dial: HopDial,
): Promise<{ readonly leaseToken?: string }> {
  const held = roundHoldOn(core, state.session, origin, dial)
  if (held === undefined) return {}
  core.onCounter?.('coding_prove.auto_armer.csrf_surface_lease_ridden')
  return { leaseToken: await held.pending }
}

/**
 * The warm-up's request headers: the hop's own credential-free replay plane (`Accept`, `X-Requested-With`, routing:
 * the framing a framework renders its anti-forgery pair under), minus its body framing (`Content-*`: a `GET` carries no
 * content) and its foreign anti-forgery carriers (the broker's anti-forgery headers, attested custody placeholders).
 */
function warmUpHeadersOf(core: ProveHostCore, hop: CsrfSurfaceHop): RawCallerHeaders {
  const replay = scriptAnonReplayHeaders(core, hop.persona, hop.resolvedHeaders)
  const kept = Object.entries(replay).filter(([raw, value]) => {
    const name = raw.trim().toLowerCase()
    return (
      !name.startsWith('content-') &&
      !CSRF_RESPONSE_HEADER_NAMES.includes(name) &&
      attestedCsrfDigestOf(value.trim()) === null
    )
  })
  return kept.length === Object.keys(replay).length
    ? replay
    : asRawCallerHeaders(Object.fromEntries(kept))
}
