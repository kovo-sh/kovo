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
import {
  type NoOriginTurn,
  noTurnText,
} from '../../../boundary/transport/origin-quiesce-barrier.ts'
import { err, isErr, mapResult, ok, type Result } from '../../../core/fx/result.ts'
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
import { NON_AUTHZ_PREMISE_MINTS } from '../prove-non-authz-mints.ts'
import { roundHoldOn } from '../prove-round-origin-lease.ts'
import type { RoundState } from '../prove-round-state.ts'
import { effectiveRoundSignal } from '../prove-round-lifecycle.ts'
import { exclusiveNonAuthzMintOf, roundMintKindsOf } from '../prove-sealed-round-facts.ts'
import { CSRF_SURFACE_WARM_BUDGETS } from '../../../core/budgets/run-safety-budgets-transport.ts'
import { diffArmJarForkRole } from '../prove-diff.ts'
import { attestedRedirectTarget, isHttp2xx } from '../prove-request-targets.ts'
import { noAnswer, type NoAnswer, sendFailureIn } from '../prove-transport-error.ts'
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

/** A page the warm-up asked for that gave no answer: whether it hands out a token is unknown. */
export interface UnansweredPage {
  readonly url: string
  readonly why: NoAnswer
}
export type UnansweredPages = readonly [UnansweredPage, ...UnansweredPage[]]

/** What the pre-window warm-up of one (round, origin) did. `unanswered`: the pages it asked for in vain (none: empty). */
export type CsrfSurfaceOutcome =
  | {
      readonly kind: 'acquired'
      readonly status: Exclude<CsrfSurfaceStatus, { kind: 'unarmed' }>
      readonly unanswered: readonly UnansweredPage[]
    }
  /** Every page answered, and none handed out a token. */
  | { readonly kind: 'unarmed' }
  /** No page that answered handed out a token. */
  | { readonly kind: 'failed'; readonly unanswered: UnansweredPages }

const atLeastOne = ([first, ...rest]: readonly UnansweredPage[]): UnansweredPages | null =>
  first === undefined ? null : [first, ...rest]

/**
 * Warm the round's `control` jar on `hop`'s origin before the round's first unsafe authenticated hop there. Method-keyed:
 * every settling round (tenancy of any mode, intra-tenant RBAC) warms before an unsafe (`POST` / `PUT` / `PATCH` /
 * `DELETE`) hop its anonymous control may replay. A tenancy `read` round's control replays only its probe, so it warms
 * on an unsafe hop of its `kovo.diff` probe phase (riding the held lease), never on its setup writes; a write / delete /
 * RBAC round warms before any unsafe hop. A universal round whose mints so far name a non-AuthZ claim alone demands no
 * anonymous arm, so it does not warm here ({@link acquireSurfaceCsrfForControl} still does if a control is sent after
 * all). Non-settling rounds, anonymous hops, safe (`GET` / `HEAD` / `OPTIONS`) hops
 * and already-warmed origins are no-ops.
 */
export function acquireSurfaceCsrfPreWindow(
  core: ProveHostCore,
  state: RoundState,
  hop: CsrfSurfaceHop,
): Promise<CsrfSurfaceOutcome> | null {
  if (!needsControlPair(core, state, hop)) return null
  if (readRoundOffProbe(state) || claimsNonAuthzAlone(state)) return null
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
  return surface === null || holdsGuestToken(surface) ? 'control' : 'unarmed'
}

/** Whether the warm-up left the `control` jar a token of the anonymous principal's own, a doubtful one included. */
export function holdsGuestToken(surface: CsrfSurfaceOutcome): boolean {
  switch (surface.kind) {
    case 'acquired':
      return true
    case 'unarmed':
    case 'failed':
      return false
    default:
      return assertNever(surface)
  }
}

/**
 * The unanswered pages that leave open whether a visitor holds the app's real token: with none, or a doubtful one (a
 * generic `<meta>`), a `403` may refuse the token and says nothing of the visitor. `null`: no page is missing for that.
 */
export function missingTokenPagesOf(surface: CsrfSurfaceOutcome): UnansweredPages | null {
  switch (surface.kind) {
    case 'acquired':
      return surface.status.kind === 'generic_meta' ? atLeastOne(surface.unanswered) : null
    case 'unarmed':
      return null
    case 'failed':
      return surface.unanswered
    default:
      return assertNever(surface)
  }
}

/** A tenancy `read` round's hop outside its `kovo.diff` probe phase (a setup write its control never replays). */
function readRoundOffProbe(state: RoundState): boolean {
  const intent = state.settlementIntent
  return intent.kind === 'tenancy' && intent.mode === 'read' && diffArmJarForkRole() !== 'probe'
}

/** A universal round whose mints name a non-AuthZ claim alone: the rule `prove-universal-intent.ts` arms no control by. */
const claimsNonAuthzAlone = (state: RoundState): boolean =>
  state.settlementIntent.kind === 'universal' &&
  exclusiveNonAuthzMintOf(roundMintKindsOf(state), NON_AUTHZ_PREMISE_MINTS)

function outcomeCounter(outcome: CsrfSurfaceOutcome): string {
  switch (outcome.kind) {
    case 'acquired':
    case 'unarmed':
      return outcome.kind
    case 'failed': {
      const { reasonCode } = outcome.unanswered[0].why
      // A failure without a code of its own has always been counted `error`.
      return `failed.${reasonCode === 'transport_error' ? 'error' : reasonCode}`
    }
    default:
      return assertNever(outcome)
  }
}

/**
 * Warm-up targets: the hop's own same-origin `Referer` (the document that framed the write), then the origin root (the
 * layout most frameworks seed the anti-forgery pair on), then every page the round already read there whose answer handed
 * out an anti-forgery pair. Never the write URL itself (a GET there may act), nor a read that redirected or carried a
 * query or a host mint: it may be a one-time sign-in link, which would sign the anonymous jar in.
 */
function csrfSurfaceTargets(state: RoundState, hop: CsrfSurfaceHop): readonly string[] {
  const origin = hop.resolvedUrl.origin
  const out: string[] = []
  const referer = headerCI(hop.resolvedHeaders, 'referer')
  if (URL.canParse(referer)) {
    const ref = new URL(referer)
    if (ref.origin === origin) out.push(`${ref.origin}${ref.pathname}${ref.search}`)
  }
  out.push(`${origin}/`)
  for (const e of state.exchanges)
    if (
      e.method.toUpperCase() === 'GET' &&
      e.origin === origin &&
      e.pathAndQuery === e.path &&
      e.path !== hop.resolvedUrl.pathname &&
      e.usedHandles.length === 0 &&
      isHttp2xx(e.status) &&
      csrfSurfaceStatus({ headers: e.responseHeaders, body: e.responseBody }).kind === 'armed'
    )
      out.push(`${origin}${e.path}`)
  return [...new Set(out)]
}

/** Same-origin `3xx` hops one warm-up target follows (a registered physical bound; a cut walk is counted). */
const MAX_WARM_REDIRECTS = CSRF_SURFACE_WARM_BUDGETS.maxRedirects

/**
 * Warm the control jar from each target in turn, walking its same-origin redirects (a layout root that bounces a guest
 * to its login page, which seeds the pair): every hop is its own credential-free `GET` on the control jar (never the
 * broker's `followRedirects`), so each hop's `Set-Cookie` lands in the jar and is recorded on its own. Only a single
 * attested `Location` on the hop's own origin is followed (stricter than the round's scope); a cross-origin, unattested,
 * self or revisited target ends that target's walk. So does a page that gives no answer, which the outcome names.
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
  const unanswered: UnansweredPage[] = []
  let hasGenericMeta = false
  for (const target of csrfSurfaceTargets(state, hop)) {
    const visited = new Set<string>([new URL(target).href])
    let current = target
    for (let hops = 0; ; hops++) {
      const answer = await visitPage(core, state, { url: current, dial, session, headers })
      if (isErr(answer)) {
        unanswered.push({ url: current, why: answer.error })
        break
      }
      const page = answer.value
      const status = csrfSurfaceStatus({ headers: page.headers ?? {}, body: page.body ?? '' })
      if (status.kind === 'armed') return { kind: 'acquired', status, unanswered }
      if (status.kind === 'generic_meta') hasGenericMeta = true
      const next = attestedRedirectTarget(page, current)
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
  if (hasGenericMeta) return { kind: 'acquired', status: { kind: 'generic_meta' }, unanswered }
  const lost = atLeastOne(unanswered)
  return lost === null ? { kind: 'unarmed' } : { kind: 'failed', unanswered: lost }
}

type WarmUpHop = Parameters<typeof sendWarmUp>[2]
type WarmUpAnswer = Awaited<ReturnType<ProveHostCore['sendFn']>>

/** {@link sendWarmUp}, whose lost page is a {@link NoAnswer}. The end of the round or run and a bug of ours are thrown. */
export async function visitPage(
  core: ProveHostCore,
  state: RoundState,
  hop: WarmUpHop,
): Promise<Result<WarmUpAnswer, NoAnswer>> {
  const signal = effectiveRoundSignal(state.signal)
  try {
    const answer = await sendWarmUp(core, state, hop)
    if (!isErr(answer)) return answer
    signal.throwIfAborted()
    return err(noAnswer(noTurnText(answer.error), answer.error.code))
  } catch (cause) {
    signal.throwIfAborted()
    const lost = sendFailureIn(cause)
    if (lost === null) throw cause
    return err(lost)
  }
}

/**
 * One credential-free `GET` on the round's ephemeral jar `session`, never recorded as an exchange of the round. `Err`: the
 * round was refused its hold on the origin, so nothing was sent.
 */
export async function sendWarmUp(
  core: ProveHostCore,
  state: RoundState,
  hop: {
    readonly url: string
    readonly dial: HopDial
    readonly session: string
    readonly headers: RawCallerHeaders
  },
): Promise<Result<WarmUpAnswer, NoOriginTurn>> {
  const { url, dial, session, headers } = hop
  // Re-read per send: the round's own hop may take the origin's lease while an earlier send was in flight.
  const lease = await heldLeaseOf(core, state, new URL(url).origin, dial)
  if (isErr(lease)) return lease
  const answer = await core.sendFn(
    ANONYMOUS_PERSONA,
    {
      ...{ method: 'GET', url, headers, session, caller: state.caller },
      round: { kind: 'round', session: state.session },
      ...{ ...lease.value, ...forkDialWireOf(dial) },
      // The warm-up rides its round's custody (an explore round's canonical warm-up is shared recon).
      hopCustody: hopCustodyOf(core, state.explore, dial),
    },
    effectiveRoundSignal(state.signal),
  )
  return ok(answer)
}

/** The round's held quiesce lease on `origin` (the warm-up rides it: a held exclusive hold never admits a lease-less send). */
async function heldLeaseOf(
  core: ProveHostCore,
  state: RoundState,
  origin: string,
  dial: HopDial,
): Promise<Result<{ readonly leaseToken?: string }, NoOriginTurn>> {
  const held = roundHoldOn(core, state.session, origin, dial)
  if (held === undefined) return ok({})
  core.onCounter?.('coding_prove.auto_armer.csrf_surface_lease_ridden')
  return mapResult(await held.pending, leaseToken => ({ leaseToken }))
}

/** What a browser's page visit accepts: the framing a framework renders its anti-forgery pair (or a login page) under. */
export const PAGE_VISIT_ACCEPT = 'text/html,application/xhtml+xml,*/*;q=0.8'

/** The script's own framing of an API call: on a page visit an app answers it with a JSON refusal and no pair. */
const framesApiCall = (name: string): boolean => {
  const lower = name.trim().toLowerCase()
  return lower === 'accept' || lower === 'x-requested-with'
}

/**
 * The warm-up's request headers: the hop's own credential-free replay plane asked as a page visit, so minus the script's
 * API framing ({@link framesApiCall}), its body framing (`Content-*`: a `GET` carries no content) and its foreign
 * anti-forgery carriers (the broker's anti-forgery headers, attested custody placeholders). The persona's declared
 * routing headers always ride, whatever their name: the target rejects every request without them.
 */
function warmUpHeadersOf(core: ProveHostCore, hop: CsrfSurfaceHop): RawCallerHeaders {
  const kept = Object.entries(hop.resolvedHeaders ?? {}).filter(([name]) => !framesApiCall(name))
  const replay = scriptAnonReplayHeaders(core, hop.persona, Object.fromEntries(kept))
  const page = Object.entries(replay).filter(([raw, value]) => {
    const name = raw.trim().toLowerCase()
    return (
      !name.startsWith('content-') &&
      !CSRF_RESPONSE_HEADER_NAMES.includes(name) &&
      attestedCsrfDigestOf(value.trim()) === null
    )
  })
  // A declared `accept` (lowercased by the vault) wins over the page visit's.
  return asRawCallerHeaders({ accept: PAGE_VISIT_ACCEPT, ...Object.fromEntries(page) })
}
