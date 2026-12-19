/**
 * C105 W0 (`w0-csrf-surface`): the round's pre-window anti-forgery bootstrap for its anonymous control.
 *
 * An anonymous replay of an authenticated write can only present the persona's (foreign) anti-forgery carriers, which a
 * public CSRF-protected endpoint refuses for the token, not for the caller: a control "denied" that way is no boundary
 * witness. Before the round's first window opens on an origin (no lease held there yet), the host warms the round's
 * ephemeral `control` jar with credential-free `GET`s, so the broker harvests the anonymous principal's OWN pair into
 * that jar and CSRF-binds it on the control (the probe's foreign carriers are already stripped from the replay plane).
 * The warm-up is never a round exchange (zero custody, never inside `[d, anonReadback]` / RBAC windows).
 */
import { isReplaySafeReadMethod } from '../../../core/http/method-semantics.ts'
import { headerCI, type HeaderBag } from '../../../core/http/header-read.ts'
import {
  csrfSurfaceStatus,
  roundEphemeralJarSessionKey,
  type CsrfSurfaceStatus,
} from '../../../boundary/transport/broker-jar-csrf-preflight.ts'
import { ANONYMOUS_PERSONA } from '../persona-aliases.ts'
import { personaInfoOf, type ProveHostCore } from '../prove-host-core.ts'
import type { RoundState } from '../prove-round-state.ts'
import type { RoundSettlementIntent } from '../prove-arm-plan.ts'
import { assertNever } from '../../../../shared/run-status.ts'
import { effectiveRoundSignal } from '../prove-round-lifecycle.ts'

/** The hop about to reach the wire (its resolved target and headers). */
export interface CsrfSurfaceHop {
  readonly persona: string
  readonly method: string
  readonly resolvedUrl: URL
  readonly resolvedHeaders: HeaderBag
}

/** What the pre-window warm-up of one (round, origin) did. */
export type CsrfSurfaceOutcome =
  | { readonly kind: 'acquired'; readonly status: Extract<CsrfSurfaceStatus, { kind: 'armed' }> }
  | { readonly kind: 'unarmed' }
  | { readonly kind: 'lease_held' }
  | { readonly kind: 'failed'; readonly code: string }

/** Round -> origin -> warm-up (released with the round object; one warm-up per origin per round). */
const SURFACES = new WeakMap<RoundState, Map<string, Promise<CsrfSurfaceOutcome>>>()

/**
 * Warm the round's `control` jar on `hop`'s origin before the round's first unsafe authenticated hop there. Rounds that
 * never replay an unsafe anonymous control, anonymous / read hops and already-warmed origins are no-ops; a round already
 * holding the origin's lease never sends (its window is open), counted `lease_held`.
 */
export function acquireSurfaceCsrfPreWindow(
  core: ProveHostCore,
  state: RoundState,
  hop: CsrfSurfaceHop,
): Promise<CsrfSurfaceOutcome> | null {
  if (!settlesWriteAnonControl(state.settlementIntent) || isReplaySafeReadMethod(hop.method))
    return null
  if (!personaInfoOf(core, hop.persona).authenticated) return null
  const origin = hop.resolvedUrl.origin
  let byOrigin = SURFACES.get(state)
  if (!byOrigin) SURFACES.set(state, (byOrigin = new Map()))
  const prior = byOrigin.get(origin)
  if (prior) return prior
  const pending = warmControlJar(core, state, hop).then(outcome => {
    core.onCounter?.(`coding_prove.auto_armer.csrf_surface_${outcomeCounter(outcome)}`)
    return outcome
  })
  byOrigin.set(origin, pending)
  return pending
}

/** The round's settled warm-up on `origin` (`null` = never warmed: no unsafe authenticated hop reached it). */
export function csrfSurfaceOutcomeOf(
  state: RoundState,
  origin: string,
): Promise<CsrfSurfaceOutcome> | null {
  return SURFACES.get(state)?.get(origin) ?? null
}

/**
 * The round's declared settlement replays an unsafe anonymous control (a tenancy `write` / `delete` probe's): the only
 * rounds whose control needs the anonymous principal's own anti-forgery pair (explore / read / non-hop rounds never).
 */
function settlesWriteAnonControl(intent: RoundSettlementIntent): boolean {
  switch (intent.kind) {
    case 'none':
      return false
    case 'tenancy':
      return intent.mode !== 'read'
    default:
      return assertNever(intent)
  }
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

async function warmControlJar(
  core: ProveHostCore,
  state: RoundState,
  hop: CsrfSurfaceHop,
): Promise<CsrfSurfaceOutcome> {
  if (core.roundLeases.get(state.session)?.has(hop.resolvedUrl.origin) === true)
    return { kind: 'lease_held' }
  const session = roundEphemeralJarSessionKey(state.session, 'control')
  for (const url of csrfSurfaceTargets(hop)) {
    let status: CsrfSurfaceStatus
    try {
      const res = await core.sendFn(
        ANONYMOUS_PERSONA,
        { method: 'GET', url, headers: {}, session, caller: state.caller },
        effectiveRoundSignal(state.signal),
      )
      status = csrfSurfaceStatus({ headers: res.headers ?? {}, body: res.body ?? '' })
    } catch (err) {
      const code = (err as { code?: unknown } | null)?.code
      return { kind: 'failed', code: typeof code === 'string' ? code : 'error' }
    }
    if (status.kind === 'armed') return { kind: 'acquired', status }
  }
  return { kind: 'unarmed' }
}
