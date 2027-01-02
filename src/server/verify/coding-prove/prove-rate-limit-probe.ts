/**
 * Round-scoped broker Retry-After policy (`layer: verify`). A proof round of a rate-limit route (`xff_ratelimit_bypass`,
 * `anti_abuse_parity`, `app_stated_limits`) measures the target's own limiter: its 429 IS the evidence, and its
 * differential arms must reach the wire back-to-back. Honoring a declared `Retry-After` (e.g. 20s) between arms would
 * refill the target's bucket and exhaust the round clock before the varied arm runs, so those rounds send every hop as
 * a broker `rawRateLimitProbe`: the 429 returns as-is and a Retry-After never delays admission. Every other round (and
 * every explore round) keeps normal broker 429 pacing. That round policy derives only from the DECLARED oracle's resolved
 * route, never from wire content.
 *
 * A round that declares no oracle says so per hop instead: `raw429: true` on a request, or on `kovo.probe` for every
 * request that phase sends ({@link withRaw429Hops}: async context, so a helper function around the send changes nothing).
 * A host settlement control that replays an operation such a hop measured is raw too ({@link withSettlementPacing}): the
 * script just spent that operation's bucket, and waiting out its `Retry-After` would only end the settlement phase.
 *
 * The XFF differential also needs one credential on every arm. An app that rotates its anonymous session cookie on each
 * response would hand every arm a new one, so in a round that declares `xff_ratelimit_bypass`
 * ({@link withRateLimitRoundOracle}) an anonymous hop inside a `kovo.control` of an XFF arm slot rides the round's frozen
 * jar ({@link withRateLimitControlSlot}, {@link rateLimitHopSessionOf}): a snapshot of the round jar, taken on the first
 * such hop, that absorbs no response cookie. A bare universal round declares no oracle, so there only an arm request that
 * sets `raw429: true` rides the frozen jar. Other oracles share slot names such as `baseline`; their declared rounds, and
 * a universal round's arms without `raw429`, keep the normal jar, which absorbs every `Set-Cookie`.
 */
import { AsyncLocalStorage } from 'node:async_hooks'
import { roundReadbackJarSessionKey } from '../../broker-session-isolation.ts'
import { isUnauthenticatedPersonaId } from '../../core/auth/unauthenticated-persona.ts'
import type { RuntimeHttpRequest } from '../../core/ports/kovo-scan-runtime.ts'
import { assertNever } from '../../run-status.ts'
import { isUniversalProveOracle } from './kovo-run-grammar.ts'
import { APP_STATED_LIMITS_ORACLE } from './prove-app-stated-limits-route.ts'
import { modeRoles } from './prove-explicit-binding-keys.ts'
import {
  oracleModeContractsOf,
  resolveOracleRoute,
  settlementOracleName,
} from './prove-oracle-routing.ts'
import type { RoundState } from './prove-round-state.ts'
import { XFF_RATELIMIT_ORACLE } from './prove-xff-ratelimit-route.ts'

/** `honor`: broker 429 pacing + Retry-After admission waits; `raw_429`: a rate-limit probe round (see module doc). */
export type RoundRetryAfterPolicy = 'honor' | 'raw_429'

/** Canonical `--prove` name of the anti-abuse burst route (registry row in `oracle-spec-registry.ts`). */
const ANTI_ABUSE_PARITY_ROUTE = 'anti_abuse_parity'

/** The canonical route the declared `oracle` settles as, aliases resolved. */
const canonicalRouteOf = (oracle: string): string | undefined =>
  resolveOracleRoute(settlementOracleName(oracle))?.canonical

/** The Retry-After policy of round `round` of the declared `oracle` (explore rounds and undeclared oracles honor it). */
export function roundRetryAfterPolicyOf(
  round: 0 | 1 | 2,
  input: { readonly oracle?: string | undefined },
): RoundRetryAfterPolicy {
  if (round === 0 || input.oracle === undefined) return 'honor'
  const canonical = canonicalRouteOf(input.oracle)
  return canonical === XFF_RATELIMIT_ORACLE ||
    canonical === ANTI_ABUSE_PARITY_ROUTE ||
    canonical === APP_STATED_LIMITS_ORACLE
    ? 'raw_429'
    : 'honor'
}

/** The running phase that decides pacing: a `raw429` `kovo.probe` phase, or the round's host settlement. */
const pacingPhase = new AsyncLocalStorage<'raw_429' | 'settlement'>()

/** Run `phase` with every request it sends, awaits included, a `raw_429` hop (`kovo.probe(fn, { raw429: true })`). */
export const withRaw429Hops = <T>(phase: () => Promise<T>): Promise<T> =>
  pacingPhase.run('raw_429', phase)

/** Run a round's host settlement: a control replaying an operation the round measured is a `raw_429` hop. */
export const withSettlementPacing = <T>(settle: () => Promise<T>): Promise<T> =>
  pacingPhase.run('settlement', settle)

/** Every slot an XFF differential arm is tagged with: the route's registry roles and their synonyms. */
const XFF_ARM_SLOTS: ReadonlySet<string> = new Set(
  oracleModeContractsOf(XFF_RATELIMIT_ORACLE, undefined).flatMap(modeRoles),
)

/**
 * Which anonymous hops of an XFF arm slot ride the frozen jar: `every_hop` when the round declares `xff_ratelimit_bypass`;
 * `raw_429_hops` in a bare universal round, where only the hop's own `raw429` says that the arm measures a limiter;
 * `none` under any other oracle.
 */
type AnonArmFreeze = 'every_hop' | 'raw_429_hops' | 'none'

const armFreezeOf = (oracle: string): AnonArmFreeze => {
  if (isUniversalProveOracle(oracle)) return 'raw_429_hops'
  return canonicalRouteOf(oracle) === XFF_RATELIMIT_ORACLE ? 'every_hop' : 'none'
}

/** The running round's freeze. */
const roundArmFreeze = new AsyncLocalStorage<AnonArmFreeze>()

/** Run one whole proof round under its `oracle` (a declared one, or the universal id of a bare `--prove`). */
export const withRateLimitRoundOracle = <T>(oracle: string, run: () => Promise<T>): Promise<T> =>
  roundArmFreeze.run(armFreezeOf(oracle), run)

/** The running control's freeze: its round's inside an XFF arm slot, unset elsewhere. */
const controlArmFreeze = new AsyncLocalStorage<AnonArmFreeze>()

/** Run the control filling `slot` (`null`: the unnamed one); an XFF arm slot applies its round's freeze. */
export const withRateLimitControlSlot = <T>(
  slot: string | null,
  run: () => Promise<T>,
): Promise<T> =>
  slot !== null && XFF_ARM_SLOTS.has(slot)
    ? controlArmFreeze.run(roundArmFreeze.getStore() ?? 'none', run)
    : run()

/** Whether the running control freezes the anonymous jar of a hop sending `rawReq`. */
function isFrozenArmHop(rawReq: PacedHop['rawReq']): boolean {
  const freeze = controlArmFreeze.getStore() ?? 'none'
  switch (freeze) {
    case 'every_hop':
      return true
    case 'raw_429_hops':
      return rawReq.raw429 === true
    case 'none':
      return false
    default:
      return assertNever(freeze)
  }
}

/** The session `persona`'s hop rides: the round's frozen jar for a frozen anonymous arm, else the persona's own. */
export const rateLimitHopSessionOf = (
  state: Pick<RoundState, 'session' | 'personaSessionOf'>,
  persona: string,
  rawReq: PacedHop['rawReq'],
): string =>
  isUnauthenticatedPersonaId(persona) && isFrozenArmHop(rawReq)
    ? roundReadbackJarSessionKey(state.session)
    : state.personaSessionOf(persona)

/** What {@link hopRetryAfterPolicyOf} reads of the hop. */
interface PacedHop {
  readonly method: string
  readonly resolvedUrl: URL
  readonly rawReq: { readonly raw429?: boolean | undefined }
}

/** One hop's Retry-After policy: `raw_429` when its request, its phase or a measured operation asks for it, else the round's. */
export function hopRetryAfterPolicyOf(
  { retryAfter, choreography }: Pick<RoundState, 'retryAfter' | 'choreography'>,
  { method, resolvedUrl, rawReq }: PacedHop,
): RoundRetryAfterPolicy {
  const phase = pacingPhase.getStore()
  const operation = `${method.toUpperCase()} ${resolvedUrl.origin}${resolvedUrl.pathname}`
  if (rawReq.raw429 === true || phase === 'raw_429') {
    choreography.measuredLimits.add(operation)
    return 'raw_429'
  }
  const isMeasured = phase === 'settlement' && choreography.measuredLimits.has(operation)
  return isMeasured ? 'raw_429' : retryAfter
}

/** The send-request fields a hop of a round under `policy` carries to the broker. */
export function retryAfterWireOf(
  policy: RoundRetryAfterPolicy,
): Pick<RuntimeHttpRequest, 'rawRateLimitProbe'> {
  switch (policy) {
    case 'honor':
      return {}
    case 'raw_429':
      return { rawRateLimitProbe: true }
    default:
      return assertNever(policy)
  }
}
