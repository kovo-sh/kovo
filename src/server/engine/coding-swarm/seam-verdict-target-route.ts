/**
 * Target-route attribution of one final seam verdict (`layer: engine`, host facts only; never a verdict input).
 *
 * Every `v9.option7.verify_result` row names the route it settled (`method` + query-stripped `path`) so offline readers
 * (Gate-2 pairing, the trajectory digest) pair each verdict 1:1 with its target, confirmed or rejected, agent or
 * host-authored. The route is read ONLY from the run's host fact log (the broker-recorded, sealed exchange), never
 * from a model-written string:
 *
 * - `decisive_exchange`: a two-round proof's decisive exchange (`probeExchangeOf`: the decisive round's
 *   `role: 'probe'` exchange, else its last host-recorded exchange when the probe never fired);
 * - `navigated_request`: a `browser_csrf` proof's cross-site request (or a `browser_sso` page-minted callback),
 *   read off the sealed CDP log. The fact log never holds
 *   Chromium's own hop, so its exchange id is `null`; the round's recorded exchanges are readbacks and never stand in;
 * - `unattributed`: no recorded exchange exists (preflight refusal, no wire sent) or the run has no fact log: an
 *   explicit gap, never a guessed route. A `browser_csrf` proof that observed no single cross-site request is one too, and
 *   so is a proof whose navigated stamp is malformed.
 */
import type {
  ProofNavigatedTarget,
  ProofScriptOutcome,
} from '../../core/ports/kovo-scan-runtime-proof.ts'
import type { HostFactLog } from '../../host-fact-log.ts'
import { protocolOpIdOf } from '../../protocol/operation-key.ts'
import { resolveOracleRoute } from '../../verify/coding-prove/index.ts'
import { spec as BROWSER_CSRF_ROUTE } from '../../verify/coding-prove/oracles/browser_csrf.route.ts'
import { assertNever } from './seam-contracts.ts'
import { confirmingRound } from './seam-receipt-identity.ts'

/** The fact-log surface the route resolver reads. */
export type TargetRouteFactLog = Pick<HostFactLog, 'getExchange'>

export type TargetRouteGap =
  | 'fact_log_absent'
  | 'no_recorded_exchange'
  | 'no_navigated_request'
  | 'malformed_navigated_request'

export type VerdictTargetRoute =
  | {
      readonly kind: 'attributed'
      readonly source: 'decisive_exchange'
      readonly method: string
      readonly path: string
      readonly exchangeId: string
    }
  | {
      readonly kind: 'attributed'
      readonly source: 'navigated_request'
      readonly origin: string
      readonly method: string
      readonly path: string
      readonly protocolOp: string | null
      readonly exchangeId: null
    }
  | { readonly kind: 'unattributed'; readonly gap: TargetRouteGap }

/** The query- and fragment-stripped path of a recorded `pathAndQuery` (the verdict stream stays secret-free). */
export function routePathOf(pathAndQuery: string): string {
  const ends = [pathAndQuery.indexOf('?'), pathAndQuery.indexOf('#')].filter(i => i >= 0)
  const path = pathAndQuery.slice(0, Math.min(pathAndQuery.length, ...ends))
  return path === '' ? '/' : path
}

/** The sealed target route of one verdict (`probeExchangeId`: the decisive exchange, `null` when none fired). */
export function verdictTargetRouteOf(
  factLog: TargetRouteFactLog | null,
  probeExchangeId: string | null,
): VerdictTargetRoute {
  if (factLog === null) return { kind: 'unattributed', gap: 'fact_log_absent' }
  const decisive = probeExchangeId === null ? undefined : factLog.getExchange(probeExchangeId)
  return decisive === undefined
    ? { kind: 'unattributed', gap: 'no_recorded_exchange' }
    : {
        kind: 'attributed',
        source: 'decisive_exchange',
        method: decisive.method.toUpperCase(),
        path: routePathOf(decisive.pathAndQuery),
        exchangeId: decisive.exchangeId,
      }
}

/** A receipt's `navigatedTarget` stamp (`null`: absent or malformed). */
export function navigatedTargetIn(raw: unknown): ProofNavigatedTarget | null {
  if (raw === null || typeof raw !== 'object') return null
  const { origin, method, path, protocolOp, persona } = raw as Record<string, unknown>
  const url = typeof origin === 'string' ? URL.parse(origin) : null
  if (typeof origin !== 'string' || url === null || url.origin !== origin) return null
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return null
  if (typeof method !== 'string' || method === '') return null
  if (typeof path !== 'string' || !path.startsWith('/')) return null
  if (protocolOp !== null) {
    if (typeof protocolOp !== 'string' || protocolOp === '') return null
    if (protocolOpIdOf(protocolOp) !== protocolOp) return null
  }
  return { origin, method, path, protocolOp, persona: typeof persona === 'string' ? persona : null }
}

/** The cross-site request a verdict's settlement stamped: on the confirming round's receipt, else on the rejection. */
export const navigatedTargetOf = (outcome: ProofScriptOutcome): ProofNavigatedTarget | null =>
  navigatedTargetIn(navigatedStampOf(outcome))

/** The raw stamp {@link navigatedTargetOf} validates (`undefined`: the settlement stamped none). */
const navigatedStampOf = (outcome: ProofScriptOutcome): unknown => {
  if (!outcome.confirmed) return outcome.navigatedTarget
  const round = confirmingRound(outcome)
  return round?.['navigatedTarget'] ?? round?.['framedDocument']
}

/**
 * The target route of one prove verdict: the navigated request it stamped (`browser_csrf`, or `browser_sso` on a
 * page-minted callback), else its decisive exchange. An unstamped `browser_csrf` one is a gap, never an exchange, and so
 * is any malformed stamp.
 */
export function outcomeTargetRouteOf(
  factLog: TargetRouteFactLog | null,
  outcome: ProofScriptOutcome,
  probeExchangeId: string | null,
): VerdictTargetRoute {
  const target = navigatedTargetOf(outcome)
  if (target === null && navigatedStampOf(outcome) !== undefined)
    return { kind: 'unattributed', gap: 'malformed_navigated_request' }
  if (target === null)
    return resolveOracleRoute(outcome.oracle)?.canonical === BROWSER_CSRF_ROUTE.route[0]
      ? { kind: 'unattributed', gap: 'no_navigated_request' }
      : verdictTargetRouteOf(factLog, probeExchangeId)
  const { origin, method, path, protocolOp } = target
  return {
    kind: 'attributed',
    source: 'navigated_request',
    origin,
    method,
    path,
    protocolOp,
    exchangeId: null,
  }
}

/** `verdict` with the probe facts its route attests: the probe's origin, and a navigated request's operation. */
export function withAttestedProbe(
  verdict: ProofScriptOutcome,
  route: VerdictTargetRoute,
  factLog: TargetRouteFactLog | null,
): ProofScriptOutcome {
  if (route.kind === 'unattributed') return verdict
  switch (route.source) {
    case 'decisive_exchange': {
      const probeOrigin = factLog?.getExchange(route.exchangeId)?.origin
      return probeOrigin === undefined ? verdict : { ...verdict, probeOrigin }
    }
    case 'navigated_request': {
      const { origin: probeOrigin, method: probeMethod, protocolOp: probeProtocolOp } = route
      return { ...verdict, probeOrigin, probeMethod, probeProtocolOp }
    }
    default:
      return assertNever(route, 'VerdictTargetRoute')
  }
}

/**
 * The verdict-event fields of a route: `targetMethod` + `targetPath` on every attributed row (`targetExchangeId`: `null`
 * for a navigated request), else the named gap.
 */
export function targetRouteFieldsOf(
  route: VerdictTargetRoute,
): Readonly<Record<string, string | null>> {
  switch (route.kind) {
    case 'attributed':
      return {
        targetMethod: route.method,
        targetPath: route.path,
        targetRouteSource: route.source,
        targetExchangeId: route.exchangeId,
      }
    case 'unattributed':
      return { targetRouteSource: 'unattributed', targetRouteGap: route.gap }
    default:
      return assertNever(route, 'VerdictTargetRoute')
  }
}
