/**
 * APP-STATED-LIMITS: the `app_stated_limits` prove route (`layer: verify`, host-only). A finished round's role-tagged
 * arms (`baseline` -> `varied` -> `recheck`, the varied header values each a `kovo.mint('mutationCanary')`; an auth
 * leg adds another persona's `entitled` control first) plus every other round exchange are handed to the kernel
 * `evaluateAppStatedLimits` as the round's host fact transcript (raw wire bytes, broker wire-auth custody, host send /
 * done order, host send instant) with the varied arm's host mints. The host adds only what the round transcript cannot show: no exchange of the whole
 * run fact log to the target origin (a sibling worker's included) may touch the sandwich's host clock window. The
 * rounds send every hop as a broker `rawRateLimitProbe` (`prove-rate-limit-probe.ts`), so a `429` returns as-is. The
 * kernel is the only verdict source.
 */
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import type { AppStatedLimit, AppStatedLimitsInput } from '../../kernel/index.ts'
import { assertNever } from '../../run-status.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { FACT_LOG_UNBOUND } from './prove-host-ports.ts'
import { roundFactExchanges } from './prove-fact-exchange-views.ts'
import { originDispatchLedgerOf } from './prove-origin-dispatch-ledger.ts'
import { firstRoleArm, oracleModeContractsOf } from './prove-oracle-routing.ts'
import {
  inferPathTemplate,
  type RoundExecutionResult,
  type RoundState,
} from './prove-round-state.ts'
import { confirmedSettlement, machineCode, rejectedSettlement } from './prove-terminal-evidence.ts'
import { withRejectFacts } from './prove-reject-facts-types.ts'
import { arityRoleSlotGap, roleSlotGapReject, type RoleArity } from './prove-role-arity.ts'

/** Canonical `--prove` name of the route (registry row in `oracle-spec-registry.ts`). */
export const APP_STATED_LIMITS_ORACLE = 'app_stated_limits'
const ROLES = ['baseline', 'varied', 'recheck', 'entitled'] as const
/** Exactly one arm per role; only the `entitled` control is optional. */
const ROLE_ARITY = {
  baseline: { min: 1, max: 1 },
  varied: { min: 1, max: 1 },
  recheck: { min: 1, max: 1 },
  entitled: { min: 0, max: 1 },
} as const satisfies Record<(typeof ROLES)[number], RoleArity>

/** A lifted throttle is the taxonomy's rate-limit contract violation; a lifted safe-method auth denial is an auth contract violation. */
function vulnClassOf(limit: AppStatedLimit | null): string {
  switch (limit) {
    case 'throttle':
      return 'xff_ratelimit_bypass'
    case 'auth':
    case null:
      return 'auth_bypass'
    default:
      return assertNever(limit)
  }
}

/** `app_stated_limits` -> kernel `evaluateAppStatedLimits` over the round's host fact transcript, relayed verbatim. */
export function settleAppStatedLimitsRound(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): RoundExecutionResult {
  const pathTemplate = inferPathTemplate(input, state)
  const reject = (code: string, hint: string) =>
    rejectedSettlement(pathTemplate, code, hint, APP_STATED_LIMITS_ORACLE)
  switch (core.evidence.kind) {
    case 'recorded':
      break
    case 'unbound':
      return reject(FACT_LOG_UNBOUND, `Needs a bound host fact log (${core.evidence.reason}).`)
    default:
      return assertNever(core.evidence, 'ProveEvidenceBinding')
  }
  const { factLog, recordedIds } = core.evidence
  const modes = oracleModeContractsOf(APP_STATED_LIMITS_ORACLE, input.mode)
  const slotGap = arityRoleSlotGap(core.personaMap.keys(), state.exchanges, modes, ROLE_ARITY)
  if (slotGap !== null) {
    const { code, hint } = roleSlotGapReject(slotGap)
    return withRejectFacts(reject(code, hint), slotGap)
  }
  const ids = ROLES.map(role => firstRoleArm(state.exchanges, modes, role)?.exchangeId ?? null)
  const [baselineDeniedId, variedAllowedId, recheckDeniedId, entitledControlId] = ids as [
    string,
    string,
    string,
    string | null,
  ]
  const armIds = ids.filter(id => id !== null)
  const windows = armIds.map(id =>
    recordedIds.has(id) ? factLog.getExchangeTiming(id) : undefined,
  )
  const timed = windows.filter(w => w?.kind === 'windowed')
  if (timed.length !== windows.length)
    return reject('stated_limit_arm_unattested', 'Every arm needs a host-recorded clock window.')
  const first = Math.min(...timed.map(w => w.startedAtMs))
  const last = Math.max(...timed.map(w => w.endedAtMs))
  const origin = factLog.getExchange(baselineDeniedId)!.origin
  // Round exchanges reach the kernel transcript (its own host-order window check); this guard covers the rest.
  const roundIds = new Set(state.exchanges.map(e => e.exchangeId))
  const dispatches = originDispatchLedgerOf(factLog)
  const universes = dispatches.universesOf(armIds.map(exchangeId => ({ exchangeId })))
  const foreign = factLog.orderedExchanges().find(f => {
    if (roundIds.has(f.exchangeId) || f.origin !== origin || !dispatches.mayReach(f, universes))
      return false
    const w = factLog.getExchangeTiming(f.exchangeId)
    return w?.kind !== 'windowed' || (w.startedAtMs <= last && w.endedAtMs >= first)
  })
  if (foreign) {
    state.choreography.burstIntruder = foreign.exchangeId
    return reject(
      'stated_limit_foreign_in_window',
      `Exchange ${foreign.exchangeId} (outside this round) hit ${origin} inside the sandwich; send the arms back to back.`,
    )
  }
  // Host send instant of every exchange (the kernel bounds a throttle sandwich by the app's stated window).
  // A sibling candidate's anonymous replay left after the script ended, so after `recheck`: it repeats the varied value the
  // kernel accepts from one request only, and can lift nothing. Every request the script sent stays.
  const sent = state.choreography.transcript
  const transcript = roundFactExchanges(core, state).flatMap(f => {
    if (sent.isSettlementSent(f.exchangeId)) return []
    const w = factLog.getExchangeTiming(f.exchangeId)
    return [{ ...f, timestampMs: w?.kind === 'windowed' ? w.startedAtMs : null }]
  })
  // The varied arm's host mints: it is the first (and, the kernel checks, only) request carrying each value.
  const probe = state.exchanges.find(e => e.exchangeId === variedAllowedId)!
  const mintedCanaries = state.canaries
    .filter(c => c.kind === 'mutationCanary' && probe.usedHandles.includes(c.handle))
    .map(c => ({ value: c.plaintext, mintExchangeId: variedAllowedId }))
  // One broker-observed egress address for the whole sandwich; an unobserved or differing arm attests none.
  const egressIps = new Set(armIds.map(id => factLog.getExchange(id)?.egressIp ?? null))
  const [egressIp = null] = egressIps.size === 1 ? egressIps : []
  const kernelInput: AppStatedLimitsInput = {
    transcript,
    mintedCanaries,
    baselineDeniedId,
    variedAllowedId,
    recheckDeniedId,
    entitledControlId,
    egressIp,
  }
  const verdict = core.kernel.evaluateAppStatedLimits(kernelInput)
  const probePath = normalizePathTemplate(probe.pathAndQuery.split('?')[0]!)
  if (!verdict.confirmed)
    return rejectedSettlement(
      probePath,
      machineCode('app_stated_limits_rejected', verdict.rejectedBy),
      verdict.reason,
      APP_STATED_LIMITS_ORACLE,
    )
  return confirmedSettlement(verdict, probePath, 'confirmed', {
    oracle: verdict.oracleId,
    mode: input.mode ?? null,
    vulnClass: vulnClassOf(verdict.limit),
    evidence: { operationKey: verdict.operationKey, variedHeaders: verdict.variedHeaders },
    decidingExchangeId: variedAllowedId,
    exchangeIds: armIds,
  })
}
