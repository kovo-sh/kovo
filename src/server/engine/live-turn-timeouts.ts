/**
 * Bounded per-turn provider timeouts of the v9 live turn driver (`live-turn-driver.ts`), resolved from the candidate's
 * own `ProviderRuntimePolicy`.
 */
import { PROVIDER_FAILOVER_WINDOW_BOUNDS } from '../core/budgets/run-safety-budgets-llm.ts'
import {
  DEFAULT_NO_TOKEN_WATCHDOG_MS,
  resolveProviderRuntimePolicy,
  resolveTurnTimeouts,
  type ProviderCallPurpose,
} from '../provider-runtime-policy.ts'
import type { ResolvedModelProfile } from '../runtime/llm/model-settings.ts'

export interface V9TurnTimeoutOverrides {
  readonly firstEventTimeoutMs?: number
  readonly idleTimeoutMs?: number
  readonly totalTimeoutMs?: number
}

function clampTimeoutMs(raw: number, remainingMs: number): number {
  return Math.max(50, Math.floor(Math.min(Math.max(50, remainingMs), raw)))
}

/**
 * Resolve bounded per-turn timeouts for a v9 candidate from ITS `ProviderRuntimePolicy` (no shadow table): a worker
 * turn with a routable backup waits at most the policy no-token watchdog for its first event, and idles at most the
 * watchdog for reasoning tiers, else the slow-turn threshold floored at the default watchdog. Without a backup (lone
 * profile, last hop, every sibling cooling) cutting early buys nothing, so the full policy windows apply. A one-shot
 * planner uses the policy's `connection`-purpose windows. A caller that declares its `purpose` (a one-shot judge that
 * still offers its report tool) gets that purpose's own policy windows instead. `resolveTurnTimeouts` then adds the prefill allowance for
 * `uncachedPromptTokens` and applies the per-tier `hasBackup` switch windows (`PROVIDER_FAILOVER_WINDOW_BOUNDS`).
 * Explicit `overrides` always win; every window clamps to the remaining run deadline.
 */
export function resolveV9TurnTimeouts(
  candidate: ResolvedModelProfile,
  remainingMs: number,
  overrides?: V9TurnTimeoutOverrides,
  opts?: {
    readonly isOneShotPlanner?: boolean
    /** The caller's declared purpose; absent: `connection` for a one-shot planner, else `worker`. */
    readonly purpose?: ProviderCallPurpose
    readonly hasBackup?: boolean
    readonly uncachedPromptTokens?: number
    readonly rollingLatencyP99Ms?: number | null
  },
): { firstEventTimeoutMs: number; idleTimeoutMs: number; totalTimeoutMs: number } {
  const isPlanner = opts?.isOneShotPlanner === true
  const purpose = opts?.purpose ?? (isPlanner ? 'connection' : 'worker')
  const policy = resolveProviderRuntimePolicy(candidate, { role: 'tactical', purpose })
  const watchdog = policy.noTokenWatchdogMs
  const slowTurnIdle = Math.max(policy.slowTurnThresholdMs, DEFAULT_NO_TOKEN_WATCHDOG_MS)
  const turnIdle = policy.reasoningCapable ? watchdog : Math.min(watchdog, slowTurnIdle)
  const fastSwitch = opts?.hasBackup === true
  const turnPolicy =
    purpose !== 'worker' || !fastSwitch
      ? policy
      : { ...policy, firstEventTimeoutMs: watchdog, idleTimeoutMs: turnIdle }
  const windows = resolveTurnTimeouts(turnPolicy, {
    hasBackup: fastSwitch && !isPlanner,
    rollingLatencyP99Ms: opts?.rollingLatencyP99Ms ?? null,
    ...(opts?.uncachedPromptTokens !== undefined
      ? { uncachedPromptTokens: opts.uncachedPromptTokens }
      : {}),
  })
  // A planner's queued backup switches at the planner first-byte window (its prompt is one large cold prefill).
  const plannerSwitch = isPlanner && fastSwitch
  const baseFirst = plannerSwitch
    ? Math.min(
        windows.firstEventTimeoutMs,
        PROVIDER_FAILOVER_WINDOW_BOUNDS.plannerFirstEventSwitchMs,
      )
    : windows.firstEventTimeoutMs
  const baseIdle = plannerSwitch
    ? resolveTurnTimeouts(turnPolicy, { hasBackup: true }).idleTimeoutMs
    : windows.idleTimeoutMs
  const baseTotal = resolveTurnTimeouts(turnPolicy, {}).totalTimeoutMs + windows.prefillAllowanceMs
  const firstRaw =
    typeof overrides?.firstEventTimeoutMs === 'number' && overrides.firstEventTimeoutMs > 0
      ? overrides.firstEventTimeoutMs
      : baseFirst
  const idleRaw =
    typeof overrides?.idleTimeoutMs === 'number' && overrides.idleTimeoutMs > 0
      ? overrides.idleTimeoutMs
      : baseIdle
  const totalRaw =
    typeof overrides?.totalTimeoutMs === 'number' && overrides.totalTimeoutMs > 0
      ? overrides.totalTimeoutMs
      : baseTotal
  const firstEventTimeoutMs = clampTimeoutMs(firstRaw, remainingMs)
  const idleTimeoutMs = clampTimeoutMs(idleRaw, remainingMs)
  const totalTimeoutMs = Math.max(
    firstEventTimeoutMs,
    idleTimeoutMs,
    clampTimeoutMs(totalRaw, remainingMs),
  )
  return { firstEventTimeoutMs, idleTimeoutMs, totalTimeoutMs }
}
