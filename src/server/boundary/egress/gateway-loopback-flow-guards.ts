/** Kill-switch binding and lifetime ceiling of one proxied loopback flow (a plain request or a `CONNECT` tunnel). */
import { DEFAULT_MAX_TUNNEL_LIFETIME_MS } from '../../core/budgets/run-safety-budgets-bounds.ts'
import type { GlobalKillSwitch } from '../../kill-switch.ts'
import { bindEgressKillSwitchSignal } from './gateway-headers.ts'
import type { EgressPolicy } from './gateway.ts'

export function killSwitchScopeLabel(tenantId: string | null): string {
  return tenantId ? `tenant "${tenantId}"` : 'global'
}

/**
 * Binds the live kill switch to one proxied flow right before dialing (closing the window between
 * the early `isActive` check and the dial). On failure it records `kill_switch_active` and returns
 * `null`; callers fail closed with 403.
 */
export function bindLoopbackFlowKillSwitch(
  ks: GlobalKillSwitch,
  tenantId: string | null,
  policy: EgressPolicy,
  target: URL,
): { signal: AbortSignal; release: () => void } | null {
  try {
    return bindEgressKillSwitchSignal(ks, undefined, tenantId)
  } catch {
    policy.onDenied?.({
      url: target.href,
      origin: target.origin,
      code: 'kill_switch_active',
      reason: `Kill switch active for ${killSwitchScopeLabel(tenantId)} scope.`,
    })
    return null
  }
}

/**
 * Arms one bound flow: a kill-switch trip records `kill_switch_active` and tears both legs down
 * immediately; hitting the `DEFAULT_MAX_TUNNEL_LIFETIME_MS` ceiling records `tunnel_lifetime_exceeded`
 * and tears them down the same way. The binding (signal listener,
 * timer, kill-switch registration) is released on the first `close` of any leg.
 */
export function armLoopbackFlowGuards(flow: {
  bound: { signal: AbortSignal; release: () => void }
  tenantId: string | null
  policy: EgressPolicy
  target: { url: string; origin: string }
  legs: readonly { once(event: 'close', listener: () => void): unknown }[]
  teardown: () => void
}): void {
  const { bound, policy, target } = flow
  let done = false
  const finish = (): boolean => {
    if (done) return false
    done = true
    bound.signal.removeEventListener('abort', onAbort)
    clearTimeout(lifetimeTimer)
    bound.release()
    return true
  }
  const onAbort = () => {
    if (!finish()) return
    try {
      policy.onDenied?.({
        ...target,
        code: 'kill_switch_active',
        reason: `Kill switch tripped for ${killSwitchScopeLabel(flow.tenantId)} scope; open tunnel severed.`,
      })
    } finally {
      flow.teardown()
    }
  }
  const lifetimeTimer = setTimeout(() => {
    if (!finish()) return
    try {
      policy.onDenied?.({
        ...target,
        code: 'tunnel_lifetime_exceeded',
        reason: `Proxied flow exceeded the ${DEFAULT_MAX_TUNNEL_LIFETIME_MS} ms lifetime ceiling; tunnel severed.`,
      })
    } finally {
      flow.teardown()
    }
  }, DEFAULT_MAX_TUNNEL_LIFETIME_MS)
  lifetimeTimer.unref?.()
  for (const leg of flow.legs) leg.once('close', () => void finish())
  if (bound.signal.aborted) onAbort()
  else bound.signal.addEventListener('abort', onAbort, { once: true })
}
