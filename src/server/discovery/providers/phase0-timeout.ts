import { PHASE0_ROOT_PROBE_BUDGETS } from '../../run-safety-budgets.ts'

/**
 * Per-request Phase-0 probe timeout: explicit `requestTimeoutMs` param, else `KOVO_PHASE0_REQUEST_TIMEOUT_MS`, else the
 * registered default. Clamped to the registered `[minTimeoutMs, maxTimeoutMs]` window (`PHASE0_ROOT_PROBE_BUDGETS`):
 * hermetic loopback gates lower it instead of paying `samplePaths` full timeouts per hanging host.
 */
export function resolvePhase0RequestTimeoutMs(explicit: number | undefined, envValue = process.env.KOVO_PHASE0_REQUEST_TIMEOUT_MS): number {
  const { defaultTimeoutMs, minTimeoutMs, maxTimeoutMs } = PHASE0_ROOT_PROBE_BUDGETS
  const parsedEnv = Number.parseInt((envValue ?? '').trim(), 10)
  const raw = typeof explicit === 'number' && Number.isFinite(explicit) && explicit > 0 ? explicit
    : Number.isFinite(parsedEnv) && parsedEnv > 0 ? parsedEnv : defaultTimeoutMs
  return Math.max(minTimeoutMs, Math.min(Math.floor(raw), maxTimeoutMs))
}
