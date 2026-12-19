/**
 * Per-worker LLM usage attribution (Flash scaling telemetry): each coding-swarm session (the Root or a sub-worker)
 * tallies the provider-reported usage of every turn it was served — input / cached-input / output tokens, USD and the
 * turn driver's profile failovers (`llm.profile_failovers`, re-keyed onto the response by the seam LLM port) — plus its
 * true last-active time: the clock at its last pre-stop served turn or committed tool result, never the run's shutdown.
 *
 * A turn the provider served AFTER the run stopped is billed (its usage is attributed) but is no activity. The session
 * emits its tally ONCE when it ends, as `worker_usage.<workerId>.<metric>` counters on the run's counters (persisted to
 * the `events` table through the seam's counters checkpoint / terminal event, `detail.engineCounters`). Worker ids are
 * unique per run (`coordinator`, `w<N>`), so each counter equals that worker's value. A worker that never had an active
 * turn emits no `last_active_at_ms` (absent = never active, never a fake 0).
 */
import { LLM_COUNTERS } from '../../core/ports/llm-telemetry.ts'
import { readTurnLlmCounters } from '../live-turn-output.ts'
import type { SwarmLlmResponse } from './swarm-llm-types.ts'

/** Counter family (under the swarm's `coding_swarm.` prefix) of the per-worker usage tally. */
export const WORKER_USAGE_COUNTER_PREFIX = 'worker_usage'

export interface WorkerUsageSnapshot {
  readonly servedTurns: number
  readonly inputTokens: number
  readonly cachedInputTokens: number
  readonly outputTokens: number
  /** Provider-reported USD, emitted as integer micro-USD (`usd_micro`). */
  readonly usd: number
  readonly failoverCount: number
  /** Epoch ms of the last pre-stop served turn or committed tool result; `null` = never active. */
  readonly lastActiveAtMs: number | null
}

export class WorkerUsageTally {
  private servedTurns = 0
  private inputTokens = 0
  private cachedInputTokens = 0
  private outputTokens = 0
  private usd = 0
  private failoverCount = 0
  private lastActiveAtMs: number | null = null

  /** One served turn's billed usage (pre- or post-stop alike: the provider billed it either way). */
  noteServed(res: SwarmLlmResponse): void {
    const { usage } = res
    this.servedTurns += 1
    this.inputTokens += usage.inputTokens
    this.cachedInputTokens += usage.cachedInputTokens
    this.outputTokens += usage.outputTokens
    this.usd += usage.costUsd
    // Driver counters ride only responses the live turn driver served; a scripted port observed no failover hop.
    this.failoverCount += readTurnLlmCounters(res)?.[LLM_COUNTERS.profileFailovers] ?? 0
  }

  /** Real (pre-stop) activity at `atMs`. */
  noteActive(atMs: number): void {
    this.lastActiveAtMs = Math.max(this.lastActiveAtMs ?? atMs, atMs)
  }

  snapshot(): WorkerUsageSnapshot {
    const { servedTurns, inputTokens, cachedInputTokens, outputTokens, usd, failoverCount } = this
    const totals = { servedTurns, inputTokens, cachedInputTokens, outputTokens, usd, failoverCount }
    return { ...totals, lastActiveAtMs: this.lastActiveAtMs }
  }

  /** Emit the session's tally once, at its end, as `worker_usage.<workerId>.<metric>` counters. */
  emit(workerId: string, counter: (name: string, delta: number) => void): void {
    const s = this.snapshot()
    const at = (metric: string, value: number): void =>
      counter(`${WORKER_USAGE_COUNTER_PREFIX}.${workerId}.${metric}`, value)
    at('served_turns', s.servedTurns)
    at('input_tokens', s.inputTokens)
    at('cached_input_tokens', s.cachedInputTokens)
    at('output_tokens', s.outputTokens)
    at('usd_micro', Math.round(s.usd * 1e6))
    at('failovers', s.failoverCount)
    if (s.lastActiveAtMs !== null) at('last_active_at_ms', s.lastActiveAtMs)
  }
}
