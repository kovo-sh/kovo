/**
 * Durable run-counter checkpoints for the seam bridge (Blindspot Audit #3 P0-2, writer side): the bridge's measured
 * counters and broker refusals otherwise reach storage only on `v9.option7.completed` / `.failed`, so a SIGKILL, OOM or
 * hard timeout lost them all. This throttled writer emits `v9.option7.counters_checkpoint` (sorted counters + refusals)
 *
 *   - every `COUNTERS_CHECKPOINT_INTERVAL_MS` while counters changed since the last checkpoint (`trigger: interval`);
 *   - immediately on the engine's FIRST stop-gate trip (`STOP_GATE_TRIPPED_COUNTER_PREFIX`, `trigger: stop_gate`).
 *
 * The interval timer is unref'd and cleared by `dispose()` (idempotent); after dispose nothing is emitted. A failed
 * event write is never swallowed silently: it is counted on the run's counters (`telemetry.counters_checkpoint_failed`).
 */
import { hiddenText, type HiddenText } from '../../core/redact/hidden-text.ts'
import type { HostRuntime, HostTimer } from '../../core/fx/host-runtime.ts'
import { STOP_GATE_TRIPPED_COUNTER_PREFIX } from './types.ts'

/** Checkpoint cadence of the run's counters while they change (`v9.option7.counters_checkpoint`). */
export const COUNTERS_CHECKPOINT_INTERVAL_MS = 30_000

export const COUNTERS_CHECKPOINT_EVENT = 'v9.option7.counters_checkpoint'
export const COUNTERS_CHECKPOINT_FAILED_COUNTER = 'telemetry.counters_checkpoint_failed'

export type CountersCheckpointTrigger = 'interval' | 'stop_gate'

export interface CountersCheckpointDetail {
  readonly trigger: CountersCheckpointTrigger
  readonly seq: number
  readonly stopGateReason: string | null
  readonly engineCounters: Readonly<Record<string, number>>
  readonly brokerRefusals: Readonly<Record<string, number>>
}

export interface CountersCheckpointInput {
  readonly runtime: HostRuntime
  readonly intervalMs: number
  readonly counters: Map<string, number>
  readonly refusals: ReadonlyMap<string, number>
  readonly emit: (message: HiddenText, detail: CountersCheckpointDetail) => void
}

export interface CountersCheckpoint {
  /** Arm the interval timer (call once the bridge is fully built, so a failed build leaks no timer). */
  start(): void
  /** Observe one counter bump (marks the checkpoint dirty; the first stop-gate trip checkpoints immediately). */
  observe(name: string): void
  /** Clear the timer; idempotent. Nothing is emitted afterwards. */
  dispose(): void
}

function sorted(map: ReadonlyMap<string, number>): Record<string, number> {
  return Object.fromEntries([...map].sort(([a], [b]) => a.localeCompare(b)))
}

export function createCountersCheckpoint(input: CountersCheckpointInput): CountersCheckpoint {
  let timer: HostTimer | null = null
  let disposed = false
  let dirty = false
  let stopGateSeen = false
  let seq = 0
  const write = (trigger: CountersCheckpointTrigger, stopGateReason: string | null): void => {
    dirty = false
    seq += 1
    const detail: CountersCheckpointDetail = {
      trigger,
      seq,
      stopGateReason,
      engineCounters: sorted(input.counters),
      brokerRefusals: sorted(input.refusals),
    }
    try {
      input.emit(hiddenText`Run counters checkpoint #${seq} (${trigger}).`, detail)
    } catch {
      // Surfaced on the run's own counters (reported by the next checkpoint and the terminal event).
      const n = input.counters.get(COUNTERS_CHECKPOINT_FAILED_COUNTER) ?? 0
      input.counters.set(COUNTERS_CHECKPOINT_FAILED_COUNTER, n + 1)
    }
  }
  const tick = (): void => {
    timer = input.runtime.schedule(input.intervalMs, tick, 'unref')
    if (dirty) write('interval', null)
  }
  return {
    start() {
      if (disposed || timer !== null) return
      timer = input.runtime.schedule(input.intervalMs, tick, 'unref')
    },
    observe(name) {
      if (disposed) return
      dirty = true
      if (stopGateSeen || !name.startsWith(STOP_GATE_TRIPPED_COUNTER_PREFIX)) return
      stopGateSeen = true
      write('stop_gate', name.slice(STOP_GATE_TRIPPED_COUNTER_PREFIX.length))
    },
    dispose() {
      disposed = true
      timer?.dispose()
      timer = null
    },
  }
}
