/**
 * Raw per-cell LLM provider latency telemetry for in-process arena cells (Law 3: raw host facts, never gates).
 *
 * An observing decorator times every settled `complete()` call the engine makes (success or failure, including the
 * runtime's own retry ladder), and folds those wall-clock samples with the runtime's back-pressure counters
 * (`llm.http_429`, `llm.retry_wait_ms`) and finish / refusal / empty-response counters into one pure-numeric summary
 * per cell. Counter keys are the canonical `LLM_COUNTERS` / `LLM_FINISH_COUNTERS` (`core/ports/llm-telemetry.ts`) the
 * production provider path and `runCell`'s host counters share. No prompt, body, header, or model output is ever retained: the meter keeps only per-call durations,
 * dropped with the cell.
 */
import { LLM_COUNTERS, LLM_FINISH_COUNTERS } from '../../src/server/core/ports/llm-telemetry.ts'

/** A call at or above this wall-clock duration counts as a provider stall. */
export const ARENA_LLM_STALL_MS = 10_000

export interface ArenaLlmLatency {
  /** Settled `complete()` calls (success or failure) the engine made. */
  readonly llmCalls: number
  readonly p50Ms: number
  readonly p95Ms: number
  readonly maxMs: number
  /** Calls that took >= `ARENA_LLM_STALL_MS`. */
  readonly stallsOver10s: number
  /** HTTP 429 responses that triggered a retry or a profile failover. */
  readonly rateLimit429Count: number
  /** Total ms the runtime's retry governor held calls in `Retry-After` / exponential backoff. */
  readonly governorWaitMs: number
  /** Calls the model refused (explicit refusal field/part, or a `content_filter` finish). */
  readonly refusalCount: number
  /** Calls that finished with `content_filter`. */
  readonly contentFilterCount: number
  /** Calls with neither text nor tool calls and no refusal. */
  readonly emptyResponseCount: number
  /** Calls truncated at the output-token limit (`length` / `max_output_tokens`). */
  readonly finishLengthCount: number
}

/** Nearest-rank percentile of ascending `sorted` samples (`0` when empty). */
export function nearestRankPercentile(sorted: readonly number[], p: number): number {
  if (sorted.length === 0) return 0
  const rank = Math.min(sorted.length, Math.max(1, Math.ceil((p / 100) * sorted.length)))
  return sorted[rank - 1]!
}

/** Fold per-call wall-clock samples and the runtime counters into the cell's numeric latency summary. */
export function summarizeArenaLlmLatency(
  durationsMs: readonly number[],
  counters: Readonly<Record<string, number>>,
): ArenaLlmLatency {
  const sorted = [...durationsMs].sort((a, b) => a - b)
  const counter = (name: string): number => {
    const v = counters[name]
    return typeof v === 'number' && Number.isFinite(v) ? v : 0
  }
  return {
    llmCalls: sorted.length,
    p50Ms: Math.round(nearestRankPercentile(sorted, 50)),
    p95Ms: Math.round(nearestRankPercentile(sorted, 95)),
    maxMs: Math.round(sorted.at(-1) ?? 0),
    stallsOver10s: sorted.filter(ms => ms >= ARENA_LLM_STALL_MS).length,
    rateLimit429Count: counter(LLM_COUNTERS.http429),
    governorWaitMs: counter(LLM_COUNTERS.retryWaitMs),
    refusalCount: counter(LLM_COUNTERS.refusals),
    contentFilterCount: counter(LLM_FINISH_COUNTERS.content_filter),
    emptyResponseCount: counter(LLM_COUNTERS.emptyResponses),
    finishLengthCount: counter(LLM_FINISH_COUNTERS.length),
  }
}

export interface ArenaLlmLatencyMeter {
  /** Observing decorator: same port, every `complete()` timed on settle. */
  wrap<Req, Res, P extends { complete(req: Req): Promise<Res> }>(llm: P): P
  /** The cell summary, folding in the runtime counters read at cell end. */
  snapshot(counters: Readonly<Record<string, number>>): ArenaLlmLatency
}

/** One cell-scoped meter (the caller owns its lifetime; only the per-call durations are retained). */
export function createArenaLlmLatencyMeter(
  now: () => number = () => performance.now(),
): ArenaLlmLatencyMeter {
  const durationsMs: number[] = []
  return {
    wrap(llm) {
      return {
        ...llm,
        async complete(req) {
          const started = now()
          try {
            return await llm.complete(req)
          } finally {
            durationsMs.push(Math.max(0, now() - started))
          }
        },
      }
    },
    snapshot: counters => summarizeArenaLlmLatency(durationsMs, counters),
  }
}
