/**
 * What a v9 live turn driver is built from (`live-turn-driver.ts`): its deps and metrics, the provider state concurrent
 * drivers of one pass share, and the live-trace counters every part of a turn reports through.
 */
import type { Tool } from '@earendil-works/pi-ai'
import type { HostRuntime } from '../core/fx/host-runtime.ts'
import { hiddenText, hideSecrets, type RunEventWriter } from '../core/redact/hidden-text.ts'
import type { ProviderCallPurpose } from '../provider-runtime-policy.ts'
import type { NamedSecret } from '../redact.ts'
import type { ResolvedModelProfile } from '../runtime/llm/model-settings.ts'
import { HardFailedProfiles } from '../runtime/llm/pool-hard-failures.ts'
import type { ProviderTestSeams } from '../runtime/llm/provider-core-options.ts'
import type { Run, Store } from '../store.ts'
import type { StallCreditedRunTimeHorizon } from './coding-swarm/seam-contracts.ts'
import type { KvPrefixTelemetry } from './live-turn-kv-prefix.ts'
import type { InFlightAttempt } from './live-turn-sibling-preempt.ts'
import type { V9TurnTimeoutOverrides } from './live-turn-timeouts.ts'
import type { LlmSpendMeter, LlmSpendPart } from '../core/ports/llm-spend.ts'
import { LLM_SPEND_PERSIST_FAILED_COUNTER, runSpendMeter } from './llm-spend-ledger.ts'

/** Run event: one answered model turn, and the profile that served it, after any retry or failover. */
export const TURN_SERVED_EVENT = 'llm.turn_served'
export type TurnServedDetail = {
  readonly assetId: string
  readonly branchId: string
  readonly turn: number
  readonly profileId: string
  /** The model the serving profile calls. */
  readonly model: string
}

export interface V9TurnDriverMetrics {
  costUsd: number
  tokens: number
  terminationReason: 'completed' | 'budget_exhausted' | 'timed_out' | 'aborted'
  /** Immutable messages[0..1] KV-cache prefix telemetry (`kvPrefixHash`, `kvPrefixStable`, `kvPrefixMutations` must stay 0). */
  kvPrefix?: KvPrefixTelemetry
  /** Live-trace counters (C17-E2 `swarm.turn.assistant_text_preserved`: sent turns whose history replayed Flash's own prose). */
  traceCounters?: Record<string, number>
}

/** C17-E2 live-trace counter key. */
export const ASSISTANT_TEXT_PRESERVED_COUNTER = 'swarm.turn.assistant_text_preserved'
/** Live-trace counter: a served turn the cassette recorder refused (write failure / unredactable secret). */
export const CASSETTE_RECORD_DROPPED_COUNTER = 'cassette.record_dropped'
/** Live-trace counter: durable-transcript thinking prose clipped at its run-safety ceiling (replay stays verbatim). */
export const ASSISTANT_OUTPUT_TRUNCATED_COUNTER = 'swarm.turn.assistant_output_truncated'

export interface V9TurnDriverDeps {
  readonly storage: Store
  /** The run's clock + timer source: every guard, backoff, cooldown and stamp of a turn. */
  readonly runtime: HostRuntime
  /** Transport seams of the provider wire (default `noProviderTestSeams`: the egress gateway). */
  readonly providerSeams?: ProviderTestSeams
  readonly signal: AbortSignal
  readonly run: Run
  readonly pool: readonly ResolvedModelProfile[]
  readonly secrets: readonly NamedSecret[]
  readonly metrics: V9TurnDriverMetrics
  /** The run's ONE stall-credited horizon: the driver credits discarded provider waits onto it and reads it live. */
  readonly horizon: StallCreditedRunTimeHorizon
  readonly turnTimeouts?: V9TurnTimeoutOverrides
  readonly checkRunLimit: () => V9TurnDriverMetrics['terminationReason'] | null
  readonly assertRunLimit: () => void
  /** Caller-owned provider tool surface (`kovo seed synthesize`); absent: `OPTION7_PI_TOOLS` (every scan caller). */
  readonly tools?: readonly Tool[]
  /** What the turns are for, when the tool surface does not say it (a one-shot judge offering its report tool). */
  readonly purpose?: ProviderCallPurpose
  /**
   * Re-sends of one turn to the same profile: a lone profile's stalls and broken streams (absent: until the run horizon
   * ends, as its fast refusals always are: `spendsTransportRetry`), or a multi-profile pool's peak-load rejections (absent:
   * one). Zero sends the turn once, whatever fails.
   */
  readonly maxTransportRetries?: number
  /** Provider state shared with the sibling drivers of one pass; absent: this driver's own. */
  readonly substrate?: TurnDriverSubstrate
}

/** What concurrent drivers of one pass must agree on: who is in flight, which profiles are dead, and the run's money. */
export interface TurnDriverSubstrate {
  readonly inFlight: Map<string, Set<InFlightAttempt>>
  /** Auth / quota-dead profiles: routed around while a non-hard sibling remains (one 402 never ends a turn). */
  readonly hardFailed: HardFailedProfiles
  readonly spend: LlmSpendMeter
}

export function createTurnDriverSubstrate(
  deps: Pick<V9TurnDriverDeps, 'storage' | 'run' | 'runtime' | 'metrics'>,
  /** Which money its turns spend. */
  part: LlmSpendPart,
): TurnDriverSubstrate {
  return {
    inFlight: new Map(),
    hardFailed: new HardFailedProfiles(deps.runtime),
    spend: runSpendMeter(deps.storage, deps.run.id, {
      part,
      turnsPerCall: 1,
      onPersistFailure: f => bumpTraceCounter(deps, LLM_SPEND_PERSIST_FAILED_COUNTER, f),
    }),
  }
}

/** Durable run event carrying C17 live-trace counters (`metrics.traceCounters`). */
const TRACE_COUNTER_EVENT = 'v9.turn.trace_counter'

/**
 * Bump a C17 live-trace counter on `metrics.traceCounters` and surface it as a durable {@link TRACE_COUNTER_EVENT}: every
 * truncation (rare; carries the clipped field) and every power-of-two milestone of other counters (log-bounded volume).
 */
export function bumpTraceCounter(
  deps: Pick<V9TurnDriverDeps, 'run' | 'metrics'> & { readonly storage: RunEventWriter },
  key: string,
  detail: Readonly<Record<string, unknown>> = {},
): void {
  const counters = (deps.metrics.traceCounters ??= {})
  const count = (counters[key] = (counters[key] ?? 0) + 1)
  if (key !== ASSISTANT_OUTPUT_TRUNCATED_COUNTER && (count & (count - 1)) !== 0) return
  try {
    const message = hiddenText`Option 7 v9 live-trace counter ${hideSecrets(key, [])} reached ${count}.`
    deps.storage.event(deps.run.id, TRACE_COUNTER_EVENT, message, {
      key,
      count,
      ...detail,
      counters: { ...counters },
    })
  } catch {
    /* telemetry is additive; the counter on metrics.traceCounters stays authoritative */
  }
}
