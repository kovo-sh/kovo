/**
 * Per-run orchestration state shape and its live `Map`/`Set` projection primitives (split out of
 * `exec-dispatch.ts`, which re-exports every public name here and owns `RunOrchestrationStateStore`).
 */
import type { Grant } from '../../boundary/transport/broker.ts'
import type { DerivedCapabilityVault } from '../../boundary/custody/derived.ts'
import type { ExecCoordinatorTask } from '../exec-exchange.ts'
import type { OobDrainResult } from './oob-drain.ts'

// ============================================================================
// Unified per-run orchestration state (Move O5: replaces 40+ parallel Maps/Sets)
// ============================================================================

/** Last bounded pre-report OOB drain outcome per run (discriminated drained / timed_out). */
export type RunOobDrainSummary = OobDrainResult

/**
 * Single cohesive per-run orchestration record (Move O5) consolidating coordinator, auth, vault,
 * and staging bookkeeping so run disposal reclaims every field atomically.
 */
export interface RunOrchestrationState {
  readonly runId: string
  // Coordinator lifecycle
  coordinatorTask?: ExecCoordinatorTask
  threatModelingTask?: ExecCoordinatorTask
  // Auth / vault (lab targets are owned by LabRunner, keyed by run id)
  runAuthStarted?: string
  runAuthInFlight?: AbortController
  verificationDraining: boolean
  capabilityVault?: DerivedCapabilityVault
  // Staging isolation
  stagingTaggedMutations?: number
  stagingUntaggedSkipped?: number
  stagingCleaned?: number
  stagingCreatedEntities?: Set<string>
  stagingGrant?: Grant
  // Sub-keyed run-scoped sets (reclaimed in O(1) on disposeRun)
  circuitNotified: Set<string>
}

export function createRunOrchestrationState(runId: string): RunOrchestrationState {
  return {
    runId,
    verificationDraining: false,
    circuitNotified: new Set(),
  }
}

export type RunBooleanField = NonNullable<
  {
    [K in keyof RunOrchestrationState]-?: RunOrchestrationState[K] extends boolean ? K : never
  }[keyof RunOrchestrationState]
>

export type RunOptionalField = NonNullable<
  {
    [K in keyof RunOrchestrationState]-?: undefined extends RunOrchestrationState[K] ? K : never
  }[keyof RunOrchestrationState]
>

export type RunSubSetField = NonNullable<
  {
    [K in keyof RunOrchestrationState]-?: RunOrchestrationState[K] extends Set<string> ? K : never
  }[keyof RunOrchestrationState]
>

export function extractPrefixedRunId(key: string, delimiter: ':' | '\0'): string {
  const idx = key.indexOf(delimiter)
  return idx > 0 ? key.slice(0, idx) : key
}

export function makeBackedMap<V>(ops: {
  entries: () => Generator<[string, V], void, unknown>
  get: (key: string) => V | undefined
  has: (key: string) => boolean
  set: (key: string, value: V) => void
  delete: (key: string) => boolean
  clear: () => void
  size: () => number
}): Map<string, V> {
  function* entries(): MapIterator<[string, V]> {
    yield* ops.entries()
  }
  const view: Map<string, V> = {
    get size() {
      return ops.size()
    },
    get: ops.get,
    has: ops.has,
    set(key, value) {
      ops.set(key, value)
      return view
    },
    delete: ops.delete,
    clear: ops.clear,
    forEach(cb, thisArg) {
      for (const [k, v] of ops.entries()) cb.call(thisArg, v, k, view)
    },
    entries,
    *keys(): MapIterator<string> {
      for (const [k] of ops.entries()) yield k
    },
    *values(): MapIterator<V> {
      for (const [, v] of ops.entries()) yield v
    },
    [Symbol.iterator]: entries,
    [Symbol.toStringTag]: 'Map',
  }
  return view
}

export function makeBackedSet(ops: {
  values: () => Generator<string, void, unknown>
  has: (key: string) => boolean
  add: (key: string) => void
  delete: (key: string) => boolean
  clear: () => void
  size: () => number
}): Set<string> {
  function* values(): SetIterator<string> {
    yield* ops.values()
  }
  const view: Set<string> = {
    get size() {
      return ops.size()
    },
    has: ops.has,
    add(key) {
      ops.add(key)
      return view
    },
    delete: ops.delete,
    clear: ops.clear,
    forEach(cb, thisArg) {
      for (const v of ops.values()) cb.call(thisArg, v, v, view)
    },
    *entries(): SetIterator<[string, string]> {
      for (const v of ops.values()) yield [v, v]
    },
    keys: values,
    values,
    [Symbol.iterator]: values,
    [Symbol.toStringTag]: 'Set',
  }
  return view
}
