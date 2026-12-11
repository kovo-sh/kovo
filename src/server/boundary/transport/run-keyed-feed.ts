/**
 * Run-keyed in-process event feeds engines subscribe to by run id: a listener set per normalized run key, dropped
 * when its last listener unsubscribes (no per-run state outlives the run's subscribers).
 *
 *   - `brokerLoadEventFeed`: every `BrokerLoadEvent` the broker emits for a run (origin / route breaker opens,
 *     throttles, quiesce waits), so a run's engine reacts to the broker's OWN availability verdicts (an origin breaker
 *     that re-opened after its half-open probe) instead of re-deriving them from tool output.
 *   - `personaAuthHealthFeed` (`persona-auth-custody.ts`) is the same primitive over persona auth health events.
 */
import { normalizeRunKey, type BrokerLoadEvent } from './broker-types.ts'

export class RunKeyedFeed<E> {
  private readonly listeners = new Map<string, Set<(event: E) => void>>()

  subscribe(runId: string, listener: (event: E) => void): () => void {
    const key = normalizeRunKey(runId)
    const set = this.listeners.get(key) ?? new Set()
    this.listeners.set(key, set.add(listener))
    return () => {
      set.delete(listener)
      if (set.size === 0 && this.listeners.get(key) === set) this.listeners.delete(key)
    }
  }

  /** Deliver one event to the listeners of `runKey` (an already-normalized run key). */
  publish(runKey: string, event: E): void {
    for (const listener of [...(this.listeners.get(runKey) ?? [])]) listener(event)
  }
}

export const brokerLoadEventFeed = new RunKeyedFeed<BrokerLoadEvent>()
