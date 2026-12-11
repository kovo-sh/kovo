/**
 * Run-keyed broker load-event feed: every `BrokerLoadEvent` the broker emits for a run (origin / route breaker opens,
 * throttles, quiesce waits) is published here by run id so a run's engine can react to the broker's OWN availability
 * verdicts (e.g. an origin breaker that re-opened after its half-open probe) instead of re-deriving them from tool
 * output. Mirrors `personaAuthHealthFeed`: a listener set per run key, dropped when its last listener unsubscribes.
 */
import { normalizeRunKey, type BrokerLoadEvent } from './broker-types.ts'

class BrokerLoadEventFeed {
  private readonly listeners = new Map<string, Set<(event: BrokerLoadEvent) => void>>()

  subscribe(runId: string, listener: (event: BrokerLoadEvent) => void): () => void {
    const key = normalizeRunKey(runId)
    const set = this.listeners.get(key) ?? new Set()
    this.listeners.set(key, set.add(listener))
    return () => {
      set.delete(listener)
      if (set.size === 0 && this.listeners.get(key) === set) this.listeners.delete(key)
    }
  }

  /** Deliver one run-scoped event; an event without a run id has no subscriber to reach. */
  publish(event: BrokerLoadEvent): void {
    if (event.runId === null) return
    for (const listener of [...(this.listeners.get(normalizeRunKey(event.runId)) ?? [])])
      listener(event)
  }
}

export const brokerLoadEventFeed = new BrokerLoadEventFeed()
