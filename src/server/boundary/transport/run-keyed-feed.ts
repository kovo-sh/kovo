/**
 * Run-keyed in-process event feeds engines subscribe to by run id: a listener set per normalized run key, dropped
 * when its last listener unsubscribes (no per-run state outlives the run's subscribers).
 *
 *   - `brokerLoadEventFeed`: every `BrokerLoadEvent` the broker emits for a run (origin / route breaker opens,
 *     throttles, quiesce waits), so a run's engine reacts to the broker's OWN availability verdicts (an origin breaker
 *     that re-opened after its half-open probe) instead of re-deriving them from tool output.
 *   - `personaAuthHealthFeed` (`persona-auth-custody.ts`) is the same primitive over persona auth health events.
 *   - `originRecoveryGates`: the run's ONE `OriginRecoveryGate` (engine origin-liveness monitor -> seam sends + broker).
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

/** A run-keyed slot holding ONE value per normalized run key (the registrant's `unregister` drops it). */
export class RunKeyedRegistry<V> {
  private readonly values = new Map<string, V>()

  register(runId: string, value: V): () => void {
    const key = normalizeRunKey(runId)
    this.values.set(key, value)
    return () => {
      if (this.values.get(key) === value) this.values.delete(key)
    }
  }

  get(runId: string): V | undefined {
    return this.values.get(normalizeRunKey(runId))
  }
}

/** How a suspect origin's shared recovery window ended (`aborted`: the run's liveness binding was released). */
export type OriginRecoverySettlement = 'recovered' | 'lost' | 'aborted'

/** One origin's phase on its run's shared recovery gate. */
export type OriginRecoveryPhase =
  | { readonly kind: 'live' }
  | { readonly kind: 'suspect'; readonly settled: Promise<OriginRecoverySettlement> }
  | { readonly kind: 'lost' }

const LIVE_PHASE: OriginRecoveryPhase = Object.freeze({ kind: 'live' })

/**
 * The run's ONE origin recovery gate (Reflex #19). The engine's origin-liveness monitor drives it (`suspect` when the
 * broker breaker re-opened after its half-open probe, then `settle` when its single recovery probe answered or the
 * restart grace ran out); every waiting send coordinates on that one window instead of racing its own per-hop
 * deadline; the run's broker closes its open origin breaker the moment the origin is `recovered` (`onRecovered`).
 */
export class OriginRecoveryGate {
  private readonly phases = new Map<
    string,
    | {
        readonly kind: 'suspect'
        readonly settled: Promise<OriginRecoverySettlement>
        resolve(s: OriginRecoverySettlement): void
      }
    | { readonly kind: 'lost' }
  >()
  private readonly recoveredListeners = new Set<(origin: string) => void>()
  private disposed = false

  phase(origin: string): OriginRecoveryPhase {
    const p = this.phases.get(origin)
    if (p === undefined) return LIVE_PHASE
    return p.kind === 'lost' ? p : { kind: 'suspect', settled: p.settled }
  }

  /** The origin's breaker re-opened: waiters now wait on this one recovery window. */
  suspect(origin: string): void {
    if (this.disposed || this.phases.has(origin)) return
    let resolve!: (s: OriginRecoverySettlement) => void
    const settled = new Promise<OriginRecoverySettlement>(r => (resolve = r))
    this.phases.set(origin, { kind: 'suspect', settled, resolve })
  }

  /** The recovery window ended: `recovered` closes the broker breakers first, then releases every waiter. */
  settle(origin: string, outcome: 'recovered' | 'lost'): void {
    const p = this.phases.get(origin)
    if (this.disposed || p?.kind !== 'suspect') return
    if (outcome === 'recovered') {
      this.phases.delete(origin)
      for (const listener of [...this.recoveredListeners]) listener(origin)
    } else {
      this.phases.set(origin, { kind: 'lost' })
    }
    p.resolve(outcome)
  }

  /** Subscribe to `recovered` transitions (the broker's breaker reset); returns the unsubscribe. */
  onRecovered(listener: (origin: string) => void): () => void {
    if (this.disposed) return () => {}
    this.recoveredListeners.add(listener)
    return () => void this.recoveredListeners.delete(listener)
  }

  /** The run ended: release every waiter (`aborted`) and drop all per-run state. */
  dispose(): void {
    if (this.disposed) return
    this.disposed = true
    for (const p of this.phases.values()) if (p.kind === 'suspect') p.resolve('aborted')
    this.phases.clear()
    this.recoveredListeners.clear()
  }
}

/** The run's shared origin recovery gate, registered by its origin-liveness binding for the run's lifetime. */
export const originRecoveryGates = new RunKeyedRegistry<OriginRecoveryGate>()
