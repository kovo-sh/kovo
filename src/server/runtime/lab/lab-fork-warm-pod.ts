/**
 * Persistent Warm Fork Pod core (`layer: runtime`; Seam Edge `E10` producer, read by `prove-explore-fork-warm.ts`).
 * A pod is one fork's bridge, cloned DB server(s) holding the immutable `S_0` template, cloned Redis
 * (`lab-fork-redis-server.ts`), sinkhole and relay, with ONE app container on top. The pod decides, per round, whether
 * a round may run on a warm app container and how a spent pod comes back to `S_0`:
 *
 *   - Proof rounds (the confirmation kernel judges them) ALWAYS run on a fresh, zero-traffic app container
 *     (`heapEpoch === 0`, `stateIsolation: 'clean_s0_heap'`): a host-external sensor can never attest an app's
 *     in-memory caches (an RBAC / LRU cache keeps serving a grant the DB no longer holds), so a DB-only reset is never
 *     enough for a proof. A pod a proof round dialed is spent ({@link resetOrReuseWarmPod} -> `cold_fork`).
 *   - Explore rounds (never confirming) may reuse a warm app container: zero attested writes -> `reuse`; otherwise a
 *     `<100ms` DB + Redis reset back to `S_0` -> `reset`. Either way the app's heap has served traffic, so the round is
 *     stamped `stateIsolation: 'db_reset_dirty_heap'` and nothing it observes can promote a lead on its own.
 *   - Fail closed to a full cold fork: an unbound reset port, any un-resettable sidecar, a mutated persistent app
 *     mount, a reset answering anything but success, or a statement journal that no longer reads `complete`.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { REDIS_ADAPTER } from './lab-fork-redis-server.ts'
import { readForkStatements } from './lab-fork-statement-journal.ts'
import type { ForkStatementSource } from './lab-fork-statement-journal.ts'

/** Which kind of round a pod serves: only proof rounds feed the confirmation kernel. */
export type WarmPodRound = { readonly kind: 'explore' } | { readonly kind: 'proof' }

/** What a round's observations rest on: a zero-traffic app heap, or `S_0` data under a heap that served traffic. */
export type WarmPodStateIsolation = 'clean_s0_heap' | 'db_reset_dirty_heap'

type Run = (argv: string[], signal: AbortSignal) => Promise<string>

/** One sidecar store of a pod, as its reset sees it. */
export type WarmPodSidecar =
  | {
      readonly kind: 'cloned_db'
      /** Restores the cloned server's database from its `S_0` template (rejects on any failure). */
      readonly resetToTemplate: (signal: AbortSignal) => Promise<void>
      readonly journal: ForkStatementSource
    }
  | { readonly kind: 'cloned_redis'; readonly container: string }
  | { readonly kind: 'unresettable'; readonly name: string; readonly reason: string }

/** How a pod comes back to `S_0` without a new app container: bound by the lab, or why it cannot. */
export type WarmPodResetPort =
  | { readonly kind: 'bound'; readonly run: Run; readonly sidecars: readonly WarmPodSidecar[] }
  | { readonly kind: 'unbound'; readonly reason: string }

/** A pod as the round policy reads it. */
export interface WarmPodView {
  /** Rounds whose traffic reached this pod's app container since it booted from `S_0`. */
  readonly heapEpoch: number
  readonly reset: WarmPodResetPort
  /** Whether a persistent app mount (a bind or volume the app writes) may have changed since `S_0`. */
  readonly persistentMounts: 'unmutated' | 'mutated'
}

/** What a drained round did to its pod. */
export type WarmPodRoundEffect =
  | { readonly kind: 'read_only' }
  | { readonly kind: 'dirty'; readonly reason: string }

/** The pod a round checks out: a warm one (explore only), or a fresh zero-traffic app container. */
export type WarmPodCheckout =
  | {
      readonly kind: 'warm'
      readonly stateIsolation: 'db_reset_dirty_heap'
      readonly heapEpoch: number
    }
  | { readonly kind: 'fresh_app'; readonly stateIsolation: 'clean_s0_heap'; readonly heapEpoch: 0 }

const FRESH_APP = { kind: 'fresh_app', stateIsolation: 'clean_s0_heap', heapEpoch: 0 } as const

/** Which pod `round` may dial: a proof round never runs on an app container that served traffic. */
export function checkoutWarmPod(round: WarmPodRound, idle: WarmPodView | null): WarmPodCheckout {
  if (idle === null || idle.heapEpoch === 0) return FRESH_APP
  switch (round.kind) {
    case 'proof':
      return FRESH_APP
    case 'explore':
      return { kind: 'warm', stateIsolation: 'db_reset_dirty_heap', heapEpoch: idle.heapEpoch }
    default:
      return assertNever(round, 'WarmPodRound')
  }
}

/** What becomes of a drained round's pod. */
export type WarmPodSettle =
  | { readonly kind: 'reuse'; readonly heapEpoch: number }
  | {
      readonly kind: 'reset'
      readonly heapEpoch: number
      readonly port: Extract<WarmPodResetPort, { kind: 'bound' }>
    }
  | { readonly kind: 'cold_fork'; readonly reason: string }

/**
 * A drained round's pod: kept warm (`reuse`: zero writes), reset to `S_0` under its warm heap (`reset`: explore only,
 * every sidecar resettable), or torn down (`cold_fork`).
 */
export function resetOrReuseWarmPod(
  pod: WarmPodView,
  round: WarmPodRound,
  effect: WarmPodRoundEffect,
): WarmPodSettle {
  const heapEpoch = pod.heapEpoch + 1
  if (round.kind === 'proof') return { kind: 'cold_fork', reason: 'proof_round_spent' }
  if (pod.persistentMounts === 'mutated')
    return { kind: 'cold_fork', reason: 'persistent_mount_mutated' }
  if (effect.kind === 'read_only') return { kind: 'reuse', heapEpoch }
  const { reset } = pod
  if (reset.kind === 'unbound') return { kind: 'cold_fork', reason: reset.reason }
  const stuck = reset.sidecars.find(s => s.kind === 'unresettable')
  if (stuck !== undefined)
    return { kind: 'cold_fork', reason: `sidecar_unresettable:${stuck.name}` }
  return { kind: 'reset', heapEpoch, port: reset }
}

/** A finished reset, or why the pod falls back to a cold fork. */
export type WarmPodResetOutcome =
  | { readonly kind: 'reset' }
  | { readonly kind: 'cold_fork'; readonly reason: string }

const errText = (error: unknown): string => (error instanceof Error ? error.message : String(error))

/**
 * Run a `reset` settle: every sidecar back to `S_0`; each DB's statement journal must still read `complete` after its
 * reset (a pod whose journal broke can no longer back a statement proof, so it goes cold).
 */
export async function resetWarmPod(
  port: Extract<WarmPodResetPort, { kind: 'bound' }>,
  signal: AbortSignal,
): Promise<WarmPodResetOutcome> {
  try {
    for (const sidecar of port.sidecars) {
      switch (sidecar.kind) {
        case 'cloned_db': {
          await sidecar.resetToTemplate(signal)
          const read = await readForkStatements(port.run, sidecar.journal, 0, signal)
          if (read.kind !== 'complete') return { kind: 'cold_fork', reason: `journal_${read.kind}` }
          break
        }
        case 'cloned_redis': {
          const answer = await port.run(REDIS_ADAPTER.resetArgv(sidecar.container), signal)
          if (!REDIS_ADAPTER.resetDone(answer))
            return { kind: 'cold_fork', reason: 'redis_reset_refused' }
          break
        }
        case 'unresettable':
          return { kind: 'cold_fork', reason: `sidecar_unresettable:${sidecar.name}` }
        default:
          return assertNever(sidecar, 'WarmPodSidecar')
      }
    }
  } catch (error) {
    // Never throws: the caller tears the pod down on any failure, an abort included.
    return { kind: 'cold_fork', reason: `reset_failed: ${errText(error)}` }
  }
  return { kind: 'reset' }
}
