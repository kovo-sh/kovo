/**
 * Persistent Warm Fork Pod core (`layer: runtime`; Seam Edge `E10` producer, read by `prove-explore-fork-warm.ts`).
 * A pod is one fork's bridge, cloned database(s) holding the immutable `S_0` template, sinkhole and relay, with ONE app
 * container on top. The pod decides what becomes of it once an explore round drained:
 *
 *   - Proof rounds (the confirmation kernel judges them) never reach this module: a proof installs only a
 *     {@link CleanS0Heap} fork (`heapEpoch: 0`), which a pod that served a round can never be again. A host-external
 *     sensor cannot attest an app's in-memory caches (an RBAC / LRU cache keeps serving a grant the DB no longer holds),
 *     so a DB-only reset is never enough for a proof.
 *   - Explore rounds (never confirming) reuse a warm app container: zero attested writes -> `reuse`; otherwise a DB
 *     reset back to its reset point ({@link WarmPodDbReset}) -> `reset`. The fork's clones of its primary's mounts are read against their own snapshot after
 *     EVERY round (a `GET` writes a file too) and put back where they differ. Either way the app's heap has
 *     served traffic (`db_reset_dirty_heap`), and so has its own rootfs, tmpfs and image volumes: nothing such a round
 *     observes can promote a lead on its own.
 *   - Fail closed to a full cold fork: any shared writable mount, or a clone no reset covers
 *     ({@link ForkWriteSurface}; whatever method the round sent), an unbound reset port, any un-resettable sidecar,
 *     a reset answering anything but success, or an attested statement journal that no longer reads `complete`.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { defineContract, invariant, maskedFact, tokenFact } from '../../core/contracts/index.ts'
import { readForkStatements } from './lab-fork-statement-journal.ts'
import type { ForkStatementSource } from './lab-fork-statement-journal.ts'

/** A fork no round has dialed since its app container booted from `S_0`: the only heap a proof round may run on. */
export interface CleanS0Heap {
  readonly kind: 'clean_s0_heap'
  readonly heapEpoch: 0
}

/** What a round's observations rest on: a zero-traffic app heap, or `S_0` data under a heap that served traffic. */
export type PodHeapIsolation =
  | CleanS0Heap
  | {
      readonly kind: 'db_reset_dirty_heap'
      /** Rounds whose traffic reached this pod's app container since it booted. */
      readonly heapEpoch: number
    }

export const CLEAN_S0_HEAP: CleanS0Heap = Object.freeze({ kind: 'clean_s0_heap', heapEpoch: 0 })

/**
 * Where a fork's app container can write, read from the engine's own account of the launched container
 * (`lab-fork-write-surface.ts`). No sensor reads a mount in `writableMounts` and no reset restores it, so any ends reuse.
 */
export interface ForkWriteSurface {
  readonly rootfs: 'read_only' | 'writable'
  /** In-container target of every writable volume / bind the host does not answer for (`ForkMountOwner`). */
  readonly writableMounts: readonly string[]
  /** In-container target of every writable clone this fork alone holds: it ends reuse unless a `cloned_mounts` reset covers it. */
  readonly clonedMounts: readonly string[]
}

type Run = (argv: string[], signal: AbortSignal) => Promise<string>

/** Whether a reset must leave the server's own statement journal whole. */
export type WarmPodJournalPolicy =
  /** The DB's digest alone judges the reset: an explore round's statements never feed the kernel. */
  | { readonly kind: 'explore_digest_only' }
  | { readonly kind: 'journal_attested'; readonly journal: ForkStatementSource }

/** The state a database store goes back to. Whichever it is, the caller re-reads the DB's digest after every reset. */
export type WarmPodDbReset =
  | {
      /** The frozen `S_0`: an app that wrote its DB while booting never reads back equal, so its fork goes cold. */
      readonly kind: 'frozen_s0'
      /** Restores the store from its `S_0` template (rejects on any failure). */
      readonly resetToTemplate: (signal: AbortSignal) => Promise<void>
    }
  | {
      /** The DB as the healthy app left it before its first round, its own boot-time writes included. */
      readonly kind: 'post_boot'
      /** Copies the DB as it stands, once, before the fork's first round (rejects on any failure). */
      readonly takeBaseline: (signal: AbortSignal) => Promise<void>
      /** Puts that copy back in place (rejects on any failure, and when no baseline was taken whole). */
      readonly resetToBaseline: (signal: AbortSignal) => Promise<void>
    }

/** One database store of a pod, as its reset sees it. */
export type WarmPodSidecar =
  | {
      readonly kind: 'cloned_db'
      readonly engine: 'postgres' | 'mysql' | 'mariadb'
      readonly restore: WarmPodDbReset
      readonly journal: WarmPodJournalPolicy
    }
  | {
      readonly kind: 'embedded_sqlite'
      readonly engine: 'sqlite'
      /** In place, under the app's open handles (a busy file rejects). */
      readonly restore: WarmPodDbReset
    }
  | {
      /** The fork's own writable clones of its primary's mounts, at `targets`. */
      readonly kind: 'cloned_mounts'
      readonly targets: readonly string[]
      /** Copies them as they stand, once, before the fork's first round. */
      readonly takeSnapshot: (signal: AbortSignal) => Promise<void>
      /** Reads them whole against the snapshot and puts back what differs (rejects unless they then equal it). */
      readonly resetToSnapshot: (signal: AbortSignal) => Promise<void>
    }
  | { readonly kind: 'unresettable'; readonly name: string; readonly reason: string }

/** How a pod comes back to its reset point without a new app container: bound by the lab, or why it cannot. */
export type WarmPodResetPort =
  | { readonly kind: 'bound'; readonly run: Run; readonly sidecars: readonly WarmPodSidecar[] }
  | { readonly kind: 'unbound'; readonly reason: string }

/** A pod as the round policy reads it. */
export interface WarmPodView {
  readonly heap: PodHeapIsolation
  readonly reset: WarmPodResetPort
  readonly writeSurface: ForkWriteSurface
}

/** What a drained round did to its pod. */
export type WarmPodRoundEffect =
  | { readonly kind: 'read_only' }
  | { readonly kind: 'dirty'; readonly reason: string }

type DirtyHeap = Exclude<PodHeapIsolation, CleanS0Heap>

/** What becomes of a drained round's pod. */
export type WarmPodSettle =
  | { readonly kind: 'reuse'; readonly heap: DirtyHeap }
  | {
      readonly kind: 'reset'
      readonly heap: DirtyHeap
      readonly port: Extract<WarmPodResetPort, { kind: 'bound' }>
    }
  | { readonly kind: 'cold_fork'; readonly reason: string }

/** A kept pod's app writes to no mount a reset may leave dirty; the target's mounts can break it, so it only records. */
const WRITABLE_MOUNTS = defineContract('runtime.lab_fork.warm_pod_writable_mounts', 'diagnostic')

/** The pod's resets of its cloned mounts (none for an unbound port). */
export const clonedMountResets = (reset: WarmPodResetPort) =>
  reset.kind === 'bound' ? reset.sidecars.filter(s => s.kind === 'cloned_mounts') : []

/**
 * Take the post-boot baseline of every database that resets to one: once, on a healthy fork no round has dialed yet, and
 * before the digest its resets are compared with is read (a write between the two makes every reset read back unequal).
 * Rejects on the first failure; that store then refuses every reset, so a dirty round's pod goes cold.
 */
export async function takeDbBaselines(reset: WarmPodResetPort, signal: AbortSignal): Promise<void> {
  if (reset.kind === 'unbound') return
  for (const sidecar of reset.sidecars) {
    switch (sidecar.kind) {
      case 'cloned_db':
      case 'embedded_sqlite':
        if (sidecar.restore.kind === 'post_boot') await sidecar.restore.takeBaseline(signal)
        break
      case 'cloned_mounts': // snapshotted on their own, after the databases
      case 'unresettable':
        break
      default:
        return assertNever(sidecar, 'WarmPodSidecar')
    }
  }
}

function restoreDb(restore: WarmPodDbReset, signal: AbortSignal): Promise<void> {
  switch (restore.kind) {
    case 'frozen_s0':
      return restore.resetToTemplate(signal)
    case 'post_boot':
      return restore.resetToBaseline(signal)
    default:
      return assertNever(restore, 'WarmPodDbReset')
  }
}

type PodMounts = Pick<WarmPodView, 'reset' | 'writeSurface'>

/** The mounts that can carry what the app wrote into a later round unseen. */
function unattestedMounts({ reset, writeSurface }: PodMounts): readonly string[] {
  const covered = new Set(clonedMountResets(reset).flatMap(s => s.targets))
  const { writableMounts, clonedMounts } = writeSurface
  return [...writableMounts, ...clonedMounts.filter(target => !covered.has(target))].sort()
}

/** Whether no mount can carry what the app wrote into a later round unseen. */
export const mountsAttestable = (pod: PodMounts): boolean => unattestedMounts(pod).length === 0

/**
 * A drained explore round's pod: kept warm (`reuse`: zero writes), reset under its warm heap (`reset`: every
 * sidecar resettable; after a round that left the DB alone, the cloned mounts only, as no DB read speaks for them), or
 * torn down (`cold_fork`).
 */
export function resetOrReuseWarmPod(pod: WarmPodView, effect: WarmPodRoundEffect): WarmPodSettle {
  const heap: DirtyHeap = { kind: 'db_reset_dirty_heap', heapEpoch: pod.heap.heapEpoch + 1 }
  const { rootfs } = pod.writeSurface
  const unattested = unattestedMounts(pod)
  const targets = unattested.join(',')
  const isolated = invariant(WRITABLE_MOUNTS, unattested.length === 0, {
    mounts: unattested.length,
    targets: maskedFact(targets),
    rootfs: tokenFact(['read_only', 'writable'], rootfs),
    effect: tokenFact(['read_only', 'dirty'], effect.kind),
    heap_epoch: pod.heap.heapEpoch,
  })
  if (!isolated) return { kind: 'cold_fork', reason: `writable_mounts:${targets}` }
  const { reset } = pod
  if (effect.kind === 'read_only') {
    const sidecars = clonedMountResets(reset)
    if (reset.kind === 'unbound' || sidecars.length === 0) return { kind: 'reuse', heap }
    return { kind: 'reset', heap, port: { ...reset, sidecars } }
  }
  if (reset.kind === 'unbound') return { kind: 'cold_fork', reason: reset.reason }
  const stuck = reset.sidecars.find(s => s.kind === 'unresettable')
  if (stuck !== undefined)
    return { kind: 'cold_fork', reason: `sidecar_unresettable:${stuck.name}:${stuck.reason}` }
  return { kind: 'reset', heap, port: reset }
}

/** A finished reset, or why the pod falls back to a cold fork. */
export type WarmPodResetOutcome =
  | { readonly kind: 'reset' }
  | { readonly kind: 'cold_fork'; readonly reason: string }

const errText = (error: unknown): string => (error instanceof Error ? error.message : String(error))

/**
 * Run a `reset` settle: every store back to its reset point; a statement journal the store attests must still read `complete` after
 * its reset (a pod whose journal broke goes cold).
 */
export async function resetWarmPod(
  port: Extract<WarmPodResetPort, { kind: 'bound' }>,
  signal: AbortSignal,
): Promise<WarmPodResetOutcome> {
  try {
    for (const sidecar of port.sidecars) {
      switch (sidecar.kind) {
        case 'cloned_db': {
          await restoreDb(sidecar.restore, signal)
          const { journal: policy } = sidecar
          if (policy.kind === 'explore_digest_only') break
          const read = await readForkStatements(port.run, policy.journal, 0, signal)
          if (read.kind !== 'complete') return { kind: 'cold_fork', reason: `journal_${read.kind}` }
          break
        }
        case 'embedded_sqlite':
          await restoreDb(sidecar.restore, signal)
          break
        case 'cloned_mounts':
          await sidecar.resetToSnapshot(signal)
          break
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
