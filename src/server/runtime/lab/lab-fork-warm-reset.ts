/**
 * The warm-pod reset port of one launched fork (`layer: runtime`; built by
 * `lab-fork-coordinator.ts` on an executor that ends with the fork, read by `prove-explore-fork-warm.ts` through `resetWarmPod`): a round that drifted the fork's DB
 * can be put back to `S_0` under the running app instead of costing a cold fork.
 *
 *   - What a reset replays was staged offline while `S_0` froze and rode the clone's own data volume, so a healthy fork
 *     (a proof fork included) runs nothing for a reset it may never need.
 *   - An app that wrote its DB while it booted is not at `S_0` before its first round, so the replay leaves another digest
 *     than that round began with: the caller re-reads the digest after every reset and discards such a fork (cold).
 *   - An engine that cannot put a running server back is a typed `unresettable` sidecar, and a fork with no cloned
 *     server has an `unbound` port: both always go cold.
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { DbPlantExecutor } from './db-plant.ts'
import type {
  ClonedServerLive,
  ClonedServerS0,
  ClonedServerSpec,
  ForkIsolation,
} from './lab-fork-cloned-server.ts'
import type { ForkStatementSource } from './lab-fork-statement-journal.ts'
import type { WarmPodResetPort, WarmPodSidecar } from './lab-fork-warm-pod.ts'

/** How an engine puts a running clone back to its `S_0`, or why it cannot. */
export type ClonedServerWarmReset<L extends ClonedServerLive, X extends object> =
  | {
      readonly kind: 's0_replay'
      /** Replays the `S_0` staged in the clone's data volume (rejects on any failure, leaving the clone unusable). */
      replay(input: {
        readonly exec: DbPlantExecutor
        readonly spec: ClonedServerSpec<L, X>
        readonly container: string
        readonly signal: AbortSignal
      }): Promise<void>
      /** The clone's own statement journal, which must still read whole after a reset. */
      journalOf(spec: ClonedServerSpec<L, X>, container: string): ForkStatementSource
    }
  | { readonly kind: 'unsupported'; readonly reason: string }

/** Bind a healthy fork's reset port over its cloned servers. */
export function openForkWarmReset(
  exec: DbPlantExecutor,
  input: {
    /** The frozen servers `isolation.clones` serve, index-aligned. */
    readonly servers: readonly ClonedServerS0[]
    readonly isolation: Pick<ForkIsolation, 'clones'>
  },
): WarmPodResetPort {
  const sidecars = input.isolation.clones.map(({ container }, at): WarmPodSidecar => {
    const server = input.servers[at]
    if (server === undefined)
      return { kind: 'unresettable', name: container, reason: 'clone_without_frozen_server' }
    const { spec, adapter } = server
    const { warmReset } = adapter
    switch (warmReset.kind) {
      case 'unsupported':
        return { kind: 'unresettable', name: adapter.engine, reason: warmReset.reason }
      case 's0_replay':
        return {
          kind: 'cloned_db',
          resetToTemplate: signal => warmReset.replay({ exec, spec, container, signal }),
          journal: warmReset.journalOf(spec, container),
        }
      default:
        return assertNever(warmReset)
    }
  })
  return sidecars.length === 0
    ? { kind: 'unbound', reason: 'fork_without_cloned_server' }
    : { kind: 'bound', run: (argv, signal) => exec.run(argv, signal), sidecars }
}
