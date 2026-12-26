/**
 * The warm-pod reset port of one launched fork (`layer: runtime`; built by
 * `lab-fork-coordinator.ts` on an executor that ends with the fork, read by `prove-explore-fork-warm.ts` through `resetWarmPod`): a round that drifted the fork's DB
 * can be put back to `S_0` under the running app instead of costing a cold fork.
 *
 *   - What a reset replays was staged offline while `S_0` froze and rode the clone's own data volume, so a healthy fork
 *     (a proof fork included) runs nothing for a reset it may never need.
 *   - An app that wrote its DB while it booted is not at `S_0` before its first round, so the replay leaves another digest
 *     than that round began with: the caller re-reads the digest after every reset and discards such a fork (cold).
 *   - A SQLite fork's file is one `embedded_sqlite` store, put back in place from its own `S_0` copy
 *     (`lab-fork-sqlite-reset.ts`). A clone without its frozen server is a typed `unresettable` store: it goes cold.
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { DbPlantExecutor } from './db-plant.ts'
import type {
  ClonedServerLive,
  ClonedServerS0,
  ClonedServerSpec,
  ForkIsolation,
} from './lab-fork-cloned-server.ts'
import type { SqliteForkStore } from './lab-fork-sqlite-reset.ts'
import { replaySqliteS0 } from './lab-fork-sqlite-reset.ts'
import type { WarmPodJournalPolicy, WarmPodResetPort, WarmPodSidecar } from './lab-fork-warm-pod.ts'

/** How an engine puts a running clone back to its `S_0`. */
export interface ClonedServerWarmReset<L extends ClonedServerLive, X extends object> {
  /** Replays the `S_0` staged in the clone's data volume (rejects on any failure, leaving the clone unusable). */
  replay(input: {
    readonly exec: DbPlantExecutor
    readonly spec: ClonedServerSpec<L, X>
    readonly container: string
    readonly signal: AbortSignal
  }): Promise<void>
  /** Whether the clone's own statement journal must still read whole after a reset. */
  journalOf(spec: ClonedServerSpec<L, X>, container: string): WarmPodJournalPolicy
}

/** What a healthy fork's databases are: whole cloned servers, or its own SQLite file. */
export type ForkResetStores =
  | {
      readonly kind: 'cloned_servers'
      /** The frozen servers `isolation.clones` serve, index-aligned. */
      readonly servers: readonly ClonedServerS0[]
      readonly isolation: Pick<ForkIsolation, 'clones'>
    }
  | { readonly kind: 'sqlite'; readonly store: SqliteForkStore }

/** Bind a healthy fork's reset port over its databases. */
export function openForkWarmReset(
  exec: DbPlantExecutor,
  stores: ForkResetStores,
): WarmPodResetPort {
  return {
    kind: 'bound',
    run: (argv, signal) => exec.run(argv, signal),
    sidecars: sidecarsOf(exec, stores),
  }
}

function sidecarsOf(exec: DbPlantExecutor, stores: ForkResetStores): readonly WarmPodSidecar[] {
  switch (stores.kind) {
    case 'cloned_servers':
      return stores.isolation.clones.map(({ container }, at): WarmPodSidecar => {
        const server = stores.servers[at]
        if (server === undefined)
          return { kind: 'unresettable', name: container, reason: 'clone_without_frozen_server' }
        const { spec, adapter } = server
        const { warmReset, engine } = adapter
        return {
          kind: 'cloned_db',
          engine,
          resetToTemplate: signal => warmReset.replay({ exec, spec, container, signal }),
          journal: warmReset.journalOf(spec, container),
        }
      })
    case 'sqlite':
      return [
        {
          kind: 'embedded_sqlite',
          engine: 'sqlite',
          resetToTemplate: signal => replaySqliteS0(exec, stores.store, signal),
        },
      ]
    default:
      return assertNever(stores, 'ForkResetStores')
  }
}
