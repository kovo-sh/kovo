/**
 * The warm-pod reset port of one launched fork (`layer: runtime`; built by `lab-fork-router.ts` and
 * `lab-attach-fork.ts`, read by `prove-explore-fork-warm.ts` through `resetWarmPod`). Once a fork is healthy, each of
 * its cloned servers saves a checkpoint of its OWN user databases in its own data volume (removed with the fork), so
 * a round that drifted the fork's DB can be put back under the running app instead of costing a cold fork.
 *
 *   - The save runs beside the hand-over, never on the checkout path. A checkpoint that caught a round's write, or an
 *     app that wrote between the save and the round, restores a state whose digest is not the pre-round one: the caller
 *     re-reads the digest after every reset and discards such a fork, so a checkpoint is never trusted on its own.
 *   - An engine that cannot put a running server back is a typed `unresettable` sidecar, and a fork with no cloned
 *     server has an `unbound` port: both always go cold.
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { DbConnection, DbPlantExecutor } from './db-plant.ts'
import { isClonedServerEngine } from './lab-fork-cloned-server.ts'
import type {
  ClonedServerLive,
  ClonedServerS0,
  ClonedServerSpec,
  ForkIsolation,
} from './lab-fork-cloned-server.ts'
import type { ForkStatementSource } from './lab-fork-statement-journal.ts'
import type { WarmPodResetPort, WarmPodSidecar } from './lab-fork-warm-pod.ts'
import { untilAborted } from './until-aborted.ts'

/** A saved checkpoint of one running clone. */
export interface ClonedServerCheckpoint {
  /** Puts every saved database back as it was saved (rejects on any failure, leaving the clone unusable). */
  readonly restore: (signal: AbortSignal) => Promise<void>
}

/** How an engine puts a running clone back to a checkpoint, or why it cannot. */
export type ClonedServerWarmReset<L extends ClonedServerLive, X extends object> =
  | {
      readonly kind: 'checkpoint'
      /** Save the user databases `members` reach on the clone (its siblings included) in its own data volume. */
      save(input: {
        readonly exec: DbPlantExecutor
        readonly spec: ClonedServerSpec<L, X>
        readonly container: string
        readonly members: readonly ClonedServerLive[]
        readonly signal: AbortSignal
      }): Promise<ClonedServerCheckpoint>
      /** The clone's own statement journal, which must still read whole after a reset. */
      journalOf(spec: ClonedServerSpec<L, X>, container: string): ForkStatementSource
    }
  | { readonly kind: 'unsupported'; readonly reason: string }

/** One fork's reset port, and the end of the saves it still runs. */
export interface ForkWarmReset {
  readonly port: WarmPodResetPort
  /** Abort and await every save in flight (never rejects): the fork's teardown runs after it. */
  readonly stop: () => Promise<void>
}

/** Start saving a healthy fork's checkpoints and bind its reset port over them. */
export function openForkWarmReset(
  exec: DbPlantExecutor,
  input: {
    /** The frozen servers `isolation.clones` serve, index-aligned. */
    readonly servers: readonly ClonedServerS0[]
    readonly isolation: Pick<ForkIsolation, 'clones'>
    /** The fork's own DB connections. */
    readonly connections: readonly DbConnection[]
  },
): ForkWarmReset {
  const lifetime = new AbortController()
  const saves: Promise<unknown>[] = []
  const sidecars = input.isolation.clones.map(({ container }, at): WarmPodSidecar => {
    const server = input.servers[at]
    if (server === undefined)
      return { kind: 'unresettable', name: container, reason: 'clone_without_frozen_server' }
    const { spec, adapter } = server
    const { warmReset } = adapter
    switch (warmReset.kind) {
      case 'unsupported':
        return { kind: 'unresettable', name: adapter.engine, reason: warmReset.reason }
      case 'checkpoint': {
        const members = input.connections
          .filter(isClonedServerEngine)
          .filter(conn => conn.container === container)
        const { signal } = lifetime
        const saved = warmReset.save({ exec, spec, container, members, signal })
        // A failed save surfaces as the reason of the reset that needed it (`resetWarmPod`: `reset_failed`).
        saves.push(saved.catch(() => undefined))
        return {
          kind: 'cloned_db',
          resetToTemplate: async s => (await untilAborted(saved, s)).restore(s),
          journal: warmReset.journalOf(spec, container),
        }
      }
      default:
        return assertNever(warmReset)
    }
  })
  return {
    port:
      sidecars.length === 0
        ? { kind: 'unbound', reason: 'fork_without_cloned_server' }
        : { kind: 'bound', run: (argv, signal) => exec.run(argv, signal), sidecars },
    stop: async () => {
      lifetime.abort(new Error('lab fork torn down'))
      await Promise.all(saves)
    },
  }
}
