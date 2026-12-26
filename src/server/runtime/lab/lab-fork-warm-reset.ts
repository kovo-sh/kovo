/**
 * The warm-pod reset port of one launched fork (`layer: runtime`; built by
 * `lab-fork-coordinator.ts` on an executor that ends with the fork, read by `prove-explore-fork-warm.ts` through `resetWarmPod`): a round that drifted the fork's DB
 * can be put back to its reset point under the running app instead of costing a cold fork.
 *
 *   - Every database goes back, in place, to the baseline taken of it once the app was healthy ({@link postBootReset}), so
 *     what the app wrote while booting is part of its reset point. Only a fork a later round can get takes one: a proof
 *     fork runs nothing for a reset it never needs.
 *   - A baseline lives beside the fork's own data (a cloned server's in its clone's data volume, a SQLite file's beside
 *     the file), never on the run's shared `S_0`, so it goes with the fork.
 *   - The caller re-reads the digest after every reset, so what a replay cannot undo discards the fork (cold). A clone
 *     without its frozen server is a typed `unresettable` store: it goes cold.
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { DbPlantExecutor } from './db-plant.ts'
import { sqliteClientArgv } from './db-plant-sqlite-client.ts'
import { describeSqliteClientResolution, resolveSqliteClient } from './lab-db-discovery.ts'
import type {
  ClonedServerLive,
  ClonedServerS0,
  ClonedServerSpec,
  ForkIsolation,
} from './lab-fork-cloned-server.ts'
import type { SqliteForkStore } from './lab-fork-sqlite-reset.ts'
import { replaySqliteS0 } from './lab-fork-sqlite-reset.ts'
import type {
  WarmPodDbReset,
  WarmPodJournalPolicy,
  WarmPodResetPort,
  WarmPodSidecar,
} from './lab-fork-warm-pod.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'

/** The running clone `container` of the server `spec` attests. */
export interface ClonedServerResetInput<L extends ClonedServerLive, X extends object> {
  readonly exec: DbPlantExecutor
  readonly spec: ClonedServerSpec<L, X>
  readonly container: string
  readonly signal: AbortSignal
}

/** How an engine puts a running clone back to the state its healthy app left it in. */
export interface ClonedServerWarmReset<L extends ClonedServerLive, X extends object> {
  /** Dumps the running clone's databases into its own data volume (rejects on any failure, and over an earlier one). */
  captureBaseline(input: ClonedServerResetInput<L, X>): Promise<void>
  /** Replays that dump (rejects on any failure, leaving the clone unusable, and when there is none). */
  replayBaseline(input: ClonedServerResetInput<L, X>): Promise<void>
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
          restore: postBootReset(engine, {
            capture: signal => warmReset.captureBaseline({ exec, spec, container, signal }),
            replay: signal => warmReset.replayBaseline({ exec, spec, container, signal }),
          }),
          journal: warmReset.journalOf(spec, container),
        }
      })
    case 'sqlite':
      return [
        {
          kind: 'embedded_sqlite',
          engine: 'sqlite',
          restore: sqlitePostBootReset(exec, stores.store),
        },
      ]
    default:
      return assertNever(stores, 'ForkResetStores')
  }
}

/** The post-boot reset of one store: one capture in its life, and one that failed, or none, refuses every reset. */
function postBootReset(
  engine: Exclude<WarmPodSidecar, { kind: 'cloned_mounts' | 'unresettable' }>['engine'],
  steps: {
    readonly capture: (signal: AbortSignal) => Promise<void>
    readonly replay: (signal: AbortSignal) => Promise<void>
  },
): WarmPodDbReset {
  let baseline: 'none' | 'not_whole' | 'taken' = 'none'
  return {
    kind: 'post_boot',
    takeBaseline: async signal => {
      if (baseline !== 'none')
        throw new Error(`${engine} reset: the post-boot baseline was already taken (${baseline})`)
      baseline = 'not_whole'
      await steps.capture(signal)
      baseline = 'taken'
    },
    resetToBaseline: async signal => {
      if (baseline !== 'taken')
        throw new Error(`${engine} reset: no post-boot baseline was taken (${baseline})`)
      await steps.replay(signal)
    },
  }
}

/** The post-boot reset of one fork's SQLite file: its baseline is a page-exact online backup beside the file. */
function sqlitePostBootReset(exec: DbPlantExecutor, store: SqliteForkStore): WarmPodDbReset {
  const { capture, restore } = baselineCopies(store)
  return postBootReset('sqlite', {
    capture: async signal => {
      if (store.kind === 'in_container') await createEmptyCopy(exec, store.conn, signal)
      await replaySqliteS0(exec, capture, signal)
    },
    replay: signal => replaySqliteS0(exec, restore, signal),
  })
}

/** The two online backups of a baseline: the live file onto its copy, and that copy back over the live file. */
function baselineCopies(store: SqliteForkStore): {
  readonly capture: SqliteForkStore
  readonly restore: SqliteForkStore
} {
  switch (store.kind) {
    case 'host_staged': {
      const { hostFile } = store
      const copy = `${hostFile}${BASELINE_SUFFIX}`
      return {
        capture: { ...store, hostFile: copy, s0File: hostFile, journals: 'beside_file' },
        restore: { ...store, s0File: copy },
      }
    }
    case 'in_container': {
      const { conn } = store
      const copy = `${conn.file}${BASELINE_SUFFIX}`
      return {
        capture: { ...store, conn: { ...conn, file: copy }, s0File: conn.file },
        restore: { ...store, s0File: copy },
      }
    }
    default:
      return assertNever(store, 'SqliteForkStore')
  }
}

const BASELINE_SUFFIX = '.kovo-post-boot'

/** An empty database at the baseline's path: a container client's backup writes only over a file that exists. */
async function createEmptyCopy(
  exec: DbPlantExecutor,
  conn: Extract<SqliteForkStore, { kind: 'in_container' }>['conn'],
  signal: AbortSignal,
): Promise<void> {
  const resolution = await resolveSqliteClient(conn, exec, signal)
  if (resolution.kind === 'no_sqlite_client')
    throw new Error(`sqlite reset: ${describeSqliteClientResolution(resolution)}`)
  const copy = `${conn.file}${BASELINE_SUFFIX}`.replaceAll("'", "''")
  const sql = `ATTACH ':memory:' AS kovo_empty; VACUUM kovo_empty INTO '${copy}'`
  const argv = sqliteClientArgv(conn, resolution.client, sql, 'write')
  assertSandboxRuleArgv(argv, 'lab')
  await exec.run(argv, signal)
}
