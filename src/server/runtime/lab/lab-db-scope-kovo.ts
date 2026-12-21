/**
 * DJ-DBDIFF S2: lab DB discovery for both lab shapes (`layer: runtime`), closing the `LabDbScope` gap for targets the
 * `LabRunner` booted itself. Both scopes reuse the ONE container-to-connection path (`candidateConnections`:
 * `inspectContainerMeta` env / `serverConnection` for PostgreSQL / MySQL / MariaDB, `discoverSqliteFiles` for SQLite):
 *  - `kovo_lab`: every container stamped `dev.kovo.run=<runId>` (`LAB_LABELS.run`), the run's own booted lab;
 *  - `compose_project`: a warm-farm compose project (`labDbConnections`, its DSN-alias anchoring included);
 *  - `attach_origin`: a running target attached by its loopback origin, resolved to its compose project through the
 *    container publishing its port (`resolveAttachContainersByOrigin`, podman label parity as the target log reader).
 * Zero app / ORM / table names; every engine argv passes the lab sandbox rule (`ps --filter`, `inspect`, `exec`).
 * A discovery that cannot list its containers throws (the caller's binding refuses every capture naming it).
 */
import type { DbConnection, DbPlantExecutor } from './db-plant.ts'
import { inspectContainerMeta } from './lab-db-anchor.ts'
import {
  candidateConnections,
  labDbConnections,
  type LabContainerRuntime,
} from './lab-db-plant-startup.ts'
import { LAB_LABELS, SAFE_LABEL_VALUE } from './lab-proxy-spec.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'
import { resolveAttachContainersByOrigin } from './target-log-reader.ts'

/** Where the run's lab DBs live: its own `LabRunner`-booted containers, or an attached compose project. */
export type KovoLabDbScope =
  | { readonly kind: 'kovo_lab'; readonly runId: string }
  | {
      readonly kind: 'compose_project'
      readonly project: string
      readonly runtime: LabContainerRuntime
    }
  | { readonly kind: 'attach_origin'; readonly origin: string }

/** Every candidate DB connection of `scope` (each is verified later by catalog introspection). */
export async function discoverKovoLabDbConnections(
  exec: DbPlantExecutor,
  scope: KovoLabDbScope,
  signal: AbortSignal,
): Promise<readonly DbConnection[]> {
  switch (scope.kind) {
    case 'compose_project': {
      const found = await labDbConnections(exec, scope, signal)
      if (found.kind === 'skipped') throw new Error(`lab db discovery skipped: ${found.reason}`)
      return found.conns
    }
    case 'attach_origin': {
      const attached = await resolveAttachContainersByOrigin(exec, scope.origin, signal)
      if (attached.kind !== 'resolved')
        throw new Error(`lab db attach unresolved: ${attached.detail}`)
      if (attached.project === null)
        throw new Error('lab db attach: the target is no compose project')
      const project = {
        kind: 'compose_project',
        project: attached.project,
        runtime: 'podman',
      } as const
      return discoverKovoLabDbConnections(exec, project, signal)
    }
    case 'kovo_lab': {
      if (!SAFE_LABEL_VALUE.test(scope.runId)) throw new Error('lab db discovery: unsafe run id')
      const argv = ['ps', '-q', '--no-trunc', '--filter', `label=${LAB_LABELS.run}=${scope.runId}`]
      assertSandboxRuleArgv(argv, 'lab')
      const ids = (await exec.run(argv, signal))
        .split('\n')
        .map(id => id.trim())
        .filter(id => id.length > 0)
      // Every container is inspected and searched concurrently; connections keep the container order.
      const perContainer = await Promise.all(
        [...new Set(ids)].map(async (id): Promise<readonly DbConnection[]> => {
          const meta = await inspectContainerMeta(exec, id, signal)
          return meta === null ? [] : (await candidateConnections(meta, exec, signal)).conns
        }),
      )
      return perContainer.flat()
    }
    default: {
      const unreachable: never = scope
      throw new TypeError(`unknown lab db scope ${JSON.stringify(unreachable)}`)
    }
  }
}
