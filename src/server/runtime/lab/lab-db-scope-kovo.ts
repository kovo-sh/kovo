/**
 * DJ-DBDIFF S2: lab DB discovery for both lab shapes (`layer: runtime`), closing the `LabDbScope` gap for targets the
 * `LabRunner` booted itself. Both scopes reuse the ONE container-to-connection path (`candidateConnections`:
 * `inspectContainerMeta` env / `serverConnection` for PostgreSQL / MySQL / MariaDB, `findSqlite` for SQLite):
 *  - `kovo_lab`: the run's own booted services: every container stamped `dev.kovo.run=<labRunId>` (`LAB_LABELS.run`) that
 *    names a `dev.kovo.service` and no `dev.kovo.role`. Kovo stamps a role on all it adds beside them: a fork and its
 *    cloned DB servers (copies, never the live data), relays, sensors and SQLite helpers;
 *  - `compose_project`: a warm-farm compose project (`labDbConnections`, its DSN-alias anchoring included);
 *  - `attach_origin`: a running target attached by its loopback origin, resolved to its compose project through the
 *    container publishing its port (`resolveAttachContainersByOrigin`, podman label parity as the target log reader).
 * Zero app / ORM / table names; every engine argv passes the lab sandbox rule (`ps --filter`, `inspect`, `exec`).
 * A discovery that cannot list its containers throws (the caller's binding refuses every capture naming it). Every
 * typed discovery gap (a refused `_FILE` secret, an unreachable or unresolved SQLite path, an engine-less DSN anchor) is
 * returned beside the connections, never dropped: a caller that must see every live DB (a fork) refuses on any gap.
 */
import type { LabRunId } from '../../../shared/brands.ts'
import { textOf } from '../../core/ids/lab-ids.ts'
import type { DbConnection, DbPlantExecutor } from './db-plant.ts'
import { dbUnreachable, inspectContainerMeta } from './lab-db-anchor.ts'
import type { LabDbGap } from './lab-db-anchor.ts'
import {
  candidateConnections,
  labDbConnections,
  type LabContainerRuntime,
} from './lab-db-plant-startup.ts'
import { LAB_LABELS } from './lab-labels.ts'
import { LAB_BOOT_TMPFS_TARGET } from './lab-proxy-container-args.ts'
import { SAFE_LABEL_VALUE } from './lab-proxy-spec.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'
import { resolveAttachContainersByOrigin } from './target-log-reader.ts'

/**
 * Where the run's lab DBs live: the containers of a lab that Kovo booted, or an attached compose project. The id is what
 * the SQLite helpers are labelled with, so the forks know them for their own: for a booted lab that lab's id, which its own
 * containers carry too; for an attached stack the scan's.
 */
export type KovoLabDbScope =
  | { readonly kind: 'kovo_lab'; readonly labRunId: LabRunId }
  | {
      readonly kind: 'compose_project'
      readonly runId: string
      readonly project: string
      readonly runtime: LabContainerRuntime
    }
  | { readonly kind: 'attach_origin'; readonly runId: string; readonly origin: string }

/** Every candidate DB connection of `scope`, and every typed gap that leaves a candidate DB undiscovered. */
export interface KovoLabDbDiscovery {
  readonly conns: readonly DbConnection[]
  readonly gaps: readonly LabDbGap[]
}

/**
 * Every candidate DB connection of `scope` (each is verified later by catalog introspection), with its gaps.
 * `excludeContainerIds`: an attached stack's host-attested bridge sidecars, never anchored by a DSN alias. Required, so
 * no caller drops them silently (an anchored sidecar is a gap that refuses every whole-lab read); a `kovo_lab` scope
 * anchors by no alias, so it has none.
 */
export async function discoverKovoLabDbConnections(
  exec: DbPlantExecutor,
  scope: KovoLabDbScope,
  signal: AbortSignal,
  excludeContainerIds: ReadonlySet<string>,
): Promise<KovoLabDbDiscovery> {
  const runId = scope.kind === 'kovo_lab' ? textOf(scope.labRunId) : scope.runId // as labelled
  if (!SAFE_LABEL_VALUE.test(runId)) throw new Error('lab db discovery: unsafe run id')
  switch (scope.kind) {
    case 'compose_project': {
      const found = await labDbConnections(exec, scope, signal, excludeContainerIds, runId)
      if (found.kind === 'skipped') throw new Error(`lab db discovery skipped: ${found.reason}`)
      return { conns: found.conns, gaps: found.gaps }
    }
    case 'attach_origin': {
      const attached = await resolveAttachContainersByOrigin(exec, scope.origin, signal)
      if (attached.kind !== 'resolved')
        throw new Error(`lab db attach unresolved: ${attached.detail}`)
      if (attached.project === null)
        throw new Error('lab db attach: the target is no compose project')
      const project = {
        kind: 'compose_project',
        runId,
        project: attached.project,
        runtime: 'podman',
      } as const
      return discoverKovoLabDbConnections(exec, project, signal, excludeContainerIds)
    }
    case 'kovo_lab': {
      // The listing names both labels: a fork or a helper may be gone before an `inspect` could tell them.
      const row = `{{.ID}} {{.Label "${LAB_LABELS.service}"}} {{.Label "${LAB_LABELS.role}"}}`
      const ofRun = `label=${LAB_LABELS.run}=${runId}`
      const argv = ['ps', '--no-trunc', '--filter', ofRun, '--format', row]
      assertSandboxRuleArgv(argv, 'lab')
      const ids = (await exec.run(argv, signal))
        .split('\n')
        .map(line => line.trim().split(' '))
        .flatMap(([id, service, role]) => (id && service && !role ? [id] : []))
      // Every container is inspected and searched concurrently; connections keep the container order.
      const perContainer = await Promise.all(
        [...new Set(ids)].map(async (id): Promise<KovoLabDbDiscovery> => {
          const read = await inspectContainerMeta(exec, id, signal)
          return read.kind === 'inspected'
            ? candidateConnections(read.meta, exec, signal, runId, [LAB_BOOT_TMPFS_TARGET])
            : { conns: [], gaps: [dbUnreachable(read.detail)] }
        }),
      )
      return {
        conns: perContainer.flatMap(found => found.conns),
        gaps: perContainer.flatMap(found => found.gaps),
      }
    }
    default: {
      const unreachable: never = scope
      throw new TypeError(`unknown lab db scope ${JSON.stringify(unreachable)}`)
    }
  }
}
