/**
 * Whether a lab's live target containers hold a SQLite database (`layer: runtime`), by the one lab DB discovery
 * (`findSqlite`): a runtime may link SQLite in and never use it, so an attached prepare uprobe alone does not say so. The
 * sensor collector (`lab-ebpf-sensor-collector.ts`) asks before the target prepared its first witnessed statement.
 *
 * `present` needs a file that discovery read. A container or place it could not read, or a file a setting names that is
 * not there yet, is `unsettled`, never `none`: the caller asks again.
 */
import { runtimeConfigEnv } from '../../core/config/index.ts'
import { listSqliteFiles } from './container-engine-runner.ts'
import type { DbPlantExecutor } from './db-plant.ts'
import { inspectContainerMeta } from './lab-db-anchor.ts'
import { findSqlite } from './lab-db-discovery.ts'
import { LAB_BOOT_TMPFS_TARGET } from './lab-proxy-container-args.ts'
import type { DockerRunner } from './lab-proxy-spec.ts'

export type LabSqliteDbPresence =
  | { readonly kind: 'present' }
  | { readonly kind: 'none' }
  | { readonly kind: 'unsettled'; readonly detail: string }

/** Reads the live target containers; a rejection is a reading that failed. */
export type LabSqliteDbPresenceRead = (signal: AbortSignal) => Promise<LabSqliteDbPresence>

/** The live reading over `containers`. */
export function labSqliteDbPresenceOf(
  docker: DockerRunner,
  containers: readonly string[],
): LabSqliteDbPresenceRead {
  const exec: DbPlantExecutor = {
    run: (argv, signal) => docker([...argv], signal, 'lab'),
    listSqliteFiles: (query, signal) => listSqliteFiles(query, signal, runtimeConfigEnv()),
    readSession: { kind: 'startup_one_shot' },
  }
  return async signal => {
    const open: string[] = []
    const found = await Promise.all(
      containers.map(async (container): Promise<boolean> => {
        const read = await inspectContainerMeta(exec, container, signal)
        if (read.kind === 'unreadable') {
          open.push(read.detail)
          return false
        }
        const sqlite = await findSqlite(read.meta, exec, signal, [LAB_BOOT_TMPFS_TARGET])
        open.push(...sqlite.unread, ...sqlite.awaited)
        return sqlite.files.length > 0
      }),
    )
    if (found.includes(true)) return { kind: 'present' }
    return open.length > 0 ? { kind: 'unsettled', detail: open.join('; ') } : { kind: 'none' }
  }
}
