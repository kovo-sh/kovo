/**
 * The in-place reset of one fork's own SQLite file (`layer: runtime`, a store of `lab-fork-warm-reset.ts`): SQLite's
 * online backup API writes the fork's `S_0` copy over the live file under SQLite's own locks, so the app's open handles
 * keep their inode (and their WAL) and read `S_0` from their next statement on.
 *
 *   - `host_staged`: the fork mounts a file or dir of the host's, so the host runs the backup itself: no `exec`, and an
 *     image that ships no client resets alike. A file mounted alone keeps its `-wal` in the container's rootfs, where the
 *     host cannot see it: such a database in WAL mode is refused.
 *   - `in_container`: the file is on the fork's own volume, its `S_0` copy beside it; the backup runs through the
 *     container's `sqlite3` or `python3` (`sqliteBackupArgv`).
 *     Residual Heuristic (Debt): any other client rung is refused; one host-side volume primitive would replace both.
 *
 * A file another connection holds (`SQLITE_BUSY`) refuses the reset after {@link SQLITE_RESET_BUSY_MS}. Nothing here is
 * taken at its word: the caller re-reads the DB's digest, so an `S_0` copy the app wrote to never passes for `S_0`.
 */
import { open } from 'node:fs/promises'
import { setTimeout as sleep } from 'node:timers/promises'
import { backup, DatabaseSync } from 'node:sqlite'
import { assertNever } from '../../../shared/run-status.ts'
import type { DbConnection, DbPlantExecutor } from './db-plant.ts'
import { sqliteBackupArgv, SQLITE_RESET_BUSY_MS } from './db-plant-sqlite-client.ts'
import { describeSqliteClientResolution, resolveSqliteClient } from './lab-db-discovery.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'
import { settledWithin, untilAborted } from './until-aborted.ts'

/** One fork's own SQLite file and the `S_0` copy it goes back to. */
export type SqliteForkStore =
  | {
      readonly kind: 'host_staged'
      readonly hostFile: string
      readonly s0File: string
      /** Where the app's `-wal` / `-shm` land: in the mounted dir, or (the file mounted alone) in its own rootfs. */
      readonly journals: 'beside_file' | 'container_rootfs'
    }
  | {
      readonly kind: 'in_container'
      readonly conn: Extract<DbConnection, { readonly engine: 'sqlite' }>
      /** In-container path of the `S_0` copy. */
      readonly s0File: string
    }

/** Puts the store's file back to its `S_0` copy; rejects on any failure, a busy file included. */
export async function replaySqliteS0(
  exec: DbPlantExecutor,
  store: SqliteForkStore,
  signal: AbortSignal,
): Promise<void> {
  signal.throwIfAborted()
  switch (store.kind) {
    case 'host_staged':
      return restoreHostFile(store, signal)
    case 'in_container': {
      const { conn, s0File } = store
      const resolution = await resolveSqliteClient(conn, exec, signal)
      if (resolution.kind === 'no_sqlite_client')
        throw new Error(`sqlite reset: ${describeSqliteClientResolution(resolution)}`)
      const backupBy = sqliteBackupArgv(conn, resolution.client, s0File)
      if (backupBy.kind === 'unsupported')
        throw new Error(`sqlite reset: client ${backupBy.rung} has no bounded online backup`)
      assertSandboxRuleArgv(backupBy.argv, 'lab')
      await exec.run(backupBy.argv, signal)
      return
    }
    default:
      return assertNever(store, 'SqliteForkStore')
  }
}

async function restoreHostFile(
  { hostFile, s0File, journals }: Extract<SqliteForkStore, { kind: 'host_staged' }>,
  signal: AbortSignal,
): Promise<void> {
  if (journals === 'container_rootfs' && (await isWalMode(hostFile)))
    throw new Error('sqlite reset: the WAL of a file mounted alone is out of the host’s reach')
  await untilWritable(hostFile, signal)
  const s0 = new DatabaseSync(s0File, { readOnly: true })
  // `backup` retries a busy destination without end and takes no signal. A lock taken since the check above ends the
  // wait, not the backup: the refused fork is torn down, which ends the lock's holder and so the backup.
  const work = backup(s0, hostFile, { rate: WHOLE_FILE_PAGES }).finally(() => s0.close())
  const waited = await untilAborted(settledWithin(work, SQLITE_RESET_BUSY_MS), signal)
  if (waited === 'expired') {
    work.catch(() => undefined)
    throw new Error('sqlite reset: SQLITE_BUSY: the backup never got its lock')
  }
  await work
}

/** Every page in one step: the destination is locked once and is never seen half restored. */
// kovo-cap: physical:SQLITE_MAX_PAGE_COUNT (the greatest page count one `sqlite3_backup_step` takes)
const WHOLE_FILE_PAGES = 0x7fffffff

/** The header's write format version (offset 18) is 2 for a WAL database. */
async function isWalMode(file: string): Promise<boolean> {
  const handle = await open(file, 'r')
  try {
    const { buffer, bytesRead } = await handle.read(Buffer.alloc(1), 0, 1, 18)
    if (bytesRead !== 1) throw new Error('sqlite reset: the fork file has no SQLite header')
    return buffer[0] === 2
  } finally {
    await handle.close()
  }
}

/** Resolves once no other connection holds `file`; the wait is off the event loop, unlike SQLite's own busy timeout. */
async function untilWritable(file: string, signal: AbortSignal): Promise<void> {
  const deadline = performance.now() + SQLITE_RESET_BUSY_MS
  for (;;) {
    const busy = lockFailure(file)
    if (busy === null) return
    if (performance.now() >= deadline)
      throw new Error(`sqlite reset: SQLITE_BUSY: ${busy.message}`, { cause: busy })
    await sleep(20, undefined, { signal })
  }
}

const SQLITE_BUSY = 5

/** Takes and releases the write lock: null when it was free, the busy error otherwise (any other failure throws). */
function lockFailure(file: string): Error | null {
  const db = new DatabaseSync(file, { timeout: 0 })
  try {
    db.exec('BEGIN EXCLUSIVE')
    db.exec('ROLLBACK')
    return null
  } catch (err) {
    // The primary result code is the low byte of an extended one.
    const code = err instanceof Error && 'errcode' in err ? Number(err.errcode) & 0xff : null
    if (code === SQLITE_BUSY) return err as Error
    throw err
  } finally {
    db.close()
  }
}
