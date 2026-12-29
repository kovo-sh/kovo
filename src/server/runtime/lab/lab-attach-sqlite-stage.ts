/**
 * Attach-mode SQLite fork staging for a primary whose live DB file is NOT on a named volume (a tmpfs, bind or rootfs
 * data dir).
 *
 *   - Once per run, the `S_0` snapshot the freeze wrote inside the primary (`lab-fork-sqlite-s0.ts`) is streamed out over
 *     the allowlisted `exec <id> base64 -- <file>` argv (never `docker cp`) into a private host file under the
 *     supervisor's state dir (`<stateDir>/attach-sqlite-forks/`, `0o700`, never `/tmp`). The decoded bytes fail closed
 *     unless they are one whole SQLite database: the header's page size x in-header page count must equal the decoded
 *     length (a truncated stream is refused).
 *   - Every fork copies that file (sharing its blocks where the filesystem can) into its own dir there, which its
 *     container bind-mounts at {@link ATTACH_SQLITE_FORK_MOUNT}. No container ever mounts `S_0` itself.
 */
import { chmodSync, constants, mkdirSync, rmSync, writeFileSync } from 'node:fs'
import { copyFile } from 'node:fs/promises'
import { basename, dirname, join, posix } from 'node:path'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'
import type { DbPlantExecutor } from './db-plant.ts'
import type { AttachForkTemplate } from './lab-attach-fork-launch.ts'
import type { LabForkDbPair } from './lab-fork-db-env.ts'
import type { AttachSqliteData } from './lab-fork-sibling-sqlite.ts'

/** Where a host-staged SQLite fork snapshot is mounted inside the fork container. */
export const ATTACH_SQLITE_FORK_MOUNT = '/kovo-sqlite-fork'

/** The fork's private host staging dir (`<stateDir>/attach-sqlite-forks/<forkId>`). */
export function attachSqliteForkDir(stateDir: string, forkId: string): string {
  if (forkId === '' || forkId.includes('/') || forkId === '.' || forkId === '..')
    throw new Error(`lab attach fork: fork id ${JSON.stringify(forkId)} is not a path segment`)
  return join(stateDir, 'attach-sqlite-forks', forkId)
}

/** The staged fork file as the fork container sees it. */
export function attachSqliteForkFile(snapshotFile: string): string {
  return posix.join(ATTACH_SQLITE_FORK_MOUNT, posix.basename(snapshotFile))
}

/** The host file of the run's `S_0` snapshot, beside every fork's dir: forks are copied and reset from it. */
export const attachSqliteS0HostFile = (stateDir: string, snapshotFile: string): string =>
  join(stateDir, 'attach-sqlite-forks', posix.basename(snapshotFile))

const SQLITE_MAGIC = 'SQLite format 3\0'

/** Fail closed unless `bytes` is one whole SQLite database (header page size x page count === byte length). */
function assertWholeSqliteDb(bytes: Buffer, file: string): void {
  const fail = (why: string): never => {
    throw new Error(`lab attach fork: streamed SQLite snapshot ${file} ${why}`)
  }
  if (bytes.length < 100 || bytes.toString('latin1', 0, 16) !== SQLITE_MAGIC)
    fail('has no SQLite header')
  const raw = bytes.readUInt16BE(16)
  const pageSize = raw === 1 ? 65_536 : raw
  const pages = bytes.readUInt32BE(28)
  // The in-header page count is valid only when its version-valid-for number matches the change counter.
  if (bytes.readUInt32BE(92) !== bytes.readUInt32BE(24)) fail('has a stale in-header page count')
  if (pageSize < 512 || pages === 0 || pageSize * pages !== bytes.length)
    fail(`is ${bytes.length} byte(s), not ${pages} page(s) of ${pageSize} (truncated stream)`)
}

/** Strict base64 decode: whitespace-wrapped canonical base64 only (re-encodes byte-exactly), else fail closed. */
function decodeBase64Strict(text: string, file: string): Buffer {
  const compact = text.replace(/\s+/g, '')
  const bytes = Buffer.from(compact, 'base64')
  if (bytes.toString('base64') !== compact)
    throw new Error(`lab attach fork: exec base64 of ${file} returned non-canonical base64`)
  return bytes
}

/** Stream the primary's snapshot file into the new host file `hostFile`, private to the host owner. */
export async function stageAttachSqliteS0(input: {
  readonly exec: DbPlantExecutor
  readonly primaryId: string
  readonly snapshotFile: string
  readonly hostFile: string
  readonly signal: AbortSignal
}): Promise<void> {
  const { snapshotFile, hostFile } = input
  const argv = ['exec', input.primaryId, 'base64', '--', snapshotFile]
  assertSandboxRuleArgv(argv, 'lab')
  const bytes = decodeBase64Strict(await input.exec.run(argv, input.signal), snapshotFile)
  assertWholeSqliteDb(bytes, snapshotFile)
  const parent = dirname(hostFile)
  mkdirSync(parent, { recursive: true, mode: 0o700 })
  chmodSync(parent, 0o700)
  writeFileSync(hostFile, bytes, { mode: 0o600, flag: 'wx' })
}

/** Remove the run's host `S_0` file (idempotent). */
export const removeAttachSqliteS0 = (hostFile: string): void => rmSync(hostFile, { force: true })

/**
 * Copy the run's `S_0` into the fork's new dir `hostDir`, an inode of its own, and return the copy's path. The dir is
 * world-writable only behind its private parent: the fork runs as the primary's numeric non-root uid:gid, which is not
 * the host owner, and SQLite needs the dir writable for its journal / WAL siblings.
 */
export async function cloneAttachSqliteFork(s0HostFile: string, hostDir: string): Promise<string> {
  mkdirSync(hostDir, { mode: 0o700 })
  chmodSync(hostDir, 0o777)
  const hostFile = join(hostDir, basename(s0HostFile))
  await copyFile(s0HostFile, hostFile, constants.COPYFILE_EXCL | constants.COPYFILE_FICLONE)
  chmodSync(hostFile, 0o666)
  return hostFile
}

/** Remove a fork's staging dir (idempotent; a never-staged fork is a no-op). */
export function removeAttachSqliteFork(hostDir: string): void {
  rmSync(hostDir, { recursive: true, force: true })
}

/** Where an attach fork's SQLite file lives: in place (shared volume / server) or copied into a private host dir. */
export type AttachDbPlacement =
  | { readonly kind: 'in_place' }
  | { readonly kind: 'host_staged'; readonly s0HostFile: string; readonly hostDir: string }

/**
 * A SQLite fork whose primary data dir is unshareable (no named volume at the file's dir) is host-staged when the live
 * file is the primary's own; one of another container (or any other engine) stays in place: on a volume of a sibling it is
 * cloned with that sibling (`lab-fork-sibling-sqlite.ts`), else its env rewrite refuses `sqlite_tmpfs_unshareable`.
 */
export function attachDbPlacement(
  started: { readonly template: AttachForkTemplate; readonly primaryData: AttachSqliteData },
  pairs: readonly [LabForkDbPair, ...LabForkDbPair[]],
  stateDir: string,
  forkId: string,
): AttachDbPlacement {
  const { template, primaryData } = started
  const { id, name } = template.primaryContainer
  const [{ live, fork }] = pairs
  if (pairs.length !== 1) return { kind: 'in_place' }
  if (live.engine !== 'sqlite' || fork.engine !== 'sqlite' || primaryData.kind !== 'none')
    return { kind: 'in_place' }
  if (template.user.kind !== 'non_root') return { kind: 'in_place' }
  if (live.container !== id && live.container !== name) return { kind: 'in_place' }
  if (fork.container !== live.container) return { kind: 'in_place' }
  return {
    kind: 'host_staged',
    s0HostFile: attachSqliteS0HostFile(stateDir, fork.file),
    hostDir: attachSqliteForkDir(stateDir, forkId),
  }
}
