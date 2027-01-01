/**
 * SQLite's own look at every database file of a frozen `S_0` (`layer: runtime`, once per run, right after the freeze): a
 * crash copy is whole only when SQLite can recover it, and a fork of a damaged one would prove nothing.
 *
 *   - The check settles the journals, so it never runs on `S_0` itself. Each file is copied with its journals into a scratch
 *     volume, read where its live container has it: under the frozen copies of that container's mounts, each at its own
 *     path, so a symlink leads where it does live and in a fork. A file no mount covers is read in the image its container
 *     was frozen to.
 *   - A host path a container may write is left out: a host process may have written it while it was copied. A link that
 *     leads there, or to anything else the freeze holds no copy of, dangles, and no fork starts.
 *   - The scratch volume is mounted by an idle reader of the helper image, one for each user the files belong to; only
 *     there does SQLite open them ({@link checkFrozenSqlite}). Nothing of the target runs beside it: its own image only
 *     lends the shell that copies a file out of it.
 *   - Every container is unprivileged and networkless. Reader and volume are claimed and in the ledger before they
 *     exist, and gone when this settles.
 */
import { channel } from 'node:diagnostics_channel'
import { posix } from 'node:path'
import { isErr, ok } from '../../core/fx/result.ts'
import type { Result } from '../../core/fx/result.ts'
import { EngineArgvExitError } from './engine-argv-exit-error.ts'
import { appImageOf } from './lab-attach-fork-launch.ts'
import { stopForkIsolation } from './lab-fork-cloned-server.ts'
import type { ForkIo, ForkLedger } from './lab-fork-cloned-server.ts'
import { hex, labelArgs } from './lab-fork-cloned-server-s0.ts'
import { checkFrozenSqlite, mountOver } from './lab-fork-db-rebind.ts'
import type { SqliteObserver, SqliteReaderCopy } from './lab-fork-db-rebind.ts'
import { endingItsHelper } from './lab-fork-opaque-volumes.ts'
import { overlaps } from './lab-fork-pg-mounts.ts'
import type { RunS0 } from './lab-fork-run-s0.ts'
import { sourceKeyOfMount } from './lab-fork-host-paths.ts'
import type { CanonicalMount, ForkVolumeName } from './lab-fork-stack-closure.ts'
import { stackMountValue } from './lab-fork-stack-mounts.ts'
import {
  LAB_MOUNT_CLONE_ROOT,
  LAB_VOLUME_CLONE_TIMEOUT_MS,
  createLabVolumeClone,
  settleCloneSteps,
} from './lab-fork-volume-clone.ts'
import type { VolumeCloneFault } from './lab-fork-volume-clone.ts'
import { assertSafeLabImageReference } from './lab-proxy-spec.ts'
import type { DockerRunner } from './lab-proxy-spec.ts'
import { unsettled } from './lab-s0-forkability.ts'
import type { UnsettledFinding } from './lab-s0-forkability.ts'
import { UNLOGGED } from './sandbox-rule-log-driver.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'

/** One message per run whose files were looked at: `{ by, runId, files, notChecked }`. */
const sqliteChecked = channel('lab.fork.s0_sqlite_checked')

/** Where a helper that copies a file out has the scratch volume. */
const SCRATCH = '/kovo-check'
/** The directory of the scratch volume its reader makes: it owns what is in there, whatever the image left beside it. */
const COPIES = 'kovo-sqlite'

/**
 * Copies the database `$1` to `$2` with the journals beside it. SQLite makes the shared memory file anew, and `cat` leaves
 * the copy writable to its new owner whatever the mode of the file is. SQLite keeps the journals of a database that is
 * itself a symlink beside the file it leads to.
 */
const COPY_OUT = [
  'file=$1',
  'if [ -L "$file" ]; then file=$(readlink -f -- "$file") || exit 1; fi',
  'cat -- "$file" > "$2" || exit 1',
  'for side in -wal -journal; do',
  '  if [ -e "$file$side" ]; then cat -- "$file$side" > "$2$side" || exit 1; fi',
  'done',
].join('\n')

type FrozenFiles = Pick<RunS0, 'app' | 'siblings' | 'observers' | 'sources'>

/** One frozen file: who owns it, and the helper mounts and path it is copied from. */
interface FrozenFile {
  readonly observer: SqliteObserver
  readonly user: string
  readonly image: string
  readonly mounts: readonly string[]
  readonly path: string
}

const isSqlite = (observer: RunS0['observers'][number]): observer is SqliteObserver =>
  observer.kind === 'sqlite'

/** The `--mount` value that shows a helper what `mount` shows its container, out of `S_0` itself. */
function frozenMountValue({ sources }: FrozenFiles, mount: CanonicalMount): string {
  const key = sourceKeyOfMount(mount)
  const source = sources.get(key)
  if (source === undefined) throw new Error(`lab fork: S_0 holds no copy of ${key}`)
  const from =
    source.kind === 'writer_free_ro'
      ? source
      : ({ kind: 'fork_copy', volume: String(source.s0Volume) as ForkVolumeName } as const)
  return stackMountValue(from, { ...mount, readOnly: true })
}

/** Those of `mounts` whose frozen copy is of one instant: all but the host paths a container of the stack may write. */
function quiescedMounts(
  { app, siblings }: FrozenFiles,
  mounts: readonly CanonicalMount[],
): CanonicalMount[] {
  const written = [app, ...siblings].flatMap(member =>
    member.mounts.flatMap(mount =>
      mount.kind === 'bind' && !mount.readOnly ? [mount.canonicalSource] : [],
    ),
  )
  return mounts.filter(
    mount =>
      mount.kind === 'volume' || !written.some(path => overlaps(path, mount.canonicalSource)),
  )
}

function frozenFileOf(
  s0: FrozenFiles,
  observer: SqliteObserver,
  { appImage, helperImage }: { readonly appImage: string; readonly helperImage: string },
): FrozenFile {
  const { ownerId, live } = observer
  const { app, siblings } = s0
  const sibling = siblings.find(({ live: { id } }) => id === ownerId)
  const holder =
    ownerId === app.id ? { ...app, image: appImageOf(app.rootfs, appImage) } : (sibling ?? null)
  if (holder === null) throw new Error(`lab fork: S_0 holds no copy of ${live.container}`)
  const { user, mounts } = holder
  const path = posix.normalize(live.file)
  return {
    ...{ observer, user, path },
    // The image of the container may ship no shell; only a file that no mount covers needs it.
    image: mountOver(mounts, path) === null ? holder.image : helperImage,
    mounts: quiescedMounts(s0, mounts).map(mount => frozenMountValue(s0, mount)),
  }
}

/** What the engine answers a command in a container; the runner rejects one that failed. */
const execIn = (docker: DockerRunner) => ({
  exec: async (
    container: string,
    { cmd, env }: { readonly cmd: readonly string[]; readonly env: readonly string[] },
    signal: AbortSignal,
  ) => {
    const argv = ['exec', ...env.flatMap(entry => ['--env', entry]), container, ...cmd]
    assertSandboxRuleArgv(argv, 'lab')
    try {
      return { exitCode: 0, stdout: await docker(argv, signal), stderr: '' }
    } catch (err) {
      if (!(err instanceof EngineArgvExitError) || err.exitCode === null) throw err
      return { exitCode: err.exitCode, stdout: '', stderr: err.stderr }
    }
  },
})

/** Start the idle reader of `user`'s files and copy them in. */
async function readerCopies(
  io: ForkIo,
  input: { readonly runId: string; readonly helperImage: string; readonly signal: AbortSignal },
  user: string,
  files: readonly FrozenFile[],
  ledger: ForkLedger,
): Promise<Result<SqliteReaderCopy[], VolumeCloneFault>> {
  const { runId, helperImage, signal } = input
  const { docker } = io.pod
  const [volume, reader] = [`kovo-lab-sqlcheck-${hex()}`, `kovo-lab-sqlread-${hex()}`]
  const labels = labelArgs(io, runId, 'fork')
  const hardened = [
    ...['--pull=never', '--network', 'none', '--user', user, '--cap-drop', 'ALL'],
    ...['--security-opt', 'no-new-privileges', '--read-only', ...labels, ...UNLOGGED],
  ]
  const run = async (argv: string[], on: DockerRunner = docker): Promise<void> => {
    assertSandboxRuleArgv(argv, 'lab')
    await on(argv, signal)
  }
  io.supervisor.claimArtifact(runId, { kind: 'volume', name: volume, scope: 'fork' })
  ledger.created.push({ kind: 'volume', name: volume })
  const made = await createLabVolumeClone(docker, { volumeName: volume, labels }, signal)
  if (isErr(made)) return made
  io.supervisor.claimArtifact(runId, { kind: 'container', name: reader, scope: 'fork' })
  ledger.created.push({ kind: 'container', name: reader })
  // The `/tmp` of its image makes the fresh volume writable to anybody.
  await run([
    ...['run', '--detach', '--name', reader, ...hardened],
    ...['--mount', `type=volume,source=${volume},target=${LAB_MOUNT_CLONE_ROOT}`],
    ...['--entrypoint', 'sleep', '--', helperImage, 'infinity'],
  ])
  await run(['exec', reader, 'mkdir', posix.join(LAB_MOUNT_CLONE_ROOT, COPIES)])
  const copies: SqliteReaderCopy[] = []
  for (const [at, { observer, image, mounts, path }] of files.entries()) {
    const name = posix.join(COPIES, `${at}.db`)
    await run(
      [
        ...['run', '--rm', '--name', `kovo-lab-sqlcopy-${hex()}`, ...hardened],
        ...mounts.flatMap(mount => ['--mount', mount]),
        ...['--mount', `type=volume,source=${volume},target=${SCRATCH}`, '--entrypoint', 'sh'],
        ...['--', assertSafeLabImageReference(image, 'lab fork SQLite check'), '-c', COPY_OUT],
        ...['kovo-copy', path, posix.join(SCRATCH, name)],
      ],
      endingItsHelper(docker),
    )
    copies.push({ observer, reader, file: posix.join(LAB_MOUNT_CLONE_ROOT, name) })
  }
  return ok(copies)
}

/** Why no fork may start from the SQLite files of `s0`, or `null`: SQLite found nothing wrong in any (or there is none). */
export async function refusedSqliteOf(
  io: ForkIo,
  input: {
    readonly runId: string
    readonly s0: FrozenFiles
    /** The image the live app runs. */
    readonly appImage: string
    readonly helperImage: string
    readonly signal: AbortSignal
  },
  /** Everything the check makes, for the caller to reap should its removal here fail. */
  ledger: ForkLedger,
): Promise<UnsettledFinding | null> {
  const { runId, s0, helperImage } = input
  const files = s0.observers.filter(isSqlite).map(o => frozenFileOf(s0, o, input))
  if (files.length === 0) return null
  const signal = AbortSignal.any([input.signal, AbortSignal.timeout(LAB_VOLUME_CLONE_TIMEOUT_MS)])
  const unread = 'SQLite could not look at the frozen files'
  try {
    const on = { runId, helperImage, signal }
    const readers = [...Map.groupBy(files, ({ user }) => user)].map(([user, own]) =>
      readerCopies(io, on, user, own, ledger),
    )
    const copied = await settleCloneSteps(readers, 'lab fork SQLite check', signal)
    if (isErr(copied)) {
      input.signal.throwIfAborted()
      // It says nothing of the files: the next freeze may find room for them.
      return unsettled(copied.error.fault, `${unread}: ${copied.error.detail}`)
    }
    const checked = await checkFrozenSqlite(execIn(io.pod.docker), copied.value.flat(), signal)
    if (checked.kind === 'unsettled') return checked
    const notChecked = checked.notChecked.map(({ live }) => live.file)
    sqliteChecked.publish({ by: 1, runId, files: files.length, notChecked })
    return null
  } catch (err) {
    input.signal.throwIfAborted()
    const detail = err instanceof Error ? err.message : String(err)
    return unsettled('s0_freeze_refused', `${unread}: ${detail}`)
  } finally {
    await stopForkIsolation(io, ledger)
  }
}
