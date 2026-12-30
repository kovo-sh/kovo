/**
 * A named volume copied as a `tar` stream (`layer: runtime`): one read-only reader writes it to its output and one
 * unprivileged writer unpacks it, so the copy is the writer's user's whatever uid owned an entry. A VM guest is filled so
 * (`lab-fork-snapshot-pod.ts`), and so is the `S_0` of a volume holding entries its new owner may not read
 * ({@link copyRootOnlyVolume}).
 */
import type { ChildProcess } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { addAbortListener } from 'node:events'
import { posix } from 'node:path'
import { PassThrough } from 'node:stream'
import { pipeline } from 'node:stream/promises'
import { runtimeConfigEnv } from '../../core/config/index.ts'
import { RunScope } from '../../core/fx/run-scope.ts'
import type { DisposableChild } from '../disposable-handles.ts'
import { spawnEngineArgv } from './container-engine-runner.ts'
import { endingItsHelper } from './lab-fork-opaque-volumes.ts'
import { inspectVolume } from './lab-fork-pg-mounts.ts'
import {
  LAB_MOUNT_CLONE_ROOT,
  LAB_MOUNT_CLONE_SUBPATH,
  LAB_VOLUME_CLONE_TIMEOUT_MS,
  LabVolumeCloneError,
  removeCloneHelper,
  settleForkSteps,
} from './lab-fork-volume-clone.ts'
import { assertSafeLabImageReference } from './lab-proxy-spec.ts'
import type { DockerRunner } from './lab-proxy-spec.ts'
import { UNLOGGED } from './sandbox-rule-log-driver.ts'

/** The directory a reader's `tar` runs in: it mounts the volume there, or at an entry of it. */
export const VOLUME_READER_DIR = '/kovo-from'

/** What every helper of a stream is launched with. */
export const STREAM_HELPER: readonly string[] = [
  ...['run', '--rm', '--pull=never', '--network', 'none'],
  ...['--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '--read-only', ...UNLOGGED],
]

/**
 * Who reads a volume. `own_user` opens only what that unprivileged user may. `root` reads `0600` entries of any uid: only
 * for a volume every live holder of which ran as uid 0, so no clone is given what its container was denied.
 */
export type VolumeReader =
  | {
      readonly kind: 'own_user'
      readonly user: string
      /** What an entry it may not open does: end the stream, or stay out of it (`tar` names each on its error output). */
      readonly denied: 'ends_stream' | 'left_out'
    }
  | { readonly kind: 'root' }

/**
 * The host container that streams `entry` of `volume` as `tar`. A `root` one has `DAC_READ_SEARCH` and nothing else: the
 * one shape the sandbox rule admits so, with no network and nothing but the `readonly` volume mounted.
 */
export function volumeReaderArgv(
  from: {
    readonly volume: string
    /** {@link VOLUME_READER_DIR}, or an entry of it: the copy then sits under that name. */
    readonly mountedAt: string
    /** The entry of {@link VOLUME_READER_DIR} to stream (`.`: all of it). */
    readonly entry: string
  },
  as: {
    readonly image: string
    readonly name: string
    readonly labels: readonly string[]
    readonly reader: VolumeReader
  },
): string[] {
  const { volume, mountedAt, entry } = from
  const { reader } = as
  const user =
    reader.kind === 'root'
      ? ['--cap-add', 'DAC_READ_SEARCH', '--user', '0:0']
      : ['--user', reader.user]
  const leaving =
    reader.kind === 'own_user' && reader.denied === 'left_out' ? ['--ignore-failed-read'] : []
  return [
    ...[...STREAM_HELPER, ...user],
    ...['--name', as.name, ...as.labels],
    ...['--mount', `type=volume,source=${volume},target=${mountedAt},readonly`],
    ...['--entrypoint', 'tar', '--', as.image, '-C', VOLUME_READER_DIR, ...leaving],
    ...['-cf', '-', entry],
  ]
}

/** Resolves once `child` exited 0; rejects with the first line it printed (and how many followed) otherwise. */
export function exited({ child }: DisposableChild, what: string): Promise<void> {
  const stderr: Buffer[] = []
  child.stderr?.on('data', (chunk: Buffer) => stderr.push(chunk))
  return new Promise((resolve, reject) => {
    child.once('error', reject)
    child.once('close', (code, killedBy) => {
      if (code === 0) return resolve()
      const [first = '', ...rest] = Buffer.concat(stderr).toString('utf8').trim().split('\n')
      const more = rest.length === 0 ? '' : ` (and ${rest.length} more lines)`
      reject(new Error(`${what} ended with ${code ?? killedBy}: ${first}${more}`))
    })
  })
}

/**
 * Unpacks the stream at `$1/$2`, over whatever part of the same source a refused `cp` left there. `tar` leaves at the end
 * marker, before the padding: that is read too, or the reader dies of a closed pipe. Modes are kept, but an entry that
 * granted its owner nothing (root needs no grant) becomes readable to its new one. `tar` streams no socket.
 */
const UNPACK_OWNED = [
  'if [ -e "$1/$2" ]; then chmod -R u+rwX -- "$1/$2" || exit 70; fi',
  'tar -C "$1" --no-same-owner -p -xf - && cat > /dev/null && chmod -R u+rX -- "$1/$2"',
].join('\n')

/**
 * Copies the named `volume` of a root primary or an opaque sibling into `volumeName`, laid out as
 * `copyMountIntoLabVolumeClone` does and owned by `user`, where that one's `cp` was denied an entry. Only a plain volume of the host's engine is read as root: one
 * backed by a host directory or another driver is refused, as a host bind is. A failure of either half ends the other,
 * and no helper is left behind.
 */
export async function copyRootOnlyVolume(
  docker: DockerRunner,
  input: {
    readonly volume: string
    readonly volumeName: string
    readonly user: string
    readonly imageName: string
    readonly labels: readonly string[]
    readonly context: string
  },
  signal: AbortSignal,
): Promise<void> {
  const { volume, volumeName, user, labels, context } = input
  const image = assertSafeLabImageReference(input.imageName, context)
  const nonce = randomBytes(6).toString('hex')
  const [readerName, writerName] = [`kovo-lab-volread-${nonce}`, `kovo-lab-volwrite-${nonce}`]
  const mountedAt = posix.join(VOLUME_READER_DIR, LAB_MOUNT_CLONE_SUBPATH)
  const from = { volume, mountedAt, entry: LAB_MOUNT_CLONE_SUBPATH }
  const reader = volumeReaderArgv(from, {
    ...{ image, name: readerName, labels, reader: { kind: 'root' } },
  })
  const writer = [
    ...[...STREAM_HELPER, '--interactive', '--user', user, '--name', writerName, ...labels],
    ...['--mount', `type=volume,source=${volumeName},target=${LAB_MOUNT_CLONE_ROOT}`],
    ...['--entrypoint', 'sh', '--', image, '-c', UNPACK_OWNED],
    ...['kovo-unpack', LAB_MOUNT_CLONE_ROOT, LAB_MOUNT_CLONE_SUBPATH],
  ]
  const failed = new AbortController()
  const bounded = AbortSignal.any([
    AbortSignal.timeout(LAB_VOLUME_CLONE_TIMEOUT_MS),
    ...[signal, failed.signal],
  ])
  const tar = new PassThrough()
  /** One helper, its `tar` moved by `move`. The first failure is the `bounded` reason, and ends the other helper. */
  const half = async (
    argv: string[],
    what: string,
    move: (child: ChildProcess) => Promise<void>,
  ): Promise<void> => {
    const run: DockerRunner = async (args, cut) => {
      if (args !== argv) return docker(args, cut)
      await using scope = new RunScope()
      const spawned = spawnEngineArgv(scope, argv, 'lab', runtimeConfigEnv())
      if (cut) scope.use(addAbortListener(cut, () => void spawned.child.kill('SIGKILL')))
      const ended = await Promise.allSettled([exited(spawned, what), move(spawned.child)])
      for (const step of ended) if (step.status === 'rejected') throw step.reason
      return ''
    }
    try {
      await endingItsHelper(run)(argv, bounded)
    } catch (err) {
      failed.abort(err)
      throw err
    }
  }
  try {
    const engine = { run: (argv: readonly string[], s?: AbortSignal) => docker([...argv], s) }
    const held = await inspectVolume(engine, volume, bounded)
    if (held.kind !== 'local' || held.device !== 'none')
      throw new Error(`volume ${volume} is no plain local volume: it is never read as root`)
    const halves = await Promise.allSettled([
      half(reader, `read of volume ${volume}`, async ({ stdin, stdout }) => {
        stdin?.end()
        if (stdout === null) throw new Error(`volume ${volume}: its reader has no output`)
        await pipeline(stdout, tar)
      }),
      half(writer, `write into volume ${volumeName}`, async ({ stdin, stdout }) => {
        if (stdin === null) throw new Error(`volume ${volumeName}: its writer has no input`)
        stdout?.resume()
        await pipeline(tar, stdin)
      }),
    ])
    if (halves.some(({ status }) => status === 'rejected')) throw bounded.reason
  } catch (err) {
    // One that outlived its bound is reported, never left filling a volume the caller is about to remove.
    const removals = [readerName, writerName].map(name => removeCloneHelper(docker, name, err))
    await settleForkSteps(removals, context, signal)
    if (signal.aborted) throw err
    throw new LabVolumeCloneError(context, err)
  }
}
