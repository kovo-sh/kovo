/**
 * What an opaque sibling freeze reads out of a volume (`layer: runtime`, `lab-fork-opaque-sibling.ts`): the first entry its
 * writer does not own, and a digest of everything in a copy. Each runs in one unprivileged, networkless container that
 * mounts the volume read-only; {@link endingItsHelper} is how such a container, or a copy's, ends on an abort.
 */
import { randomBytes } from 'node:crypto'
import { addAbortListener } from 'node:events'
import { setTimeout as delay } from 'node:timers/promises'
import { assertNever } from '../../../shared/run-status.ts'
import {
  LAB_CONTAINER_RM_BUSY_RETRY_BACKOFF_MS,
  LAB_CONTAINER_RM_TIMEOUT_MS,
} from '../../run-safety-budgets.ts'
import { labContainerRmArgs } from '../sandbox/sandbox-exit-hooks.ts'
import type { ForkSupervisor } from './lab-fork-cloned-server-contracts.ts'
import {
  LAB_MOUNT_CLONE_SUBPATH,
  LAB_VOLUME_CLONE_TIMEOUT_MS,
  labVolumeCloneLabels,
  removeCloneHelper,
} from './lab-fork-volume-clone.ts'
import type { LabDataCloneLayout } from './lab-fork-volume-clone.ts'
import { LAB_LABELS, assertSafeLabImageReference } from './lab-proxy-spec.ts'
import type { DockerRunner } from './lab-proxy-spec.ts'
import { sha256HexDigest } from './lab-s0-universe.ts'
import type { Sha256Hex } from './lab-s0-universe.ts'
import { UNLOGGED } from './sandbox-rule-log-driver.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'

/**
 * `docker`, for the `run --rm --name` of a helper. Killing that CLI on an abort is not enough: the engine may create the
 * container after a `rm` found none, and it would then hold (or make again) the volume about to be removed. So the CLI
 * keeps running until its container is gone; one that outlives the removal bound is cut off for the caller to report.
 */
export const endingItsHelper =
  (docker: DockerRunner): DockerRunner =>
  async (argv, signal) => {
    if (signal === undefined) return docker(argv, signal)
    signal.throwIfAborted()
    const name = argv[argv.indexOf('--name') + 1]
    if (argv[0] !== 'run' || name === undefined) return docker(argv, signal)
    const cut = new AbortController()
    const run = docker(argv, cut.signal)
    let ended = false
    const end = run.then(
      () => void (ended = true),
      () => void (ended = true),
    )
    const abort = Promise.withResolvers<void>()
    using _listener = addAbortListener(signal, () => abort.resolve())
    await Promise.race([end, abort.promise])
    if (!signal.aborted) return run
    const giveUpAt = Date.now() + LAB_CONTAINER_RM_TIMEOUT_MS
    while (!ended && Date.now() < giveUpAt) {
      const bound = AbortSignal.timeout(LAB_CONTAINER_RM_TIMEOUT_MS)
      // Not there yet, or already going: the CLI's own end is what settles it.
      const removed = docker(labContainerRmArgs(name), bound).then(
        () => true,
        () => false,
      )
      if (!(await removed)) await Promise.race([end, delay(LAB_CONTAINER_RM_BUSY_RETRY_BACKOFF_MS)])
    }
    cut.abort(signal.reason)
    throw signal.reason
  }

/** Where a helper below mounts the volume it reads. */
const HELPER_SOURCE = '/kovo-s0'

/**
 * Prints the first entry under `argv[1]` that uid `argv[2]` does not own or that this user may not look into, or `null`.
 * What a live container was denied is an answer here, never a crash: nobody can say who owns the entries behind it.
 */
const OWNER_AUDIT_JS = `
const fs = require('node:fs')
const uid = Number(process.argv[2])
const DENIED = Symbol('denied')
const orDenied = read => {
  try {
    return read()
  } catch (err) {
    if (err.code === 'EACCES' || err.code === 'EPERM') return DENIED
    throw err
  }
}
const foreign = path => {
  const unreadable = { kind: 'unreadable', path: path.toString() }
  const stat = orDenied(() => fs.lstatSync(path))
  if (stat === DENIED) return unreadable
  if (stat.uid !== uid) return { kind: 'owned_by', uid: stat.uid, path: path.toString() }
  if (!stat.isDirectory()) return null
  const names = orDenied(() => fs.readdirSync(path, { encoding: 'buffer' }))
  if (names === DENIED) return unreadable
  for (const name of names) {
    const found = foreign(Buffer.concat([path, Buffer.from('/'), name]))
    if (found) return found
  }
  return null
}
console.log(JSON.stringify(foreign(Buffer.from(process.argv[1]))))
`

/**
 * Prints a SHA-256 over every entry under `argv[1]` in byte order: name, type, mode, link target and contents. A directory
 * with nothing in it has `empty` after its hash.
 */
const CONTENT_DIGEST_JS = `
const fs = require('node:fs')
const hash = require('node:crypto').createHash('sha256')
const chunk = Buffer.alloc(1 << 20)
const add = (path, name) => {
  const stat = fs.lstatSync(path)
  const link = stat.isSymbolicLink() ? fs.readlinkSync(path, 'buffer').toString('hex') : ''
  const size = stat.isFile() ? stat.size : 0
  hash.update(JSON.stringify([name.toString('hex'), stat.mode, size, link]) + '\\n')
  if (stat.isFile()) {
    const fd = fs.openSync(path, 'r')
    for (let n; (n = fs.readSync(fd, chunk)) > 0; ) hash.update(chunk.subarray(0, n))
    fs.closeSync(fd)
  }
  if (!stat.isDirectory()) return
  const entries = fs.readdirSync(path, { encoding: 'buffer' }).sort(Buffer.compare)
  for (const entry of entries) {
    const below = Buffer.concat([Buffer.from('/'), entry])
    add(Buffer.concat([path, below]), Buffer.concat([name, below]))
  }
}
add(Buffer.from(process.argv[1]), Buffer.alloc(0))
const empty = fs.statSync(process.argv[1]).isDirectory() && fs.readdirSync(process.argv[1]).length === 0
console.log(hash.digest('hex') + (empty ? ' empty' : ''))
`

export interface VolumeReadIo {
  readonly docker: DockerRunner
  readonly supervisor: Pick<ForkSupervisor, 'ownerExtraLabels'>
}

export interface VolumeReadInput {
  readonly runId: string
  /** An image with `node`: the fork's relay image. */
  readonly helperImage: string
  readonly signal: AbortSignal
}

/** Run `script` as `user` over one volume, mounted read-only, in an unprivileged container of the helper image. */
async function readVolumeWith(
  io: VolumeReadIo,
  input: VolumeReadInput,
  read: { readonly source: string; readonly user: string; readonly script: string },
  args: readonly string[],
): Promise<string> {
  const { runId, helperImage, signal } = input
  const name = `kovo-lab-s0read-${randomBytes(6).toString('hex')}`
  const labels = labVolumeCloneLabels(runId, {
    [LAB_LABELS.role]: 'fork',
    ...io.supervisor.ownerExtraLabels(),
  })
  const bounded = AbortSignal.any([signal, AbortSignal.timeout(LAB_VOLUME_CLONE_TIMEOUT_MS)])
  const argv = [
    ...['run', '--rm', '--pull=never', '--name', name, '--network', 'none', '--user', read.user],
    ...['--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '--read-only', ...labels],
    ...UNLOGGED,
    ...['--mount', `${read.source},target=${HELPER_SOURCE},readonly`, '--entrypoint', 'node'],
    ...['--', assertSafeLabImageReference(helperImage, 'lab opaque freeze helper')],
    ...['-e', read.script, HELPER_SOURCE, ...args],
  ]
  assertSandboxRuleArgv(argv, 'lab')
  try {
    return (await endingItsHelper(io.docker)(argv, bounded)).trim()
  } catch (err) {
    // Rejects when the helper is still there after all.
    if (bounded.aborted) await removeCloneHelper(io.docker, name, err)
    throw err
  }
}

/** An entry that keeps a volume from being all one user's. */
type ForeignEntry =
  | { readonly kind: 'owned_by'; readonly uid: number; readonly path: string }
  | { readonly kind: 'unreadable'; readonly path: string }

/**
 * Why `uid` is not the one owner of a live volume, naming the first entry that says so, or `null` when it owns them all:
 * an unprivileged copy would silently hand another user's entry to the clone's.
 */
export async function foreignOwnerOf(
  io: VolumeReadIo,
  input: VolumeReadInput,
  volume: { readonly name: string; readonly uid: number; readonly user: string },
): Promise<string | null> {
  const { name, uid, user } = volume
  const read = { source: `type=volume,source=${name}`, user, script: OWNER_AUDIT_JS }
  const out = await readVolumeWith(io, input, read, [String(uid)])
  const foreign = JSON.parse(out) as ForeignEntry | null
  if (foreign === null) return null
  const path = foreign.path.slice(HELPER_SOURCE.length) || '/'
  switch (foreign.kind) {
    case 'owned_by':
      return `volume ${name} is written as uid ${uid}, but uid ${foreign.uid} owns ${path}`
    case 'unreadable':
      return `volume ${name} is written as uid ${uid}, which may not look into ${path}`
    default:
      return assertNever(foreign)
  }
}

/** Whether a copy holds anything at all: a directory without an entry does not, a file does. */
export type VolumeContents = 'empty' | 'holds_entries'

/** What is in an `S_0` volume's copy, at its root or where a mount's clone keeps it: the SHA-256 of it all, and if it is any. */
export async function contentDigestOf(
  io: VolumeReadIo,
  input: VolumeReadInput,
  volume: { readonly name: string; readonly user: string; readonly layout: LabDataCloneLayout },
): Promise<{ readonly digest: Sha256Hex; readonly contents: VolumeContents }> {
  const at = volume.layout === 'clone_subpath' ? `,volume-subpath=${LAB_MOUNT_CLONE_SUBPATH}` : ''
  const source = `type=volume,source=${volume.name}${at}`
  const read = { source, user: volume.user, script: CONTENT_DIGEST_JS }
  // Anything but a digest would seal an `S_0` nobody read.
  const said = await readVolumeWith(io, input, read, [])
  const contents = said.endsWith(' empty') ? 'empty' : 'holds_entries'
  const hash = contents === 'empty' ? said.slice(0, -' empty'.length) : said
  return { digest: sha256HexDigest.parse(hash), contents }
}
