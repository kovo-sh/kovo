/**
 * A fork's mounts beside its live primary's (`layer: runtime`, read by
 * `lab-fork-coordinator.ts`): a fork never reaches anything a live service holds. Both paths admit a fork over the live
 * mounts it replaces ({@link admissionMounts}) and launch it with its own copy of each (`lab-fork-app-mounts.ts`), so it
 * shares, `readonly`, only the host-minted read sentinel, one regular file, and a read-only volume nothing can write.
 *
 *   - FS sentinel: an armed run binds `<hostDir>/write -> writeDir` writable into EVERY live service. A fork swaps that
 *     one bind for a fresh `<hostDir>/fork-*` dir of its own at the same `writeDir` ({@link mintForkSentinelWriteDir})
 *     and names it on its universe ({@link ForkFsSentinel}), so the prove host plants and lists the round's sentinels
 *     where THIS fork reads and writes them. The live read / write binds are host-minted: admission never weighs them.
 *     A live primary the run's sentinel never reached (an attached stack launched elsewhere) still gets a fork-owned
 *     pair: the private write dir and the run's read file bound at the run's own out-of-root paths (`added`), unless a
 *     live mount already holds either target (fail closed: no sentinel, never a shadowed live mount).
 *   - Booted launch argv ({@link bootedForkMountArgs}): the live primary's argv split into the kinds with no shared
 *     source (a tmpfs) and the fork's own mounts (its cloned data volume, its clones, its sentinels).
 */
import { chmodSync, mkdtempSync, rmSync } from 'node:fs'
import { join, posix } from 'node:path'
import { runtimeConfigEnv } from '../../core/config/index.ts'
import { toMountArg } from '../sandbox/mount-manifest.ts'
import { isSameMount, ownMountFor } from './lab-attach-fork-launch.ts'
import type { AttachMount, ForkOwnMount } from './lab-attach-fork-launch.ts'
import { readableMountsOfArgs } from './lab-fork-pg-route.ts'
import { forkVolumeMountArgs } from './lab-fork-volume-clone.ts'
import type { LabPrimaryVolume } from './lab-runner-base.ts'
import type { LabFsSentinelMount } from './lab-runner-types.ts'

/** A booted fork's mount argv: the live argv it repeats (a tmpfs; anything else would be forced `readonly`) and its own. */
export interface LabForkMountArgs {
  readonly shared: readonly string[]
  readonly own: readonly string[]
}

/** Where a fork's FS sentinel tree lives on the host: its private write dir, or nowhere (its primary mounts none). */
export type ForkFsSentinel =
  | { readonly kind: 'private_write_dir'; readonly hostDir: string }
  | { readonly kind: 'not_mounted' }

/**
 * A fork's private sentinel write dir: its mounts in place of the live sentinel's read and write binds (`own`), and the
 * fork-owned `--mount` values of a sentinel its live primary never mounted (`added`; one of the two is always empty).
 */
export interface ForkSentinelWriteDir {
  readonly hostDir: string
  /** Its in-container target. */
  readonly writeDir: string
  readonly own: readonly ForkOwnMount[]
  readonly added: readonly string[]
}

/** The live sentinel's read and write binds exactly as a service launch mounts them (`[]` for a read-only spec). */
function liveSentinelMounts(spec: LabFsSentinelMount | undefined): readonly AttachMount[] {
  if (spec === undefined || spec.readOnly === true) return []
  const env = runtimeConfigEnv()
  const { hostDir, readPath, writeDir } = spec
  return readableMountsOfArgs([
    ...toMountArg({ target: readPath, readonly: true }, join(hostDir, 'read'), env),
    ...toMountArg({ target: writeDir, readonly: false }, join(hostDir, 'write'), env),
  ])
}

/**
 * The live primary's mounts as one fork admission weighs them: the data volume its DB fork replaces (`cloned`), and
 * every other mount but the run's host-minted sentinel binds.
 */
export function admissionMounts(
  mounts: readonly AttachMount[],
  input: {
    readonly cloned: LabPrimaryVolume | null
    readonly sentinel: LabFsSentinelMount | undefined
  },
): { readonly primaryMounts: AttachMount[]; readonly replacedMounts: AttachMount[] } {
  const { cloned } = input
  const sentinel = liveSentinelMounts(input.sentinel)
  const replaced = (m: AttachMount): boolean =>
    cloned !== null &&
    m.kind === 'volume' &&
    m.name === cloned.volumeName &&
    posix.normalize(m.target) === posix.normalize(cloned.dataDir)
  return {
    primaryMounts: mounts.filter(m => !replaced(m) && !sentinel.some(s => isSameMount(s, m))),
    replacedMounts: mounts.filter(replaced),
  }
}

/**
 * A booted fork's launch mounts: the live argv with the data volume swapped for its clone (exactly once,
 * `forkVolumeMountArgs`) and every other mount for the fork's own (`own`: a mount without one throws); a tmpfs owns no
 * shared source and rides as spelled.
 */
export function bootedForkMountArgs(
  mountArgs: readonly string[],
  input: {
    readonly clone: { readonly live: LabPrimaryVolume; readonly cloneName: string } | null
    readonly own: readonly ForkOwnMount[]
    /** Fork-owned `--mount` values with no live counterpart (a fork-owned sentinel pair). */
    readonly added: readonly string[]
  },
): LabForkMountArgs {
  const own: string[] = input.added.flatMap(value => ['--mount', value])
  let rest = [...mountArgs]
  const { clone } = input
  if (clone !== null) {
    const swapped = forkVolumeMountArgs(rest, clone.live, clone.cloneName)
    const at = swapped.findIndex((arg, i) => arg !== rest[i])
    own.push('--mount', swapped[at] ?? '')
    rest = [...swapped.slice(0, at - 1), ...swapped.slice(at + 1)]
  }
  const shared: string[] = []
  for (let at = 0; at < rest.length; at += 2) {
    const pair = rest.slice(at, at + 2)
    const [mount] = readableMountsOfArgs(pair)
    if (mount === undefined) shared.push(...pair)
    else own.push('--mount', ownMountFor(input.own, mount))
  }
  return { shared, own }
}

/**
 * Mint a fork's private sentinel write dir beside the run's (`<hostDir>/fork-*`, `0777` like the live one, so any
 * container uid writes it; the read bind rides as live, `readonly`). A live primary with the run's writable bind has it
 * swapped (`own`); one with neither sentinel bind gets the fork-owned pair at the run's paths (`added`). Null: the run
 * arms no writable sentinel, the live primary holds only half of it, or a live mount already sits at a sentinel target.
 * {@link removeForkSentinelWriteDir} drops it.
 */
export function mintForkSentinelWriteDir(
  spec: LabFsSentinelMount | undefined,
  mounts: readonly AttachMount[],
): ForkSentinelWriteDir | null {
  const [read, write] = liveSentinelMounts(spec)
  const liveOf = (bind: AttachMount | undefined): AttachMount | undefined =>
    bind === undefined ? undefined : mounts.find(m => isSameMount(m, bind))
  const [liveRead, live] = [liveOf(read), liveOf(write)]
  if (spec === undefined || read === undefined || write === undefined) return null
  const owned = live === undefined && liveRead === undefined
  if (live === undefined && !owned) return null
  if (owned && mounts.some(m => occupies(m, spec.readPath) || occupies(m, spec.writeDir)))
    return null
  const valueOf = (target: string, readonly: boolean, source: string): string => {
    const [, value] = toMountArg({ target, readonly }, source, runtimeConfigEnv())
    if (value === undefined)
      throw new Error(`lab fork: the FS sentinel bind at ${target} has no mount value`)
    return value
  }
  const { writeDir } = spec
  const hostDir = mkdtempSync(join(spec.hostDir, 'fork-'))
  try {
    chmodSync(hostDir, 0o777)
    const writeValue = valueOf(spec.writeDir, false, hostDir)
    const readValue = (): string => valueOf(spec.readPath, true, join(spec.hostDir, 'read'))
    if (live === undefined) return { hostDir, writeDir, own: [], added: [writeValue, readValue()] }
    const own: ForkOwnMount[] = [{ live, value: writeValue }]
    if (liveRead !== undefined) own.push({ live: liveRead, value: readValue() })
    return { hostDir, writeDir, own, added: [] }
  } catch (error) {
    rmSync(hostDir, { recursive: true, force: true })
    throw error
  }
}

/** Whether live mount `m` sits at, above or below `target` (a fork-owned bind there would shadow or split it). */
function occupies(m: AttachMount, target: string): boolean {
  const [a, b] = [posix.normalize(m.target), posix.normalize(target)]
  return a === b || b.startsWith(`${a}/`) || a.startsWith(`${b}/`)
}

/** What a fork launched with `dir` (null: no sentinel bind) hands the prove host. */
export const forkFsSentinelOf = (dir: ForkSentinelWriteDir | null): ForkFsSentinel =>
  dir === null ? { kind: 'not_mounted' } : { kind: 'private_write_dir', hostDir: dir.hostDir }

export function removeForkSentinelWriteDir(dir: ForkSentinelWriteDir): void {
  rmSync(dir.hostDir, { recursive: true, force: true })
}

/** A `--mount` field's key (`readonly=false` -> `readonly`). */
const fieldKey = (field: string): string => field.split('=')[0] ?? ''

/**
 * Shared mount argv with every mount forced `readonly` (`--mount` drops any `readonly` / `ro` field and gains
 * `,readonly`; `-v` / `--volume` gains `:ro`); a tmpfs (`--tmpfs`, `type=tmpfs`) owns no shared source and stays as
 * spelled. Any other flag, or a `-v` without a target, throws (fail closed: never a writable share).
 */
export function readonlyMountArgs(args: readonly string[]): string[] {
  const out: string[] = []
  for (let at = 0; at < args.length; at += 2) {
    const flag = args[at]
    const value = args[at + 1]
    if (value === undefined) throw new Error(`lab fork: mount flag ${String(flag)} has no value`)
    if (flag === '--tmpfs') out.push(flag, value)
    else if (flag === '--mount') {
      const fields = value.split(',')
      const kept = fields.filter(f => fieldKey(f) !== 'readonly' && fieldKey(f) !== 'ro')
      out.push(flag, fields.includes('type=tmpfs') ? value : [...kept, 'readonly'].join(','))
    } else if (flag === '-v' || flag === '--volume') {
      const [source = '', target = '', opts = '', ...extra] = value.split(':')
      if (source === '' || !target.startsWith('/') || extra.length > 0)
        throw new Error(`lab fork: unreadable volume mount ${JSON.stringify(value)}`)
      const kept = opts.split(',').filter(o => o !== '' && o !== 'rw' && o !== 'ro')
      out.push(flag, `${source}:${target}:${['ro', ...kept].join(',')}`)
    } else throw new Error(`lab fork: unreadable mount argv ${String(flag)}`)
  }
  return out
}
