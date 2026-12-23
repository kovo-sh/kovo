/**
 * The mounts a fork shares with its live primary (`layer: runtime`, read by `lab-fork-router.ts` and
 * `lab-attach-fork.ts`): a fork never reaches anything a live service holds. Both paths admit a fork over the live
 * mounts it does not replace ({@link admissionMounts}) and launch it with its own copy of every mount the primary can
 * write (`lab-fork-app-mounts.ts`), so only mounts the primary itself holds read-only are shared, `readonly`.
 *
 *   - FS sentinel: an armed run binds `<hostDir>/write -> writeDir` writable into EVERY live service. A fork swaps that
 *     one bind for a fresh `<hostDir>/fork-*` dir of its own at the same `writeDir` ({@link mintForkSentinelWriteDir})
 *     and names it on its universe ({@link ForkFsSentinel}), so the prove host plants and lists the round's sentinels
 *     where THIS fork reads and writes them. The live read / write binds are host-minted: admission never weighs them.
 *   - Booted launch argv ({@link bootedForkMountArgs}): the live primary's argv split into the mounts it shares and the
 *     fork's own (its cloned data volume, its clones, its sentinel dir).
 */
import { chmodSync, mkdtempSync, rmSync } from 'node:fs'
import { join, posix } from 'node:path'
import { runtimeConfigEnv } from '../../core/config/index.ts'
import { toMountArg } from '../sandbox/mount-manifest.ts'
import type { AttachMount } from './lab-attach-fork-launch.ts'
import { isSameMount, ownMountFor } from './lab-fork-app-mounts.ts'
import type { ForkOwnMount } from './lab-fork-app-mounts.ts'
import { primaryMountsOfArgs } from './lab-fork-pg-route.ts'
import { forkVolumeMountArgs } from './lab-fork-volume-clone.ts'
import type { LabPrimaryVolume } from './lab-runner-base.ts'
import type { LabFsSentinelMount } from './lab-runner-types.ts'

/** A booted fork's mount argv: the live primary's mounts it shares (forced `readonly` at launch) and its own ones. */
export interface LabForkMountArgs {
  readonly shared: readonly string[]
  readonly own: readonly string[]
}

/** Where a fork's FS sentinel tree lives on the host: its private write dir, or nowhere (its primary mounts none). */
export type ForkFsSentinel =
  | { readonly kind: 'private_write_dir'; readonly hostDir: string }
  | { readonly kind: 'not_mounted' }

/** A fork's private sentinel write dir and the live write bind it replaces. */
export interface ForkSentinelWriteDir {
  readonly hostDir: string
  readonly own: ForkOwnMount
}

/** The live sentinel's read and write binds exactly as a service launch mounts them (`[]` for a read-only spec). */
function liveSentinelMounts(spec: LabFsSentinelMount | undefined): readonly AttachMount[] {
  if (spec === undefined || spec.readOnly === true) return []
  const env = runtimeConfigEnv()
  const { hostDir, readPath, writeDir } = spec
  return primaryMountsOfArgs([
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
 * `forkVolumeMountArgs`) and every other writable mount for the fork's own (`own`: a writable mount without one
 * throws); everything else is read-only in the live primary and shared.
 */
export function bootedForkMountArgs(
  mountArgs: readonly string[],
  input: {
    readonly clone: { readonly live: LabPrimaryVolume; readonly cloneName: string } | null
    readonly own: readonly ForkOwnMount[]
  },
): LabForkMountArgs {
  const own: string[] = []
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
    const [mount] = primaryMountsOfArgs(pair)
    if (mount === undefined || mount.readOnly) shared.push(...pair)
    else own.push('--mount', ownMountFor(input.own, mount))
  }
  return { shared, own }
}

/**
 * Mint a fork's private sentinel write dir beside the run's (`<hostDir>/fork-*`, `0777` like the live one, so any
 * container uid writes it), or null when none of the live primary's `mounts` is the run's writable sentinel bind.
 * {@link removeForkSentinelWriteDir} drops it.
 */
export function mintForkSentinelWriteDir(
  spec: LabFsSentinelMount | undefined,
  mounts: readonly AttachMount[],
): ForkSentinelWriteDir | null {
  const [, write] = liveSentinelMounts(spec)
  const live = write === undefined ? undefined : mounts.find(m => isSameMount(m, write))
  if (spec === undefined || live === undefined) return null
  const hostDir = mkdtempSync(join(spec.hostDir, 'fork-'))
  chmodSync(hostDir, 0o777)
  const bind = { target: spec.writeDir, readonly: false }
  const [, value] = toMountArg(bind, hostDir, runtimeConfigEnv())
  if (value === undefined)
    throw new Error('lab fork: the FS sentinel write bind has no mount value')
  return { hostDir, own: { live, value } }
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
