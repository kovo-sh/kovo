/**
 * The mounts a fork shares with its live primary (`layer: runtime`, read by `lab-fork-router.ts` and
 * `lab-attach-fork.ts`): a fork never writes into anything a live service holds. Both paths admit a fork over the live
 * mounts it shares ({@link withoutClonedVolume}: the data volume it clones is its own). On a booted fork, every mount
 * of the live primary's launch argv the fork shares rides `readonly` ({@link readonlyMountArgs}, as an attach fork's
 * do, `lab-attach-fork-launch.ts`); only the fork's OWN mounts stay writable: its clone of the primary's SQLite data
 * volume, and a private per-fork FS-sentinel write dir.
 *
 *   - FS sentinel: an armed run binds `<hostDir>/write -> writeDir` writable into EVERY live service. A fork swaps that
 *     one bind for a fresh `<hostDir>/fork-*` dir of its own at the same `writeDir` ({@link mintForkSentinelWriteDir};
 *     the read file stays shared, `readonly`), so it neither shares the live write bind nor is refused for it.
 *   - Booted admission view ({@link bootedForkSharedMounts}): the mounts the fork shares with the live primary, as
 *     the live primary holds them (its own `readOnly`): the launch argv minus the cloned data volume and the live
 *     sentinel write bind, which the fork replaces with its own.
 */
import { chmodSync, mkdtempSync, rmSync } from 'node:fs'
import { join, posix } from 'node:path'
import { runtimeConfigEnv } from '../../core/config/index.ts'
import { toMountArg } from '../sandbox/mount-manifest.ts'
import type { AttachMount } from './lab-attach-fork-launch.ts'
import { primaryMountsOfArgs } from './lab-fork-pg-route.ts'
import { forkVolumeMountArgs } from './lab-fork-volume-clone.ts'
import type { LabPrimaryVolume } from './lab-runner-base.ts'
import type { LabFsSentinelMount } from './lab-runner-types.ts'

/** A booted fork's mount argv: the live primary's mounts it shares (forced `readonly` at launch) and its own ones. */
export interface LabForkMountArgs {
  readonly shared: readonly string[]
  readonly own: readonly string[]
}

/** A fork's private sentinel write dir (host path) bound at the live sentinel's `writeDir`. */
export interface ForkSentinelWriteDir {
  readonly spec: LabFsSentinelMount
  readonly hostDir: string
}

/** The live sentinel's writable `--mount` value exactly as a service launch spells it, or null (read-only spec). */
function liveSentinelWriteMount(spec: LabFsSentinelMount | undefined): string | null {
  if (spec === undefined || spec.readOnly === true) return null
  const hostWrite = join(spec.hostDir, 'write')
  const [, value] = toMountArg(
    { target: spec.writeDir, readonly: false },
    hostWrite,
    runtimeConfigEnv(),
  )
  if (value === undefined)
    throw new Error('lab fork: the FS sentinel write bind has no mount value')
  return value
}

/** `args` without the `--mount <value>` pair and whether it was there (absent: unchanged; several: throws). */
function withoutMountPair(
  args: readonly string[],
  value: string | null,
): { readonly args: string[]; readonly found: boolean } {
  const at = args.flatMap((arg, i) => (arg === value && args[i - 1] === '--mount' ? [i] : []))
  if (at.length > 1)
    throw new Error(`lab fork: the FS sentinel write bind is mounted ${at.length} times`)
  const [index] = at
  return index === undefined
    ? { args: [...args], found: false }
    : { args: [...args.slice(0, index - 1), ...args.slice(index + 1)], found: true }
}

/**
 * The live primary's mounts a booted fork shares, as the live primary holds them: every launch mount but the data
 * volume the fork clones (`cloned`) and the live sentinel write bind it replaces with its own.
 */
export function bootedForkSharedMounts(
  mountArgs: readonly string[],
  input: {
    readonly cloned: LabPrimaryVolume | null
    readonly sentinel: LabFsSentinelMount | undefined
  },
): AttachMount[] {
  const shared = withoutMountPair(mountArgs, liveSentinelWriteMount(input.sentinel)).args
  return withoutClonedVolume(primaryMountsOfArgs(shared), input.cloned)
}

/** The primary's mounts but the live data volume a fork mounts its own clone of in its place (`cloned`; null: all). */
export function withoutClonedVolume(
  mounts: readonly AttachMount[],
  cloned: LabPrimaryVolume | null,
): AttachMount[] {
  return mounts.filter(
    m =>
      cloned === null ||
      m.kind !== 'volume' ||
      m.name !== cloned.volumeName ||
      posix.normalize(m.target) !== posix.normalize(cloned.dataDir),
  )
}

/**
 * A booted fork's launch mounts: the live argv with the data volume swapped for its clone (exactly once,
 * `forkVolumeMountArgs`) and the live sentinel write bind swapped for the fork's own dir; both replacements are the
 * fork's own writable mounts (the private sentinel dir only where the live launch binds the run's), everything else is
 * shared.
 */
export function bootedForkMountArgs(
  mountArgs: readonly string[],
  input: {
    readonly clone: { readonly live: LabPrimaryVolume; readonly cloneName: string } | null
    readonly sentinel: ForkSentinelWriteDir | null
  },
): LabForkMountArgs {
  const own: string[] = []
  let shared = [...mountArgs]
  const { clone, sentinel } = input
  if (clone !== null) {
    const swapped = forkVolumeMountArgs(shared, clone.live, clone.cloneName)
    const at = swapped.findIndex((arg, i) => arg !== shared[i])
    own.push('--mount', swapped[at] ?? '')
    shared = [...swapped.slice(0, at - 1), ...swapped.slice(at + 1)]
  }
  const live = withoutMountPair(
    shared,
    sentinel === null ? null : liveSentinelWriteMount(sentinel.spec),
  )
  shared = live.args
  if (sentinel !== null && live.found) {
    const { writeDir } = sentinel.spec
    own.push(
      ...toMountArg({ target: writeDir, readonly: false }, sentinel.hostDir, runtimeConfigEnv()),
    )
  }
  return { shared, own }
}

/**
 * Mint a fork's private sentinel write dir beside the run's (`<hostDir>/fork-*`, `0777` like the live one, so any
 * container uid writes it), or null when the run arms no writable sentinel. {@link removeForkSentinelWriteDir} drops it.
 */
export function mintForkSentinelWriteDir(
  spec: LabFsSentinelMount | undefined,
): ForkSentinelWriteDir | null {
  if (spec === undefined || spec.readOnly === true) return null
  const hostDir = mkdtempSync(join(spec.hostDir, 'fork-'))
  chmodSync(hostDir, 0o777)
  return { spec, hostDir }
}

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
