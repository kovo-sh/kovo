// @closed-union
/**
 * A fork's mounts beside its live primary's (`layer: runtime`, read by
 * `lab-fork-coordinator.ts`): a fork never reaches anything a live service holds. Both paths admit a fork over the live
 * mounts it replaces ({@link admissionMounts}) and launch it with the fork's own copy of each ({@link appOwnMounts}), the
 * same one its siblings' clones mount, so it shares, `readonly`, only the host-minted read sentinel, one regular file, and
 * a read-only volume nothing can write.
 *
 *   - FS sentinel: an armed run binds `<hostDir>/write -> writeDir` writable into EVERY live service. A fork swaps that
 *     one bind for a fresh `<hostDir>/fork-*` dir of its own at the same `writeDir` ({@link mintForkSentinelWriteDir})
 *     and names it on its universe ({@link ForkFsSentinel}), so the prove host plants and lists the round's sentinels
 *     where THIS fork reads and writes them. The live read / write binds are host-minted: admission never weighs them.
 *     A live primary the run's sentinel never reached (an attached stack launched elsewhere) still gets a fork-owned
 *     pair: the private write dir and the run's read file bound at the run's own out-of-root paths (`added`), unless a
 *     live mount already holds either target (fail closed: no sentinel, never a shadowed live mount).
 *     A pre-planted read-only sentinel lives in the live container's own file system: a fork gets the same file bound
 *     `readonly` at the same path, and no write dir.
 *   - Booted launch argv ({@link bootedForkMountArgs}): the live primary's argv split into the kinds with no shared
 *     source (a tmpfs) and the fork's own mounts (its clones, its sentinels).
 */
import { chmodSync, mkdtempSync, rmSync } from 'node:fs'
import { join, posix } from 'node:path'
import { assertNever } from '../../../shared/run-status.ts'
import { runtimeConfigEnv } from '../../core/config/index.ts'
import { toMountArg } from '../sandbox/mount-manifest.ts'
import { isSameMount, ownMountFor } from './lab-attach-fork-launch.ts'
import type { AttachMount, ForkOwnMount } from './lab-attach-fork-launch.ts'
import { forkMountValue, sourcesFor } from './lab-fork-opaque-clone.ts'
import type { ForkSources } from './lab-fork-opaque-clone.ts'
import type { FrozenApp } from './lab-fork-opaque-sibling.ts'
import { readableMountsOfArgs } from './lab-fork-mount-argv.ts'
import { heldMountOf } from './lab-fork-stack-mounts.ts'
import type { LabFsSentinelMount } from './lab-runner-types.ts'

/** A booted fork's mount argv: the live argv it repeats (a tmpfs; anything else would be forced `readonly`) and its own. */
export interface LabForkMountArgs {
  readonly shared: readonly string[]
  readonly own: readonly string[]
}

/**
 * Where a fork's FS sentinels live: its private write dir on the host, only the run's pre-planted read file, nowhere because
 * it is a VM clone (no host dir leads into its guest) or the run arms no sentinel, or nowhere although it could (`why`: the
 * live primary holds one bind of the pair, or a live mount sits at a sentinel target).
 */
export type ForkFsSentinel =
  | { readonly kind: 'private_write_dir'; readonly hostDir: string }
  | { readonly kind: 'read_only_mounted' }
  | { readonly kind: 'template_clone' }
  | { readonly kind: 'not_armed' }
  | {
      readonly kind: 'not_carried'
      readonly why: 'live_pair_incomplete' | 'target_occupied'
    }

/**
 * A fork's private sentinel write dir: its mounts in place of the live sentinel's read and write binds (`own`), and the
 * fork-owned `--mount` values of a sentinel its live primary never mounted (`added`; one of the two is always empty).
 */
export interface ForkSentinelWriteDir {
  readonly kind: 'private_write_dir'
  readonly hostDir: string
  /** Its in-container target. */
  readonly writeDir: string
  readonly own: readonly ForkOwnMount[]
  readonly added: readonly string[]
}

/** The run's pre-planted read file, as the fork-owned `--mount` value that binds it `readonly` at its own path. */
interface ForkSentinelReadMount {
  readonly kind: 'read_only_mounted'
  readonly added: readonly [string]
}

/** What a fork launch mounts for the run's sentinel: its write dir, the read file alone, or the reason it has neither. */
export type ForkSentinelMount =
  | ForkSentinelWriteDir
  | ForkSentinelReadMount
  | Extract<ForkFsSentinel, { readonly kind: 'not_armed' | 'not_carried' }>

/** The live sentinel's read and write binds exactly as a service launch mounts them (`[]` for a read-only spec). */
export function liveSentinelMounts(spec: LabFsSentinelMount | undefined): readonly AttachMount[] {
  if (spec === undefined || spec.readOnly === true) return []
  const env = runtimeConfigEnv()
  const { hostDir, readPath, writeDir } = spec
  return readableMountsOfArgs([
    ...toMountArg({ target: readPath, readonly: true }, join(hostDir, 'read'), env),
    ...toMountArg({ target: writeDir, readonly: false }, join(hostDir, 'write'), env),
  ])
}

/**
 * The live primary's mounts as one fork admission weighs them: the run's host-minted sentinel binds, which no fork copies,
 * and every other mount.
 */
export function admissionMounts(
  mounts: readonly AttachMount[],
  sentinel: LabFsSentinelMount | undefined,
): { readonly primaryMounts: AttachMount[]; readonly hostOwnedMounts: readonly AttachMount[] } {
  const hostOwnedMounts = liveSentinelMounts(sentinel)
  const primaryMounts = mounts.filter(m => !hostOwnedMounts.some(own => isSameMount(own, m)))
  return { primaryMounts, hostOwnedMounts }
}

/** The app's own replacement of each of its `mounts`, out of the one copy the fork holds of every source. */
export const appOwnMounts = (
  mounts: readonly AttachMount[],
  app: FrozenApp,
  sources: ForkSources,
): ForkOwnMount[] => {
  const own = sourcesFor(sources, app.user)
  return mounts.map(live => {
    const held = heldMountOf(app.mounts, live)
    if (held === undefined) throw new Error(`lab fork: S_0 holds no mount at ${live.target}`)
    // The launch applies the app's own subpath, as it does to any other value.
    const whole = held.kind === 'volume' ? { ...held, subpath: null } : held
    return { live, value: forkMountValue(own, whole) }
  })
}

/**
 * A booted fork's launch mounts: the live argv with every mount swapped for the fork's own (`own`: a mount without one
 * throws); a tmpfs owns no shared source and rides as spelled, and a mount in `dropped` is left out.
 */
export function bootedForkMountArgs(
  mountArgs: readonly string[],
  input: {
    readonly own: readonly ForkOwnMount[]
    /** Fork-owned `--mount` values with no live counterpart (a fork-owned sentinel pair). */
    readonly added: readonly string[]
    readonly dropped: readonly AttachMount[]
  },
): LabForkMountArgs {
  const own: string[] = input.added.flatMap(value => ['--mount', value])
  const shared: string[] = []
  for (let at = 0; at < mountArgs.length; at += 2) {
    const pair = mountArgs.slice(at, at + 2)
    const [mount] = readableMountsOfArgs(pair)
    if (mount === undefined) shared.push(...pair)
    else if (!input.dropped.some(d => isSameMount(d, mount)))
      own.push('--mount', ownMountFor(input.own, mount))
  }
  return { shared, own }
}

/** Whether live mount `m` sits at, above or below `target` (a fork-owned bind there would shadow or split it). */
function occupies(m: { readonly target: string }, target: string): boolean {
  const [a, b] = [posix.normalize(m.target), posix.normalize(target)]
  return a === b || b.startsWith(`${a}/`) || a.startsWith(`${b}/`)
}

/** The `--mount` value that binds the host's `source` at `target`. */
function sentinelBind(target: string, readonly: boolean, source: string): string {
  const [, value] = toMountArg({ target, readonly }, source, runtimeConfigEnv())
  if (value === undefined)
    throw new Error(`lab fork: the FS sentinel bind at ${target} has no mount value`)
  return value
}

/**
 * Mint a fork's private sentinel write dir beside the run's (`<hostDir>/fork-*`, `0777` like the live one, so any
 * container uid writes it; the read bind rides as live, `readonly`). A live primary with the run's writable bind has it
 * swapped (`own`); one with neither sentinel bind gets the fork-owned pair at the run's paths (`added`). A read-only
 * spec mints no dir: its read file alone is bound. Any other arm minted nothing and says why.
 * {@link removeForkSentinelWriteDir} drops it.
 */
export function mintForkSentinelWriteDir(
  spec: LabFsSentinelMount | undefined,
  mounts: readonly AttachMount[],
): ForkSentinelMount {
  if (spec === undefined) return { kind: 'not_armed' }
  const readValue = (): string => sentinelBind(spec.readPath, true, join(spec.hostDir, 'read'))
  if (spec.readOnly === true)
    return mounts.some(m => occupies(m, spec.readPath))
      ? { kind: 'not_carried', why: 'target_occupied' }
      : { kind: 'read_only_mounted', added: [readValue()] }
  const [read, write] = liveSentinelMounts(spec)
  const liveOf = (bind: AttachMount | undefined): AttachMount | undefined =>
    bind === undefined ? undefined : mounts.find(m => isSameMount(m, bind))
  const [liveRead, live] = [liveOf(read), liveOf(write)]
  if (read === undefined || write === undefined)
    throw new Error('lab fork: the armed FS sentinel spells no read / write bind')
  const owned = live === undefined && liveRead === undefined
  if (live === undefined && !owned) return { kind: 'not_carried', why: 'live_pair_incomplete' }
  if (owned && mounts.some(m => occupies(m, spec.readPath) || occupies(m, spec.writeDir)))
    return { kind: 'not_carried', why: 'target_occupied' }
  const { writeDir } = spec
  const hostDir = mkdtempSync(join(spec.hostDir, 'fork-'))
  try {
    chmodSync(hostDir, 0o777)
    const writeValue = sentinelBind(spec.writeDir, false, hostDir)
    const dir = { kind: 'private_write_dir', hostDir, writeDir } as const
    if (live === undefined) return { ...dir, own: [], added: [writeValue, readValue()] }
    const own: ForkOwnMount[] = [{ live, value: writeValue }]
    if (liveRead !== undefined) own.push({ live: liveRead, value: readValue() })
    return { ...dir, own, added: [] }
  } catch (error) {
    rmSync(hostDir, { recursive: true, force: true })
    throw error
  }
}

/** What a fork launched with `mount` hands the prove host. */
export function forkFsSentinelOf(mount: ForkSentinelMount): ForkFsSentinel {
  switch (mount.kind) {
    case 'private_write_dir':
      return { kind: 'private_write_dir', hostDir: mount.hostDir }
    case 'read_only_mounted':
      return { kind: 'read_only_mounted' }
    case 'not_armed':
    case 'not_carried':
      return mount
    default:
      return assertNever(mount, 'ForkSentinelMount')
  }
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
