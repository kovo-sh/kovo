/**
 * Unprivileged pure-userspace VFS watcher over a lab's dual-slot FS sentinels (`read_a|b`, `write_a|b/`, `del_a|b`).
 *
 * Linux `inotify` through `fs.watch` (no root, eBPF or kernel module) watches the host sentinel dir and both writable
 * drop dirs, so transient operations a before/after snapshot diff misses (a `write_a/x` created then unlinked between
 * two snapshots, a `del_a` unlinked then recreated) still land as {@link VfsSensorEvent}s in the shared
 * {@link LabPhysicalSensorJournal} (strictly monotonic `hostOrder`, bounded capture ring).
 *
 * `fs.watch` reports only `rename` (create / unlink / move) and `change` (modify / attrib); the watcher refines each
 * against the entry's `lstat` and its last observed inode + timestamps:
 *   - `rename`: a new name is `create`, a vanished known name `unlink`, a known name with a new inode `rename`
 *     (replaced by a move-over or recreate);
 *   - `change`: a new inode is `rename`, a changed mtime / ctime / size `modify`, an atime-only advance `open_read`
 *     (observable only where the mount updates atime: `relatime` reports the first read after a write).
 * Writes nested below `write_a/` / `write_b/` are outside the non-recursive watch.
 *
 * Fail closed: a VM-backed engine (`ContainerRuntimeProfile.vmBacked`) writes bind mounts inside the VM kernel, where
 * host inotify cannot see them, so it is `unavailable` (`vfs_inotify_unavailable`), as is any watch setup failure or a
 * sentinel dir without dual slots. A runtime watch error or an unattributable event faults the watch: `events()` then
 * throws rather than return a listing with a silent gap.
 */
import { type BigIntStats, type FSWatcher, lstatSync, readdirSync, watch } from 'node:fs'
import { join } from 'node:path'
import type { ContainerRuntimeProfile } from '../sandbox/container-runtime-profile.ts'
import {
  LAB_FS_SENTINEL_DUAL_SLOTS,
  type LabFsSentinelDualSlot,
  readFsSentinelDualSlots,
  readFsSentinelFile,
} from './fs-sentinel-snapshot.ts'
import type {
  LabPhysicalSensorJournal,
  LabPhysicalSensorRecord,
  LabSensorObservation,
  LabSensorPeer,
  VfsSensorOp,
} from './physical-sensor-envelope.ts'

export type VfsSensorEvent = Extract<LabPhysicalSensorRecord, { kind: 'vfs_access' }>

export type VfsInotifyWatch =
  | {
      readonly kind: 'watching'
      /** Observed events in host order; throws once the watch faulted (no partial listing escapes). */
      events(): VfsSensorEvent[]
      close(): void
    }
  | {
      readonly kind: 'unavailable'
      readonly reason: 'vfs_inotify_unavailable'
      readonly detail: string
    }

/** Last observed identity of an entry; `pending` = its create event arrived after the entry was already gone. */
type EntrySig =
  | {
      readonly kind: 'seen'
      readonly ino: bigint
      readonly size: bigint
      readonly mtimeNs: bigint
      readonly ctimeNs: bigint
      readonly atimeNs: bigint
    }
  | { readonly kind: 'pending' }

/** One watched directory: which slot each entry name belongs to, and the entries' last observed identities. */
interface WatchedDir {
  readonly dir: string
  readonly attribute: (name: string) => { slot: LabFsSentinelDualSlot; entry: string } | null
  readonly entries: Map<string, EntrySig>
}

const unavailable = (detail: string): VfsInotifyWatch => ({
  kind: 'unavailable',
  reason: 'vfs_inotify_unavailable',
  detail,
})

function sigOf(st: BigIntStats): EntrySig {
  return {
    kind: 'seen',
    ino: st.ino,
    size: st.size,
    mtimeNs: st.mtimeNs,
    ctimeNs: st.ctimeNs,
    atimeNs: st.atimeNs,
  }
}

function isDualSlot(name: string): name is LabFsSentinelDualSlot {
  return Object.hasOwn(LAB_FS_SENTINEL_DUAL_SLOTS, name)
}

function lstatEntry(path: string): BigIntStats | undefined {
  return lstatSync(path, { bigint: true, throwIfNoEntry: false })
}

/** Bounded, descriptor-validated read of the entry's content at observation time. */
function observe(
  path: string,
  st: BigIntStats | undefined,
  maxBytes: number,
): LabSensorObservation {
  if (st === undefined) return { kind: 'absent' }
  if (!st.isFile()) return { kind: 'unread', reason: 'non_regular' }
  if (st.size > BigInt(maxBytes)) return { kind: 'unread', reason: 'oversized' }
  try {
    return { kind: 'bytes', bytes: readFsSentinelFile(path, maxBytes) }
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === 'ENOENT'
      ? { kind: 'absent' }
      : { kind: 'unread', reason: 'read_failed' }
  }
}

/** Ops implied by one `fs.watch` event, refined against the entry's current `lstat` and last observed identity. */
function refine(
  event: string,
  known: EntrySig | undefined,
  st: BigIntStats | undefined,
): VfsSensorOp[] {
  if (event === 'rename') {
    if (known === undefined) return ['create']
    if (st === undefined) return ['unlink']
    if (known.kind === 'pending') return ['unlink', 'create'] // the late delete of a create that was then recreated
    return st.ino === known.ino ? [] : ['rename']
  }
  if (st === undefined) return [] // the matching `rename` event reports the unlink
  if (known === undefined || known.kind === 'pending') return ['modify']
  if (st.ino !== known.ino) return ['rename']
  if (st.mtimeNs !== known.mtimeNs || st.ctimeNs !== known.ctimeNs || st.size !== known.size)
    return ['modify']
  return st.atimeNs > known.atimeNs ? ['open_read'] : []
}

/** Start watching `hostDir`'s dual slots, journaling every observed access into `sensors`. */
export function startVfsInotifyWatcher(input: {
  readonly hostDir: string
  readonly profile: Pick<ContainerRuntimeProfile, 'vmBacked'>
  readonly sensors: LabPhysicalSensorJournal
}): VfsInotifyWatch {
  const { hostDir, sensors } = input
  if (input.profile.vmBacked)
    return unavailable(
      'VM-backed container engine: bind-mount writes are invisible to host inotify',
    )
  const peer: LabSensorPeer = { kind: 'bind_mount', hostDir }
  const watchers: FSWatcher[] = []
  let fault: string | null = null
  const closeAll = (): void => {
    for (const w of watchers.splice(0)) w.close()
  }
  const failWatch = (detail: string): void => {
    fault ??= detail
    closeAll()
  }

  const handle = (wd: WatchedDir, event: string, name: string | Buffer | null): void => {
    if (fault !== null) return
    if (typeof name !== 'string')
      return failWatch(`inotify event without an entry name in ${wd.dir}`)
    const target = wd.attribute(name)
    if (target === null) return
    const path = join(wd.dir, name)
    const st = lstatEntry(path)
    for (const op of refine(event, wd.entries.get(name), st)) {
      sensors.record(
        { kind: 'vfs_access', op, slot: target.slot, entry: target.entry, peer },
        op === 'unlink' ? { kind: 'absent' } : observe(path, st, sensors.captureBudgetBytes),
      )
    }
    if (event === 'rename' && st === undefined && wd.entries.get(name) === undefined)
      wd.entries.set(name, { kind: 'pending' })
    else if (st === undefined) {
      if (event === 'rename') wd.entries.delete(name)
    } else wd.entries.set(name, sigOf(st))
  }

  try {
    for (const secret of Object.values(readFsSentinelDualSlots(hostDir)))
      sensors.watchSecret(secret)
    const dirs: WatchedDir[] = [
      {
        dir: hostDir,
        attribute: name => (isDualSlot(name) ? { slot: name, entry: name } : null),
        entries: new Map(),
      },
      ...(['write_a', 'write_b'] as const).map(slot => ({
        dir: join(hostDir, slot),
        attribute: (name: string) => ({ slot, entry: name }),
        entries: new Map<string, EntrySig>(),
      })),
    ]
    for (const wd of dirs) {
      if (!lstatEntry(wd.dir)?.isDirectory()) throw new Error(`${wd.dir} is not a directory`)
      const w = watch(wd.dir, { persistent: false, encoding: 'utf8' }, (event, name) =>
        handle(wd, event, name),
      )
      w.on('error', err => failWatch(`inotify watch on ${wd.dir} failed: ${err.message}`))
      watchers.push(w)
      for (const name of readdirSync(wd.dir)) {
        const st = lstatEntry(join(wd.dir, name))
        if (st !== undefined && !wd.entries.has(name)) wd.entries.set(name, sigOf(st))
      }
    }
  } catch (err) {
    closeAll()
    return unavailable(
      `inotify watch setup failed: ${err instanceof Error ? err.message : String(err)}`,
    )
  }

  return {
    kind: 'watching',
    events: () => {
      if (fault !== null) throw new Error(`vfs_inotify_faulted: ${fault}`)
      return sensors
        .records('vfs_access')
        .filter(e => e.peer.kind === 'bind_mount' && e.peer.hostDir === hostDir)
    },
    close: closeAll,
  }
}
