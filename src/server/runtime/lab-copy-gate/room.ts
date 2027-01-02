/**
 * Whether the engine's machine has room for a copy (`layer: runtime`): asked before the lab is paused, so a lab that does not
 * fit neither fills the disk nor stands still for nothing, and again before each copy, since others may have taken the room.
 */
import { isErr, ok } from '../../core/fx/result.ts'
import type { Result } from '../../core/fx/result.ts'
import type { EngineFault } from './engine.ts'
import { isUnder } from './original.ts'
import type { Original, OriginalMount } from './original.ts'
import { asRecord, refused } from './refusal.ts'
import type { Refused } from './refusal.ts'
import { keptFolder } from './workshop.ts'
import type { Owner, Workshop } from './workshop.ts'

/** What the machine could still give, in bytes. */
export interface Room {
  readonly freeMemory: () => number
  /** On the disk that holds the engine's volumes. */
  readonly freeDisk: () => number
}

const inMiB = (bytes: number): number => Math.ceil(bytes / 2 ** 20)

export function demandMemory({ freeMemory }: Room, bytes: number): Result<void, Refused> {
  return freeMemory() >= bytes
    ? ok(undefined)
    : refused(
        'too_little_memory',
        `A copy needs about ${inMiB(bytes)} MiB of memory, and that much is not free.`,
      )
}

export function demandDisk({ freeDisk }: Room, bytes: number): Result<void, Refused> {
  return freeDisk() >= bytes
    ? ok(undefined)
    : refused(
        'too_little_disk',
        `A copy of the lab's data needs about ${inMiB(bytes)} MiB of disk space, and that much is not free.`,
      )
}

/**
 * Prints the bytes the folders named by its arguments take once copied. The engine packs a sparse file with all its zeros,
 * so a file counts by its length and not by the blocks it has now. Names are bytes: not every one is text. A folder named twice
 * is copied twice.
 */
const MEASURE = `
const fs = require('node:fs')
const seen = new Set()
let bytes = 0
const walk = path => {
  try {
    const stat = fs.lstatSync(path)
    const { size, ino, dev, nlink } = stat
    const folder = stat.isDirectory()
    const link = dev + ':' + ino
    if (!folder && nlink > 1 && seen.has(link)) return
    if (!folder && nlink > 1) seen.add(link)
    bytes += Math.ceil((size + 1) / 4096) * 4096
    if (!folder) return
    for (const name of fs.readdirSync(path, { encoding: 'buffer' }))
      walk(Buffer.concat([path, Buffer.from('/'), name]))
  } catch (err) {
    // The app runs on, and removes files of its own.
    if (err.code !== 'ENOENT') throw err
  }
}
for (const folder of process.argv.slice(1)) {
  seen.clear()
  walk(Buffer.from(folder))
}
console.log(bytes)`

/** What `mount` mounts, as the engine takes it for another container. */
const sourceOf = (mount: OriginalMount): Record<string, unknown> =>
  mount.kind === 'host_file'
    ? { Type: 'bind', Source: mount.source }
    : {
        ...{ Type: 'volume', Source: mount.volume },
        VolumeOptions: {
          NoCopy: true,
          ...(mount.subpath === '' ? {} : { Subpath: mount.subpath }),
        },
      }

/**
 * The bytes a freeze of `original` writes: `folders` of its mounts, and its own files twice, since an engine may keep an
 * image both packed and unpacked. The engine itself only knows how many blocks its containers use, so a container of the gate's
 * own looks at the folders. It has each mount of `original` read-only under a number, side by side: no path of the lab decides
 * where something lies in it, neither the one it is mounted at nor a link in one of its volumes.
 */
export async function bytesOf(
  shop: Workshop,
  owner: Owner,
  original: Original,
  folders: readonly string[],
  signal: AbortSignal,
): Promise<Result<number, EngineFault>> {
  const { engine } = shop
  const sized = await engine.get(['containers', original.id, 'json'], { size: '1' })
  if (isErr(sized)) return sized
  const { SizeRw: own } = asRecord(sized.value)
  if (own !== undefined && typeof own !== 'number') throw new Error('the engine names no size')
  // Left out for a container that has no files of its own.
  const twice = 2 * (own ?? 0)
  if (folders.length === 0) return ok(twice)
  const { mounts } = original
  // The archive of a mount holds what other mounts put below it too.
  const looked = folders.flatMap(folder =>
    mounts.flatMap(({ target }, at) => (isUnder(target, folder) ? [keptFolder(at)] : [])),
  )
  const name = await shop.idleHelper(owner, `${original.part}-size`, {
    User: '0:0',
    HostConfig: {
      Mounts: mounts.map((mount, at) => ({
        ...sourceOf(mount),
        Target: keptFolder(at),
        ReadOnly: true,
      })),
      ReadonlyRootfs: true,
      // A database's folder is closed to everyone but its own user, and without a right root is one of the others. This is the
      // one that ends at the container's own mounts, and none of them can be written.
      CapAdd: ['DAC_OVERRIDE'],
    },
  })
  if (isErr(name)) return name
  try {
    const cmd = ['node', '-e', MEASURE, '--', ...looked]
    const measured = await engine.exec(name.value, { cmd, env: [] }, signal)
    if (isErr(measured)) return measured
    const { exitCode, stdout } = measured.value
    const mounted = Number(stdout)
    if (exitCode !== 0 || stdout.trim() === '' || !Number.isSafeInteger(mounted))
      throw new Error(`the size of the mounts of a lab could not be read (exit code ${exitCode})`)
    return ok(twice + mounted)
  } finally {
    await shop.remove(made => made.name === name.value)
  }
}
