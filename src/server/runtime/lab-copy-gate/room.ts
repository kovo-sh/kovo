/**
 * Whether the engine's machine has room for a copy (`layer: runtime`): asked before anything is copied, so a lab that does
 * not fit neither fills the disk nor stands still for nothing.
 */
import type { Original } from './original.ts'
import { Refused, asRecord } from './refusal.ts'
import type { Owner, Workshop } from './workshop.ts'

/** What the machine could still give, in bytes. */
export interface Room {
  readonly freeMemory: () => number
  /** On the disk that holds the engine's volumes. */
  readonly freeDisk: () => number
}

const inMiB = (bytes: number): number => Math.ceil(bytes / 2 ** 20)

export function demandMemory({ freeMemory }: Room, bytes: number): void {
  if (freeMemory() < bytes)
    throw new Refused(
      'too_little_memory',
      `A copy needs about ${inMiB(bytes)} MiB of memory, and that much is not free.`,
    )
}

export function demandDisk({ freeDisk }: Room, bytes: number): void {
  if (freeDisk() < bytes)
    throw new Refused(
      'too_little_disk',
      `A copy of the lab's data needs about ${inMiB(bytes)} MiB of disk space, and that much is not free.`,
    )
}

/**
 * Prints the bytes the folders named by its arguments take once copied. The engine packs a sparse file with all its zeros,
 * so a file counts by its length and not by the blocks it has now. Names are bytes: not every one is text.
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
for (const folder of process.argv.slice(1)) walk(Buffer.from(folder))
console.log(bytes)`

/**
 * The bytes a freeze of `original` writes: `folders` of its mounts, and its own files twice, since an engine may keep an
 * image both packed and unpacked. The folders are looked at from a container of the gate's own that can read every file of
 * them and write none; the engine itself only knows how many blocks its containers use.
 */
export async function bytesOf(
  shop: Workshop,
  owner: Owner,
  original: Original,
  folders: readonly string[],
  signal: AbortSignal,
): Promise<number> {
  const { engine } = shop
  const { SizeRw: own } = asRecord(
    await engine.get(['containers', original.id, 'json'], { size: '1' }),
  )
  if (own !== undefined && typeof own !== 'number') throw new Error('the engine names no size')
  // Left out for a container that has no files of its own.
  const twice = 2 * (own ?? 0)
  if (folders.length === 0) return twice
  const name = await shop.idleHelper(owner, `${original.part}-size`, {
    User: '0:0',
    HostConfig: {
      ...{ VolumesFrom: [`${original.id}:ro`], ReadonlyRootfs: true },
      CapAdd: ['DAC_READ_SEARCH'],
    },
  })
  try {
    const cmd = ['node', '-e', MEASURE, '--', ...folders]
    const { exitCode, stdout } = await engine.exec(name, { cmd, env: [] }, signal)
    const mounted = Number(stdout)
    if (exitCode !== 0 || stdout.trim() === '' || !Number.isSafeInteger(mounted))
      throw new Error(`the size of the mounts of a lab could not be read (exit code ${exitCode})`)
    return twice + mounted
  } finally {
    await shop.remove(made => made.name === name)
  }
}
