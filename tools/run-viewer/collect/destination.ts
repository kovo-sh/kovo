/**
 * The folder cleaned copies go to: where it may be, how much space its disk has left, and how many copies it holds.
 *
 * The shared machine fetches copies without any package installed, so this file and all it imports need Node alone.
 */
import { existsSync, realpathSync, statfsSync } from 'node:fs'
import { homedir } from 'node:os'
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from 'node:path'
import type { DiskReserve } from '../shared.ts'
import { type Manifest, recordDiskReserve } from './manifest.ts'
import { dataDirOf } from './run-copy.ts'

const GIB_BYTES = 1024 ** 3

export const DEFAULT_DEST = '~/.local/share/kovo-run-viewer/runs'
export const DEFAULT_MIN_FREE_GB = '50'

/** The shell expands `~` only at the start of a word, so not after a comma. */
export const folder = (path: string): string =>
  resolve(path.trim().replace(/^~(?=\/|$)/, homedir()))
/** An empty variable, as a service file may set, counts as unset. */
export const setting = (flag: string | undefined, variable: string): string | undefined =>
  flag ?? (process.env[variable]?.trim() || undefined)
/** Null when `text` is not a number of GiB, zero or more. */
export const parseMinFreeGb = (text: string): number | null =>
  /^\d+(\.\d+)?$/.test(text) ? Number(text) : null

export type StatfsFn = (path: string) => { readonly bavail: number; readonly bsize: number }

/** How the free space on the disk holding `dest`, which must exist, compares with the floor. */
export function checkDiskReserve(
  dest: string,
  minFreeGb: number,
  nowMs: number,
  statfsFn: StatfsFn = path => statfsSync(path),
): DiskReserve {
  const { bavail, bsize } = statfsFn(dest)
  const freeBytes = bavail * bsize
  const minFreeBytes = minFreeGb * GIB_BYTES
  return {
    ...{ diskReserveReached: freeBytes <= minFreeBytes, freeBytes, minFreeBytes },
    checkedAt: new Date(nowMs).toISOString(),
  }
}

/** Check the floor and keep the answer in the list. Returns it when nothing more may be copied, else null. */
export function reserveReached(dest: string, check: () => DiskReserve): DiskReserve | null {
  const reserve = check()
  recordDiskReserve(dest, reserve)
  return reserve.diskReserveReached ? reserve : null
}

export function isInside(parent: string, path: string): boolean {
  const rel = relative(parent, path)
  return rel === '' || (!isAbsolute(rel) && rel !== '..' && !rel.startsWith(`..${sep}`))
}

/** `path` with its existing part resolved through symlinks. */
export function realTarget(path: string): string {
  const full = resolve(path)
  return existsSync(full) || dirname(full) === full
    ? realpathSync(full)
    : join(realTarget(dirname(full)), basename(full))
}

/**
 * Why cleaned copies must not go to `dest`, or null. `keepOut` are the folders scans and sandboxes use; the benchmark
 * roots count too. A checkout or a Kovo data folder is recognised by what it holds, wherever it is.
 */
export function destProblem(dest: string, keepOut: readonly string[]): string | null {
  const target = realTarget(dest)
  for (const place of keepOut) {
    const real = realTarget(place)
    if (isInside(real, target) || isInside(target, real))
      return `the destination overlaps ${place}, which scans or sandboxes use`
  }
  for (let dir = target; ; dir = dirname(dir)) {
    if (existsSync(join(dir, '.git'))) return `the destination is inside the checkout ${dir}`
    if (dataDirOf(dir) !== null) return `the destination is inside the run folder ${dir}`
    if (dirname(dir) === dir) return null
  }
}

/** How many copies the list holds. The copies themselves are not read. */
export const collectedRuns = (manifest: Manifest): number =>
  Object.values(manifest.runs).filter(entry => entry.status === 'collected').length
