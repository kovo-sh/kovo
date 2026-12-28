/**
 * The list of collected runs in a destination folder (`<dest>/manifest.json`): one entry per run ID, either collected or
 * "not copied" with its reason, plus when each source machine last delivered a run.
 *
 * Every change happens under the destination's collection lock ({@link withCollectionLock}), so two machines delivering
 * at once never drop each other's entry. The kernel releases the lock when its holder dies.
 */
import { chmodSync, existsSync, mkdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { z } from 'zod'
import { writeFileAtomic } from '../../../scripts/lib/atomic-write.mts'
import { isSqliteBusyError } from '../../../src/server/core/result/stage-result.ts'
import type { DiskReserve } from '../shared.ts'

const MANIFEST_VERSION = 1
/** How long a collection waits for the one before it; a large run takes minutes to clean. */
const LOCK_WAIT_MS = 600_000

/** What the runs list shows about a run. Null: not recorded. */
const runLabels = {
  benchmark: z.string().nullable(),
  app: z.string().nullable(),
  kovoVersion: z.string().nullable(),
  result: z.string().nullable(),
  costUsd: z.number().nullable(),
  /** Epoch milliseconds. */
  startedAt: z.number().nullable(),
  /**
   * What the benchmark's own report says: whether the run found the planted flaw. Kept in this list only, never in a run's
   * copy. Absent in most lists.
   */
  plantedFlawFound: z.boolean().nullable().optional(),
}
const manifestEntry = z.discriminatedUnion('status', [
  z.object({
    status: z.literal('collected'),
    runId: z.string(),
    from: z.string(),
    ...runLabels,
    collectedAt: z.string(),
    /** Working files left behind because they are not text and so cannot be cleaned. */
    omittedFiles: z.array(z.string()),
    /** The benchmark's report was collected too, with the copy or later. Absent: it was not, or an older Kovo collected it. */
    hasReport: z.literal(true).optional(),
  }),
  z.object({
    status: z.literal('not_copied'),
    runId: z.string(),
    from: z.string(),
    ...runLabels,
    reason: z.string(),
    recordedAt: z.string(),
  }),
])
const diskReserve = z.object({
  diskReserveReached: z.boolean(),
  freeBytes: z.number(),
  minFreeBytes: z.number(),
  checkedAt: z.string(),
}) satisfies z.ZodType<DiskReserve>
const manifestSchema = z.object({
  version: z.literal(MANIFEST_VERSION),
  runs: z.record(z.string(), manifestEntry),
  machines: z.record(z.string(), z.object({ lastDeliveryAt: z.string() })),
  /** Absent until a collection has stopped for lack of disk space. */
  diskReserve: diskReserve.optional(),
})

export type ManifestEntry = z.output<typeof manifestEntry>
export type RunLabels = Pick<ManifestEntry, keyof typeof runLabels>
export type Manifest = z.output<typeof manifestSchema>

export const manifestPath = (dest: string): string => join(dest, 'manifest.json')

/** An absent manifest is an empty list; a damaged one throws, so it is never replaced by a shorter list. */
export function readManifest(dest: string): Manifest {
  const path = manifestPath(dest)
  if (!existsSync(path)) return { version: MANIFEST_VERSION, runs: {}, machines: {} }
  return manifestSchema.parse(JSON.parse(readFileSync(path, 'utf8')))
}

function writeManifest(dest: string, manifest: Manifest): void {
  writeFileAtomic(manifestPath(dest), `${JSON.stringify(manifest, null, 2)}\n`, 0o600)
}

/** Add or replace one run's entry; a collected run also counts as a delivery from its machine. */
export function recordRun(dest: string, entry: ManifestEntry): void {
  const manifest = readManifest(dest)
  const machines =
    entry.status === 'collected'
      ? { ...manifest.machines, [entry.from]: { lastDeliveryAt: entry.collectedAt } }
      : manifest.machines
  writeManifest(dest, { ...manifest, runs: { ...manifest.runs, [entry.runId]: entry }, machines })
}

/** Replace the entries `change` returns anew. Call with the collection lock held; returns how many it replaced. */
export function updateRuns(dest: string, change: (entry: ManifestEntry) => ManifestEntry): number {
  const manifest = readManifest(dest)
  let updated = 0
  const runs = Object.entries(manifest.runs).map(([runId, entry]) => {
    const next = change(entry)
    if (next !== entry) updated += 1
    return [runId, next] as const
  })
  if (updated > 0) writeManifest(dest, { ...manifest, runs: Object.fromEntries(runs) })
  return updated
}

/** Note that the disk is down to its floor, or take back an earlier note. Otherwise the list stays as it is. */
export function recordDiskReserve(dest: string, reserve: DiskReserve): void {
  if (!reserve.diskReserveReached && !readManifest(dest).diskReserve?.diskReserveReached) return
  withCollectionLock(dest, () => writeManifest(dest, { ...readManifest(dest), diskReserve: reserve }))
}

/** Why a run whose database lacks tables or columns of the current format is not copied. Never listed. */
export const OLDER_FORMAT = 'older format'
/** Earlier sweeps did list such runs, also under the second reason, which nothing gives any more. */
const OLDER_FORMAT_REASONS: ReadonlySet<string> = new Set([
  OLDER_FORMAT,
  'run database is damaged or from another Kovo version',
])
export const isOlderFormatEntry = (entry: ManifestEntry): boolean =>
  entry.status === 'not_copied' && OLDER_FORMAT_REASONS.has(entry.reason)

/** Take the older-format runs an earlier sweep listed off the list. */
export function dropOlderFormat(dest: string): void {
  withCollectionLock(dest, () => {
    const manifest = readManifest(dest)
    const kept = Object.entries(manifest.runs).filter(([, entry]) => !isOlderFormatEntry(entry))
    if (kept.length === Object.keys(manifest.runs).length) return
    writeManifest(dest, { ...manifest, runs: Object.fromEntries(kept) })
  })
}

/** `mkdir -p` that leaves `dir` owner-only whatever the umask or its earlier mode. */
export function ownerOnlyDir(dir: string): void {
  mkdirSync(dir, { recursive: true, mode: 0o700 })
  chmodSync(dir, 0o700)
}

export class CollectionBusyError extends Error {}

/** Run `fn` as the only collection writing to `dest`, creating the owner-only destination first. */
export function withCollectionLock<T>(dest: string, fn: () => T): T {
  ownerOnlyDir(dest)
  const path = join(dest, '.collect-lock.sqlite')
  const lock = new DatabaseSync(path, { timeout: LOCK_WAIT_MS })
  try {
    chmodSync(path, 0o600)
    try {
      lock.exec('BEGIN EXCLUSIVE')
    } catch (error) {
      if (!isSqliteBusyError(error)) throw error
      throw new CollectionBusyError('another collection is still running', { cause: error })
    }
    return fn()
  } finally {
    lock.close()
  }
}
