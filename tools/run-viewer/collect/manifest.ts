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
import { writeFileAtomic } from '../../../scripts/lib/atomic-write.mts'
import { isSqliteBusyError } from '../../../src/server/core/result/stage-result.ts'
import {
  boolean,
  listOf,
  literal,
  nullable,
  number,
  object,
  type Read,
  type Reader,
  recordOf,
  text,
} from '../json-shape.ts'
import type { DiskReserve } from '../shared.ts'
import { failureStamp, fileState } from './failure-stamp.ts'

const MANIFEST_VERSION = 1
/** How long a collection waits for the one before it; a large run takes minutes to clean. */
const LOCK_WAIT_MS = 600_000

/** What the runs list shows about a run. Null: not recorded. */
const runLabels = {
  benchmark: nullable(text),
  app: nullable(text),
  kovoVersion: nullable(text),
  result: nullable(text),
  costUsd: nullable(number),
  /** Epoch milliseconds. */
  startedAt: nullable(number),
}
const optionalLabels = {
  /**
   * What the benchmark's own report says: whether the run found the planted flaw. Kept in this list only, never in a run's
   * copy. Absent in most lists.
   */
  plantedFlawFound: nullable(boolean),
}
const labelsReader = object(runLabels, optionalLabels)
const collectedEntry = object(
  {
    status: literal('collected'),
    ...{ runId: text, from: text, ...runLabels, collectedAt: text },
    /** Working files left behind because they are not text and so cannot be cleaned. */
    omittedFiles: listOf(text),
  },
  {
    ...optionalLabels,
    /** The benchmark's report was collected too, with the copy or later. Absent: it was not, or an older Kovo collected it. */
    hasReport: literal(true),
    /** Set while the report found later could not be added. Absent in lists of an older Kovo. */
    reportFailure: failureStamp,
  },
)
const notCopiedEntry = object(
  {
    status: literal('not_copied'),
    ...{ runId: text, from: text, ...runLabels, reason: text, recordedAt: text },
  },
  {
    ...optionalLabels,
    /** Absent: worth another try whatever has changed, or listed by an older Kovo. */
    failure: failureStamp,
  },
)
export type ManifestEntry = Read<typeof collectedEntry> | Read<typeof notCopiedEntry>
export type RunLabels = Read<typeof labelsReader>

const entryStatus = object({ status: text })
const manifestEntry: Reader<ManifestEntry> = (value, at) =>
  entryStatus(value, at).status === 'collected' ? collectedEntry(value, at) : notCopiedEntry(value, at)

const diskReserve: Reader<DiskReserve> = object({
  ...{ diskReserveReached: boolean, freeBytes: number, minFreeBytes: number, checkedAt: text },
})
const readManifestJson = object(
  {
    version: literal(MANIFEST_VERSION),
    runs: recordOf(manifestEntry),
    machines: recordOf(object({ lastDeliveryAt: text })),
  },
  /** Absent until a collection has stopped for lack of disk space. */
  { diskReserve },
)
export type Manifest = Read<typeof readManifestJson>

export const manifestPath = (dest: string): string => join(dest, 'manifest.json')

/** An absent manifest is an empty list; a damaged one throws, so it is never replaced by a shorter list. */
export function readManifest(dest: string): Manifest {
  const path = manifestPath(dest)
  if (!existsSync(path)) return { version: MANIFEST_VERSION, runs: {}, machines: {} }
  return readManifestJson(JSON.parse(readFileSync(path, 'utf8')))
}

/** {@link readManifest} for many looks at one list: the file is read again only once it has been replaced. */
export function manifestReader(dest: string): () => Manifest {
  let seen: { readonly state: string; readonly manifest: Manifest } | null = null
  return () => {
    const state = fileState(manifestPath(dest))
    if (seen?.state !== state) seen = { state, manifest: readManifest(dest) }
    return seen.manifest
  }
}

/** `entry` for the list of another machine, where the files a failure is about are not. */
export const withoutFailure = (entry: ManifestEntry): ManifestEntry =>
  entry.status === 'collected'
    ? { ...entry, reportFailure: undefined }
    : { ...entry, failure: undefined }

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

/** Become the only collection writing to `dest` until disposed of, creating the owner-only destination first. */
export function collectionLock(dest: string): Disposable {
  ownerOnlyDir(dest)
  const path = join(dest, '.collect-lock.sqlite')
  const lock = new DatabaseSync(path, { timeout: LOCK_WAIT_MS })
  try {
    chmodSync(path, 0o600)
    lock.exec('BEGIN EXCLUSIVE')
  } catch (error) {
    lock.close()
    if (!isSqliteBusyError(error)) throw error
    throw new CollectionBusyError('another collection is still running', { cause: error })
  }
  return { [Symbol.dispose]: () => lock.close() }
}

/** Run `fn` with the {@link collectionLock} held. */
export function withCollectionLock<T>(dest: string, fn: () => T): T {
  using _ = collectionLock(dest)
  return fn()
}
