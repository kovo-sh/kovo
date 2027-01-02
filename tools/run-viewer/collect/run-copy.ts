/**
 * What a cleaned copy of a run is on disk: its marker, its files, its report, and the check that nothing else came along.
 *
 * The shared machine fetches copies without any package installed, so this file and all it imports need Node alone.
 * Cleaning itself is in `redact-copy.ts` and runs where the runs were made.
 */
import {
  closeSync,
  constants,
  existsSync,
  fstatSync,
  lstatSync,
  openSync,
  readdirSync,
  readFileSync,
  writeFileSync,
} from 'node:fs'
import { dirname, join, sep } from 'node:path'
import { writeFileAtomic } from '../../../scripts/lib/atomic-write.mts'
import { openReadOnlySqlite } from '../../../src/server/storage/sqlite-read-only.ts'
import { ownerOnlyDir, updateRuns } from './manifest.ts'

export const RUN_DB = 'kovo.sqlite'
export const runDbOf = (dataDir: string): string => join(dataDir, RUN_DB)

/** Where `folder` keeps its run database: itself, or `data/` beside a benchmark's result files. */
export const dataDirOf = (folder: string): string | null =>
  [folder, join(folder, 'data')].find(dir => existsSync(runDbOf(dir))) ?? null

export const DENIED_DIRS: ReadonlySet<string> = new Set([
  'credentials',
  'repos',
  'repo',
  'lab',
  'labs',
  'lab-data',
  'node_modules',
  '.git',
])
const LOCK_SUFFIXES = ['.lock', '.pid', '.sock'] as const
/** Merged into the copied database, never copied beside it. */
const SQLITE_SIDE_SUFFIXES = ['-wal', '-shm', '-journal'] as const
export const isLockFile = (name: string): boolean =>
  name === 'process-lock.sqlite' || LOCK_SUFFIXES.some(suffix => name.endsWith(suffix))
export const isSqliteSideFile = (name: string): boolean =>
  SQLITE_SIDE_SUFFIXES.some(suffix => name.endsWith(suffix))

export const CLEANED_MARKER = '.viewer-cleaned.json'
const CLEANER_SCHEMA_VERSION = 1
const CLEANER = 'vis2-collect'

export const REPORT_FILE = 'report.json'
const RUN_ID_FIELDS: ReadonlySet<string> = new Set(['runId', 'run_id'])

/** Whether `text` is JSON with this run's ID in a `runId` or `run_id` field, however deep. */
export function namesRun(text: string, runId: string): boolean {
  if (!text.includes(runId)) return false
  let report: unknown
  try {
    report = JSON.parse(text)
  } catch {
    return false // cut short or still being written: it names no run yet
  }
  const open = [report]
  for (let value = open.pop(); value !== undefined; value = open.pop()) {
    if (value === null || typeof value !== 'object') continue
    for (const [name, inner] of Object.entries(value)) {
      if (inner === runId && RUN_ID_FIELDS.has(name)) return true
      if (inner !== null && typeof inner === 'object') open.push(inner)
    }
  }
  return false
}

export const isPlain = (path: string, kind: 'file' | 'dir'): boolean => {
  const stat = lstatSync(path, { throwIfNoEntry: false })
  return stat !== undefined && (kind === 'file' ? stat.isFile() : stat.isDirectory())
}

/** Open a regular file for `use`, refusing a symlink swapped in since the folder was listed. */
function withRegularFile<T>(path: string, use: (fd: number) => T): T {
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK)
  try {
    if (!fstatSync(fd).isFile()) throw new Error('not a regular file')
    return use(fd)
  } finally {
    closeSync(fd)
  }
}

/** Bytes of a regular file. */
export const readRegularFile = (path: string): Buffer =>
  withRegularFile(path, fd => readFileSync(fd))

/** Throws as {@link readRegularFile} would, without reading the file. */
export const checkRegularFile = (path: string): void => withRegularFile(path, () => {})

export function writeCleanedMarker(dir: string, runId: string, fromHost: string, at: string): void {
  const marker = {
    version: CLEANER_SCHEMA_VERSION,
    cleanedAt: at,
    runId,
    fromHost,
    cleaner: CLEANER,
  }
  writeFileSync(join(dir, CLEANED_MARKER), `${JSON.stringify(marker, null, 2)}\n`, {
    mode: 0o600,
    flag: 'wx',
  })
}

/** Whether `dir` is a copy of this run that was marked cleaned; a missing, damaged or other run's marker says no. */
export function isMarkedCleaned(dir: string, runId: string): boolean {
  const path = join(dir, CLEANED_MARKER)
  if (!existsSync(path)) return false
  let marker: Record<string, unknown> | null
  try {
    marker = JSON.parse(readRegularFile(path).toString('utf8')) as Record<string, unknown> | null
  } catch {
    return false // half-written: nothing vouches for this folder's text
  }
  return (
    marker?.version === CLEANER_SCHEMA_VERSION &&
    marker.runId === runId &&
    marker.cleaner === CLEANER &&
    typeof marker.cleanedAt === 'string'
  )
}

export function mkdirsUnder(root: string, relativeDir: string): void {
  let dir = root
  for (const part of relativeDir.split(sep)) {
    if (part === '' || part === '.') continue
    dir = join(dir, part)
    ownerOnlyDir(dir)
  }
}

function* walk(dir: string): Generator<{ path: string; name: string; kind: 'dir' | 'file' }> {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name)
    if (entry.isDirectory()) {
      yield { path, name: entry.name, kind: 'dir' }
      yield* walk(path)
    } else if (entry.isFile()) yield { path, name: entry.name, kind: 'file' }
    else throw new Error('the copy holds something other than files and folders')
  }
}

export function verifyCopy(dir: string, runId: string): void {
  if (!isPlain(join(dir, CLEANED_MARKER), 'file')) throw new Error('the copy is not marked cleaned')
  for (const { path, name, kind } of walk(dir)) {
    const denied =
      kind === 'dir' ? DENIED_DIRS.has(name) : isLockFile(name) || isSqliteSideFile(name)
    if (denied) throw new Error('the copy holds a file or folder that must stay behind')
    if ((lstatSync(path).mode & 0o077) !== 0) throw new Error('the copy is not owner-only')
  }
  const db = openReadOnlySqlite(join(dir, RUN_DB))
  try {
    const rows = db.prepare('SELECT id FROM runs').all()
    if (rows.length !== 1 || rows[0]!.id !== runId) throw new Error('the copy lacks its run')
  } finally {
    db.close()
  }
}

/** Where a report found late waits when the copy itself has already gone to the shared machine. */
export const lateReportPath = (runId: string): string => join('reports', `${runId}.json`)

/** Call with the collection lock held. `text` is clean already. */
export function placeReport(dest: string, runId: string, to: string, text: string): void {
  mkdirsUnder(dest, dirname(to))
  writeFileAtomic(join(dest, to), text, 0o600)
  updateRuns(dest, entry =>
    entry.runId === runId && entry.status === 'collected'
      ? { ...entry, reportFailure: undefined, hasReport: true }
      : entry,
  )
}
