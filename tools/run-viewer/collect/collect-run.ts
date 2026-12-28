/**
 * Collect one finished run folder into the runs folder the viewer reads: check it is finished, clean it with the run's
 * test logins, copy it, verify the copy, add it to the list. Collecting the same run again changes nothing.
 *
 * Two source layouts: Kovo's data folder itself, or a benchmark folder with result files beside `data/`. The copy always
 * has the data folder's layout with the result files next to the run database.
 *
 * The source is only ever read, and SQLite never opens a file in it. Text is cleaned in a private work folder on the
 * source machine, so the destination never holds uncleaned text, not even in staging.
 */
import {
  chmodSync,
  copyFileSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from 'node:path'
import type { DatabaseSync } from 'node:sqlite'
import { renameDurable, writeFileAtomic } from '../../../scripts/lib/atomic-write.mts'
import { loadRunPersonaKeyring } from '../../../src/server/boundary/custody/vault.ts'
import { kovoCredentialsDir } from '../../../src/server/core/config/kovo-paths.ts'
import { parseRunId } from '../../../src/server/core/ids/custody-ids.ts'
import { requireRedactionKeyring } from '../../../src/server/core/result/stage-result.ts'
import { type NamedSecret, redact, redactExactValues } from '../../../src/server/redact.ts'
import { verifyStoreSchema } from '../../../src/server/storage/store-facade-schema.ts'
import { openReadOnlySqlite } from '../../../src/server/storage/sqlite-read-only.ts'
import { Store } from '../../../src/server/store.ts'
import { isTerminalRunStatus } from '../../../src/shared/run-status.ts'
import {
  isCurrentFormat,
  type RecordedFacts,
  readRecordedFacts,
  recordedFacts,
  withFacts,
} from '../server/run-index.ts'
import {
  CollectionBusyError,
  type ManifestEntry,
  OLDER_FORMAT,
  ownerOnlyDir,
  readManifest,
  recordRun,
  updateRuns,
  type RunLabels,
  withCollectionLock,
} from './manifest.ts'
import {
  CLEANED_MARKER,
  type Cleaner,
  cleanFileText,
  cleanSqlite,
  cleanText,
  decodeText,
  readRegularFile,
  snapshotSqlite,
  writeCleanedMarker,
} from './redact-copy.ts'
import { findReportNaming, REPORT_FILE } from './run-report.ts'

export interface CollectRequest {
  readonly source: string
  readonly dest: string
  /** Name of the machine the run was made on. */
  readonly from: string
  /** Null: the folder must hold exactly one run. */
  readonly runId: string | null
  /** Null: not given. The start time always comes from the run; cost, result and version do unless given. */
  readonly labels: Omit<RunLabels, 'startedAt'>
  /** Folder for the private work copy; on disk, on the source machine. */
  readonly workRoot: string
}

export type CollectResult =
  | {
      readonly status: 'collected'
      readonly runId: string
      readonly path: string
      readonly omittedFiles: readonly string[]
    }
  | { readonly status: 'already_collected'; readonly runId: string; readonly path: string }
  /** Listed in the manifest with this reason, unless it is {@link OLDER_FORMAT}; `detail` is for the person running the command only. */
  | {
      readonly status: 'not_copied'
      readonly runId: string
      readonly reason: string
      readonly detail: string
    }
  /** Nothing copied and nothing listed: the run is not finished, or the request does not name one run. */
  | { readonly status: 'refused'; readonly runId: string | null; readonly reason: string }

const RUN_DB = 'kovo.sqlite'
const RESULT_FILES: ReadonlySet<string> = new Set([
  'summary.json',
  'leads.json',
  REPORT_FILE,
  'result.json',
  'confirmed-findings.jsonl',
  'kovo.sarif.json',
])
const REPORT_PREFIX = 'kovo-report-'
const REPORT_SUFFIXES = ['.md', '.json'] as const
/** Written by the benchmark runner once the run has returned. */
const RUN_ENDED_FILE = 'summary.json'

const DENIED_DIRS: ReadonlySet<string> = new Set([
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
const isLockFile = (name: string): boolean =>
  name === 'process-lock.sqlite' || LOCK_SUFFIXES.some(suffix => name.endsWith(suffix))
const isSqliteSideFile = (name: string): boolean =>
  SQLITE_SIDE_SUFFIXES.some(suffix => name.endsWith(suffix))
const SQLITE_MAGIC = Buffer.from('SQLite format 3\0')

const messageOf = (error: unknown): string =>
  error instanceof Error ? error.message : String(error)

class Refusal extends Error {}

/** Whether a run in `source` is over: a paused one is once its benchmark has written the summary. */
export const hasEnded = (source: string, status: string): boolean =>
  isTerminalRunStatus(status) ||
  (status !== 'running' && isPlain(join(source, RUN_ENDED_FILE), 'file'))

/** A failure whose `reason` is safe to list: no path, no saved text. */
class NotCopied extends Error {
  readonly reason: string
  constructor(reason: string, cause: unknown) {
    super(messageOf(cause), { cause })
    this.reason = reason
  }
}

function attemptOr<T>(reason: string, fn: () => T): T {
  try {
    return fn()
  } catch (error) {
    if (error instanceof NotCopied || error instanceof Refusal) throw error
    throw new NotCopied(reason, error)
  }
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

const isPlain = (path: string, kind: 'file' | 'dir'): boolean => {
  const stat = lstatSync(path, { throwIfNoEntry: false })
  return stat !== undefined && (kind === 'file' ? stat.isFile() : stat.isDirectory())
}

function dataDirOf(source: string): string {
  for (const dir of [source, join(source, 'data')])
    if (isPlain(dir, 'dir') && isPlain(join(dir, RUN_DB), 'file')) return dir
  throw new Refusal('no run database in this folder')
}

/**
 * Whether the database lacks a table or column of the current format. One that only has more than this Kovo knows comes
 * from a newer Kovo and is not older.
 */
export function isOlderFormat(db: DatabaseSync): boolean {
  if (!isCurrentFormat(db)) return true
  try {
    verifyStoreSchema(db, 'read_only_snapshot')
    return false
  } catch (error) {
    const drift = messageOf(error)
    return drift.includes('missing table "') || drift.includes('missing column "')
  }
}

const olderFormat = (): NotCopied =>
  new NotCopied(OLDER_FORMAT, 'the run database lacks tables or columns of the current format')

interface RunFacts {
  readonly runId: string
  readonly projectId: string
  readonly status: string
  readonly startedAt: number | null
  readonly spentUsd: number | null
  readonly recorded: RecordedFacts
  /** The database holds other runs too. */
  readonly shared: boolean
  readonly sessionIds: ReadonlySet<string>
  readonly otherRunIds: readonly string[]
  readonly otherSessionIds: ReadonlySet<string>
}

/** `source`: the folder with the run's result files. */
function readRunFacts(dbPath: string, wanted: string | null, source: string): RunFacts {
  const db = openReadOnlySqlite(dbPath)
  try {
    if (!isCurrentFormat(db)) throw olderFormat()
    // `*`: a column this run's Kovo did not have yet reads as not recorded.
    const rows = db.prepare('SELECT * FROM runs').all()
    if (wanted === null && rows.length !== 1)
      throw new Refusal(`the folder holds ${rows.length} runs; name one with --run-id`)
    const row = wanted === null ? rows[0] : rows.find(({ id }) => id === wanted)
    const runId = parseRunId(row?.id)
    if (row === undefined || runId === null) throw new Refusal('the folder does not hold this run')
    const sessions = db.prepare('SELECT run_id, session_id FROM assignments').all()
    const sessionsOf = (own: boolean) =>
      new Set(sessions.filter(s => (s.run_id === runId) === own).map(s => String(s.session_id)))
    const number = (value: unknown) => (typeof value === 'number' ? value : null)
    return {
      runId,
      projectId: String(row.project_id),
      status: String(row.status),
      startedAt: number(row.created_at),
      spentUsd: number(row.spent_usd),
      recorded: recordedFacts(db, runId, source),
      shared: rows.length > 1,
      sessionIds: sessionsOf(true),
      otherRunIds: rows.map(({ id }) => String(id)).filter(id => id !== runId),
      otherSessionIds: sessionsOf(false),
    }
  } finally {
    db.close()
  }
}

/** The run's test logins, read in place: the work copy of the database is joined to the source's own logins folder. */
function loadLogins(work: string, dataDir: string, run: RunFacts): NamedSecret[] {
  const db = openReadOnlySqlite(join(work, RUN_DB))
  try {
    if (isOlderFormat(db)) throw olderFormat()
  } finally {
    db.close()
  }
  symlinkSync(kovoCredentialsDir(dataDir), kovoCredentialsDir(work), 'dir')
  const store = attemptOr(
    'run database is damaged or from a newer Kovo version',
    () => new Store(work, { readOnly: true }),
  )
  try {
    return attemptOr('logins could not be loaded', () =>
      requireRedactionKeyring(
        [loadRunPersonaKeyring(store, { id: run.runId, projectId: run.projectId })],
        'run collection',
      ),
    )
  } finally {
    store.close()
  }
}

interface SourceFile {
  readonly from: string
  /** Place in the copy. */
  readonly to: string
  /** `required`: a transcript or result the copy is incomplete without. */
  readonly need: 'required' | 'working'
}

/** Regular files under `dir`; symlinks, lock files, logins, lab data and source checkouts are never entered or listed. */
export function* workingFiles(dir: string, to: string): Generator<SourceFile> {
  if (!isPlain(dir, 'dir') || existsSync(join(dir, '.git'))) return
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const { name } = entry
    if (entry.isDirectory() && !DENIED_DIRS.has(name))
      yield* workingFiles(join(dir, name), join(to, name))
    else if (entry.isFile() && !isLockFile(name) && !isSqliteSideFile(name))
      yield { from: join(dir, name), to: join(to, name), need: 'working' }
  }
}

function* transcriptFiles(dataDir: string, run: RunFacts): Generator<SourceFile> {
  const dir = join(dataDir, 'agent-sessions')
  if (!isPlain(dir, 'dir')) return
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const { name } = entry
    const extension = ['.sqlite', '.jsonl', '.json'].find(suffix => name.endsWith(suffix))
    if (!entry.isFile() || extension === undefined) continue
    if (run.otherSessionIds.has(name.slice(0, -extension.length))) continue
    yield { from: join(dir, name), to: join('agent-sessions', name), need: 'required' }
  }
  yield* workingFiles(join(dir, run.runId), join('agent-sessions', run.runId))
}

function* resultFiles(source: string, workRoot: string, run: RunFacts): Generator<SourceFile> {
  // A report file is named after the first part of its run's ID.
  const others = run.otherRunIds.map(id => `${REPORT_PREFIX}${id.split('-')[0]}-`)
  for (const entry of readdirSync(source, { withFileTypes: true })) {
    const { name } = entry
    const isReport =
      name.startsWith(REPORT_PREFIX) && REPORT_SUFFIXES.some(suffix => name.endsWith(suffix))
    if (!entry.isFile() || !(isReport || RESULT_FILES.has(name))) continue
    if (others.some(prefix => name.startsWith(prefix))) continue
    yield { from: join(source, name), to: name, need: 'required' }
  }
  if (existsSync(join(source, REPORT_FILE))) return
  const above = findReportNaming(source, run.runId, workRoot)
  if (above !== null) yield { from: above, to: REPORT_FILE, need: 'required' }
}

function writeOwnerOnly(path: string, bytes: Uint8Array | string): void {
  writeFileSync(path, bytes, { mode: 0o600, flag: 'wx' })
  chmodSync(path, 0o600)
}

function mkdirsUnder(root: string, relativeDir: string): void {
  let dir = root
  for (const part of relativeDir.split(sep)) {
    if (part === '' || part === '.') continue
    dir = join(dir, part)
    ownerOnlyDir(dir)
  }
}

/** Clean one source file into `staging`; false when it holds something that cannot be cleaned. */
function stageFile(file: SourceFile, staging: string, work: string, cleaner: Cleaner): boolean {
  if (redactExactValues(file.to, cleaner.secrets) !== file.to) return false
  const target = join(staging, file.to)
  const bytes = readRegularFile(file.from)
  if (bytes.subarray(0, SQLITE_MAGIC.length).equals(SQLITE_MAGIC)) {
    const copy = join(mkdtempSync(join(work, 'db-')), 'copy.sqlite')
    snapshotSqlite(file.from, copy)
    cleanSqlite(copy, cleaner, null)
    mkdirsUnder(staging, dirname(file.to))
    copyFileSync(copy, target)
    chmodSync(target, 0o600)
    rmSync(dirname(copy), { recursive: true })
    return true
  }
  const text = decodeText(bytes)
  if (text === null) return false
  mkdirsUnder(staging, dirname(file.to))
  writeOwnerOnly(target, cleanFileText(text, cleaner))
  return true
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

interface Places {
  readonly source: string
  readonly dataDir: string
  readonly workRoot: string
}

/** Build the cleaned copy in `staging`; returns the working files left behind. */
function stageRun(
  staging: string,
  work: string,
  places: Places,
  run: RunFacts,
  cleaner: Cleaner,
): string[] {
  const omitted: string[] = []
  const files = [
    ...transcriptFiles(places.dataDir, run),
    ...workingFiles(join(places.dataDir, 'scratch', run.runId), join('scratch', run.runId)),
    ...workingFiles(join(places.dataDir, 'artifacts', run.runId), join('artifacts', run.runId)),
    ...resultFiles(places.source, places.workRoot, run),
  ]
  for (const file of files) {
    if (stageFile(file, staging, work, cleaner)) continue
    if (file.need === 'required')
      throw new Error('a transcript or result file is not readable text')
    omitted.push(redactExactValues(file.to, cleaner.secrets))
  }
  cleanSqlite(join(work, RUN_DB), cleaner, run.shared ? run.runId : null)
  copyFileSync(join(work, RUN_DB), join(staging, RUN_DB))
  chmodSync(join(staging, RUN_DB), 0o600)
  return omitted
}

function labelsOf(request: CollectRequest, run: RunFacts | null, clean: (text: string) => string) {
  const text = (value: string | null) => (value === null ? null : clean(value))
  const { benchmark, app, kovoVersion, result, costUsd, plantedFlawFound } = request.labels
  return {
    benchmark: text(benchmark),
    app: text(app),
    kovoVersion: text(kovoVersion ?? run?.recorded.kovoVersion ?? null),
    result: text(result ?? run?.recorded.result ?? null),
    costUsd: costUsd ?? run?.spentUsd ?? null,
    startedAt: run?.startedAt ?? null,
    ...(plantedFlawFound == null ? {} : { plantedFlawFound }),
  }
}

/** Call with the collection lock held. */
function recordNotCopied(
  dest: string,
  request: CollectRequest,
  runId: string,
  run: RunFacts | null,
  failure: NotCopied,
): CollectResult {
  const { reason } = failure
  const listed = readManifest(dest).runs[runId]
  if (listed?.status === 'collected')
    return { status: 'already_collected', runId, path: join(dest, 'runs', runId) }
  const isListed =
    listed?.status === 'not_copied' && listed.reason === reason && listed.from === request.from
  if (reason !== OLDER_FORMAT && !isListed)
    recordRun(dest, {
      status: 'not_copied',
      runId,
      from: request.from,
      ...labelsOf(request, run, text => redact(text)),
      reason,
      recordedAt: new Date().toISOString(),
    })
  return { status: 'not_copied', runId, reason, detail: redact(failure.message) }
}

const cleanerFor = ({ runId, sessionIds }: RunFacts, secrets: readonly NamedSecret[]): Cleaner => ({
  secrets,
  // Kovo names an agent by its transcript, or as `<run ID>:<agent>`.
  isOwnId: value => value === runId || value.startsWith(`${runId}:`) || sessionIds.has(value),
})

/** Call with the collection lock held, so whatever is in staging was left by a collection that died. */
function deliver(
  dest: string,
  request: CollectRequest,
  work: string,
  places: Places,
  run: RunFacts,
  secrets: readonly NamedSecret[],
): CollectResult {
  const { runId } = run
  const path = join(dest, 'runs', runId)
  const cleaner = cleanerFor(run, secrets)
  const entry = (
    collectedAt: string,
    omittedFiles: string[],
    hasReport: boolean,
  ): ManifestEntry => ({
    status: 'collected',
    runId,
    from: request.from,
    ...labelsOf(request, run, text => cleanText(text, cleaner)),
    collectedAt,
    omittedFiles,
    ...(hasReport && { hasReport }),
  })
  const stagingRoot = join(dest, '.staging')
  rmSync(stagingRoot, { recursive: true, force: true })
  ownerOnlyDir(stagingRoot)
  try {
    const staging = mkdtempSync(join(stagingRoot, `${runId}-`))
    const omitted = stageRun(staging, work, places, run, cleaner)
    const at = new Date().toISOString()
    writeCleanedMarker(staging, runId, request.from, at)
    chmodSync(join(staging, CLEANED_MARKER), 0o600)
    verifyCopy(staging, runId)
    ownerOnlyDir(join(dest, 'runs'))
    renameDurable(staging, path)
    recordRun(dest, entry(at, omitted, existsSync(join(path, REPORT_FILE))))
    return { status: 'collected', runId, path, omittedFiles: omitted }
  } finally {
    rmSync(stagingRoot, { recursive: true, force: true })
  }
}

/** The run's copy is in place: list it if the collection that made it died before it could. */
function alreadyCollected(dest: string, request: CollectRequest, run: RunFacts): CollectResult {
  const { runId } = run
  const path = join(dest, 'runs', runId)
  if (readManifest(dest).runs[runId]?.status !== 'collected') {
    verifyCopy(path, runId)
    recordRun(dest, {
      status: 'collected',
      runId,
      from: request.from,
      ...labelsOf(request, run, text => redact(text)),
      collectedAt: new Date().toISOString(),
      omittedFiles: [],
    })
  }
  return { status: 'already_collected', runId, path }
}

function collectInto(dest: string, source: string, request: CollectRequest, work: string) {
  const dataDir = dataDirOf(source)
  const places = { source, dataDir, workRoot: realTarget(request.workRoot) }
  const workDb = join(work, RUN_DB)
  try {
    const run = attemptOr('run database could not be read', () => {
      snapshotSqlite(join(dataDir, RUN_DB), workDb)
      return readRunFacts(workDb, request.runId, source)
    })
    if (!hasEnded(source, run.status))
      return refusal(run.runId, `the run is not finished (${run.status})`)
    return withCollectionLock(dest, () => {
      if (existsSync(join(dest, 'runs', run.runId))) return alreadyCollected(dest, request, run)
      try {
        const secrets = loadLogins(work, dataDir, run)
        return attemptOr('the copy failed', () =>
          deliver(dest, request, work, places, run, secrets),
        )
      } catch (error) {
        if (!(error instanceof NotCopied)) throw error
        return recordNotCopied(dest, request, run.runId, run, error)
      }
    })
  } catch (error) {
    if (!(error instanceof NotCopied)) throw error
    const { runId } = request
    if (runId === null) {
      const hint = error.reason === OLDER_FORMAT ? '' : '; name the run with --run-id to list it'
      return refusal(null, `${error.reason}${hint}`)
    }
    return withCollectionLock(dest, () => recordNotCopied(dest, request, runId, null, error))
  }
}

const refusal = (runId: string | null, reason: string): CollectResult => ({
  status: 'refused',
  runId,
  reason,
})

export function collectRun(request: CollectRequest): CollectResult {
  if (request.from.trim() === '') return refusal(request.runId, 'the source machine has no name')
  if (request.runId !== null && parseRunId(request.runId) === null)
    return refusal(null, 'this is not a run ID')
  if (!existsSync(request.source)) return refusal(request.runId, 'the source folder does not exist')
  const source = realpathSync(request.source)
  const dest = realTarget(request.dest)
  if (isInside(source, dest) || isInside(dest, source))
    return refusal(request.runId, 'the source and destination folders overlap')
  if (isInside(source, realTarget(request.workRoot)))
    return refusal(request.runId, 'the work folder is inside the source folder')
  mkdirSync(request.workRoot, { recursive: true, mode: 0o700 })
  const work = mkdtempSync(join(request.workRoot, 'kovo-collect-'))
  try {
    return collectInto(dest, source, request, work)
  } catch (error) {
    if (error instanceof Refusal || error instanceof CollectionBusyError)
      return refusal(request.runId, error.message)
    throw error
  } finally {
    // Removes the link to the logins folder, never what it points at.
    rmSync(work, { recursive: true, force: true })
  }
}

/** Where a report found late waits when the copy itself has already gone to the shared machine. */
export const lateReportPath = (runId: string): string => join('reports', `${runId}.json`)

/**
 * Add the report of a run that was collected without one, cleaned like the rest: to its copy, or when that is no longer
 * here, at {@link lateReportPath}. The copy is not made again. Returns whether there was a report to add.
 */
export function addLateReport({
  source,
  dest,
  runId,
  workRoot,
}: Pick<CollectRequest, 'source' | 'dest' | 'workRoot'> & { readonly runId: string }): boolean {
  const from = findReportNaming(realpathSync(source), runId, realTarget(workRoot))
  if (from === null) return false
  mkdirSync(workRoot, { recursive: true, mode: 0o700 })
  const work = mkdtempSync(join(workRoot, 'kovo-report-'))
  try {
    const dataDir = dataDirOf(source)
    snapshotSqlite(join(dataDir, RUN_DB), join(work, RUN_DB))
    const run = readRunFacts(join(work, RUN_DB), runId, source)
    const cleaner = cleanerFor(run, loadLogins(work, dataDir, run))
    const text = decodeText(readRegularFile(from))
    if (text === null) throw new Error('the report is not readable text')
    const cleaned = cleanFileText(text, cleaner)
    withCollectionLock(dest, () => {
      const copy = join('runs', runId)
      const to = existsSync(join(dest, copy)) ? join(copy, REPORT_FILE) : lateReportPath(runId)
      placeReport(dest, runId, to, cleaned)
    })
    return true
  } finally {
    rmSync(work, { recursive: true, force: true })
  }
}

/** Call with the collection lock held. `text` is clean already. */
export function placeReport(dest: string, runId: string, to: string, text: string): void {
  mkdirsUnder(dest, dirname(to))
  writeFileAtomic(join(dest, to), text, 0o600)
  updateRuns(dest, entry =>
    entry.runId === runId && entry.status === 'collected' ? { ...entry, hasReport: true } : entry,
  )
}

export interface ReindexReport {
  readonly updated: number
  readonly unchanged: number
  /** Run IDs of the copies whose database could not be read. */
  readonly unreadable: readonly string[]
}

/**
 * Whether Kovo worded `result` itself: its wordings all start with the run's status. Any other text was given by hand
 * (`--result`), and no copy records it.
 */
const isOwnWording = (result: string, recorded: string): boolean =>
  result.split(' · ')[0] === recorded.split(' · ')[0]

/** `entry` without a result Kovo can word anew from `facts`, so that {@link withFacts} fills in today's wording. */
function withoutStaleResult<Entry extends ManifestEntry>(entry: Entry, facts: RecordedFacts): Entry {
  const { result } = entry
  if (result === null || facts.result === null || result === facts.result) return entry
  return isOwnWording(result, facts.result) ? { ...entry, result: null } : entry
}

/**
 * Bring the results in the list up to date with the copies, and fill in the versions it lacks. What only the list holds (a
 * result, version or cost given by hand, a benchmark's verdict) stays, and so do the copies.
 */
export function reindexRuns(dest: string, workRoot: string): ReindexReport {
  return withCollectionLock(dest, () => {
    const unreadable: string[] = []
    let unchanged = 0
    const updated = updateRuns(dest, entry => {
      if (entry.status !== 'collected') return entry
      let next = entry
      try {
        const facts = readRecordedFacts(join(dest, 'runs', entry.runId), entry.runId, workRoot)
        next = withFacts(withoutStaleResult(entry, facts), facts)
      } catch {
        unreadable.push(entry.runId)
        return entry
      }
      if (next === entry) unchanged += 1
      return next
    })
    return { updated, unchanged, unreadable }
  })
}
