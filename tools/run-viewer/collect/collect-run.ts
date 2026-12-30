/**
 * Collect one finished run folder into the runs folder the viewer reads: check it is finished, clean it with the run's
 * test logins, copy it, verify the copy, add it to the list. Collecting the same run again changes nothing.
 *
 * Two source layouts: Kovo's data folder itself, or a benchmark folder with result files beside `data/`. The copy always
 * has the data folder's layout with the result files next to the run database.
 *
 * The source is only ever read, and SQLite never changes a file in it. Whatever can be known to fail (logins that do not
 * load, a file that may not be read) is looked at in place first, before the whole database is copied. Text is cleaned in a private work folder on the
 * source machine, so the destination never holds uncleaned text, not even in staging.
 */
import {
  chmodSync,
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { dirname, join } from 'node:path'
import type { DatabaseSync } from 'node:sqlite'
import { renameDurable } from '../../../scripts/lib/atomic-write.mts'
import { kovoCredentialsDir } from '../../../src/server/core/config/kovo-paths.ts'
import { parseRunId } from '../../../src/server/core/ids/custody-ids.ts'
import { RedactionUnavailableError } from '../../../src/server/core/result/stage-result.ts'
import { type NamedSecret, redact, redactExactValues } from '../../../src/server/redact.ts'
import { verifyStoreSchema } from '../../../src/server/storage/store-facade-schema.ts'
import { openReadOnlySqlite } from '../../../src/server/storage/sqlite-read-only.ts'
import { isTerminalRunStatus } from '../../../src/shared/run-status.ts'
import {
  hasColumns,
  isCurrentFormat,
  type RecordedFacts,
  readRecordedFacts,
  recordedFacts,
  withFacts,
} from '../server/run-index.ts'
import { openUntouched } from '../server/open-untouched.ts'
import { LOGIN_COLUMNS, loadRunLogins } from '../server/run-logins.ts'
import {
  type FailureStamp,
  isSameStamp,
  isUnchanged,
  type SourceState,
  sourceState,
  stampOf,
} from './failure-stamp.ts'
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
import { isInside, realTarget } from './destination.ts'
import {
  type Cleaner,
  cleanFileText,
  cleanSqlite,
  cleanText,
  decodeText,
  snapshotSqlite,
} from './redact-copy.ts'
import {
  checkRegularFile,
  CLEANED_MARKER,
  DENIED_DIRS,
  isLockFile,
  isPlain,
  isSqliteSideFile,
  lateReportPath,
  mkdirsUnder,
  placeReport,
  readRegularFile,
  REPORT_FILE,
  RUN_DB,
  verifyCopy,
  writeCleanedMarker,
} from './run-copy.ts'
import { findReportNaming } from './run-report.ts'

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

const SQLITE_MAGIC = Buffer.from('SQLite format 3\0')

const messageOf = (error: unknown): string =>
  error instanceof Error ? error.message : String(error)

class Refusal extends Error {}

/** Whether a run in `source` is over: a paused one is once its benchmark has written the summary. */
export const hasEnded = (source: string, status: string): boolean =>
  isTerminalRunStatus(status) ||
  (status !== 'running' && isPlain(join(source, RUN_ENDED_FILE), 'file'))

const pathIn = (error: unknown): string | null =>
  error instanceof Error && 'path' in error && typeof error.path === 'string' ? error.path : null

/** A failure whose `reason` is safe to list: no path, no saved text. */
class NotCopied extends Error {
  readonly reason: string
  /** The file or folder it stopped at, when that is known. */
  readonly blockedBy: string | null
  constructor(reason: string, cause: unknown, file: string | null = null) {
    super(messageOf(cause), { cause })
    this.reason = reason
    this.blockedBy = pathIn(cause) ?? file
  }
}

/** `file`: the one `fn` is about. */
function attemptOr<T>(reason: string, fn: () => T, file: string | null = null): T {
  try {
    return fn()
  } catch (error) {
    if (error instanceof NotCopied || error instanceof Refusal) throw error
    throw new NotCopied(reason, error, file)
  }
}

const DB_UNREADABLE = 'run database could not be read'
const COPY_FAILED = 'the copy failed'

const MACHINE_ERRORS: ReadonlySet<unknown> = new Set([
  ...['ENOSPC', 'EDQUOT', 'EMFILE', 'ENFILE', 'ENOMEM', 'EIO', 'EROFS'],
])
/** SQLite's primary result codes BUSY, NOMEM, IOERR and FULL. */
const SQLITE_MACHINE_ERRORS: ReadonlySet<number> = new Set([5, 7, 10, 13])

/** Whether the machine failed rather than the run, such as a full disk: the same files may go through next time. */
function isMachineFailure(error: unknown): boolean {
  if (!(error instanceof Error)) return false
  if (error instanceof RedactionUnavailableError)
    return error.failures.some(({ transient }) => transient)
  if ('code' in error && MACHINE_ERRORS.has(error.code)) return true
  if ('errcode' in error && typeof error.errcode === 'number')
    // The low byte of an extended code is the primary one.
    return SQLITE_MACHINE_ERRORS.has(error.errcode & 0xff)
  return isMachineFailure(error.cause)
}

function dataDirOf(source: string): string {
  for (const dir of [source, join(source, 'data')])
    if (isPlain(dir, 'dir') && isPlain(join(dir, RUN_DB), 'file')) return dir
  throw new Refusal('no run database in this folder')
}

/**
 * Whether the database lacks a table or column that copying the run or showing it cannot do without. Anything else an
 * older Kovo did not have yet is no reason to leave the run behind: the pages read it as not recorded.
 */
export const isOlderFormat = (db: DatabaseSync): boolean =>
  !isCurrentFormat(db) || !hasColumns(db, { ...LOGIN_COLUMNS, projects: ['id'] })

const olderFormat = (): NotCopied =>
  new NotCopied(OLDER_FORMAT, 'the run database lacks tables or columns the viewer reads')

/**
 * Throws when the database has all this Kovo knows and more, or in another shape: a newer Kovo made it, and may keep its
 * logins where this one does not look.
 */
function refuseNewerFormat(db: DatabaseSync): void {
  try {
    verifyStoreSchema(db, 'read_only_snapshot')
  } catch (error) {
    const drift = messageOf(error)
    // It lacks something, so an older Kovo made it; whether it lacks too much is for `isOlderFormat` to say.
    if (drift.includes('missing table "') || drift.includes('missing column "')) return
    throw error
  }
}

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
function readRunFacts(db: DatabaseSync, wanted: string | null, source: string): RunFacts {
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
}

/** The run's test logins, read in place: `db`, the run's database or a copy, is joined to the source's logins folder. */
function loadLogins(db: DatabaseSync, dataDir: string, run: RunFacts): readonly NamedSecret[] {
  if (isOlderFormat(db)) throw olderFormat()
  attemptOr('run database is damaged or from a newer Kovo version', () => refuseNewerFormat(db))
  const { runId: id, projectId } = run
  return attemptOr('logins could not be loaded', () =>
    loadRunLogins(db, dataDir, { id, projectId }, 'run collection'),
  )
}

interface Snapshot {
  readonly run: RunFacts
  readonly secrets: readonly NamedSecret[]
}

/** Copy the run's database into `work`, and read from that copy alone what cleaning it takes. */
function takeSnapshot(work: string, { source, dataDir }: Places, runId: string): Snapshot {
  const copy = join(work, RUN_DB)
  attemptOr(DB_UNREADABLE, () => snapshotSqlite(join(dataDir, RUN_DB), copy))
  using db = attemptOr(DB_UNREADABLE, () => openReadOnlySqlite(copy))
  const run = attemptOr(DB_UNREADABLE, () => readRunFacts(db, runId, source))
  return { run, secrets: loadLogins(db, dataDir, run) }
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

const isNamedAfterLogin = ({ to }: SourceFile, secrets: readonly NamedSecret[]): boolean =>
  redactExactValues(to, secrets) !== to

/** Clean one source file into `staging`; false when it holds something that cannot be cleaned. */
function stageFile(file: SourceFile, staging: string, work: string, cleaner: Cleaner): boolean {
  if (isNamedAfterLogin(file, cleaner.secrets)) return false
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

interface Places {
  readonly source: string
  readonly dataDir: string
  readonly workRoot: string
}

const sourceFiles = ({ source, dataDir, workRoot }: Places, run: RunFacts): SourceFile[] => [
  ...transcriptFiles(dataDir, run),
  ...workingFiles(join(dataDir, 'scratch', run.runId), join('scratch', run.runId)),
  ...workingFiles(join(dataDir, 'artifacts', run.runId), join('artifacts', run.runId)),
  ...resultFiles(source, workRoot, run),
]

/** Throws when a file {@link stageRun} is going to read may not be read. */
function checkReadable(places: Places, run: RunFacts, secrets: readonly NamedSecret[]): void {
  for (const file of attemptOr(COPY_FAILED, () => sourceFiles(places, run)))
    if (!isNamedAfterLogin(file, secrets))
      attemptOr(COPY_FAILED, () => checkRegularFile(file.from), file.from)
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
  for (const file of sourceFiles(places, run)) {
    if (attemptOr(COPY_FAILED, () => stageFile(file, staging, work, cleaner), file.from)) continue
    if (file.need === 'required') {
      const why = 'a transcript or result file is not readable text'
      throw new NotCopied(COPY_FAILED, why, file.from)
    }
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
  stamp: FailureStamp | undefined,
): CollectResult {
  const { reason } = failure
  const listed = readManifest(dest).runs[runId]
  if (listed?.status === 'collected')
    return { status: 'already_collected', runId, path: join(dest, 'runs', runId) }
  const earlier =
    listed?.status === 'not_copied' && listed.reason === reason && listed.from === request.from
      ? listed
      : null
  if (reason !== OLDER_FORMAT && !(earlier && isSameStamp(earlier.failure, stamp)))
    recordRun(dest, {
      status: 'not_copied',
      runId,
      from: request.from,
      ...labelsOf(request, run, text => redact(text)),
      reason,
      recordedAt: earlier?.recordedAt ?? new Date().toISOString(),
      failure: stamp,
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

const stateOf = (dataDir: string): SourceState =>
  sourceState(join(dataDir, RUN_DB), kovoCredentialsDir(dataDir))

/** What a sweep says of a failure it did not try again. */
export const UNCHANGED = 'nothing it failed on has changed since'

/** Whether collecting the run in `dataDir` again would only fail as it did before. */
export const isUnchangedIn = (dataDir: string, failed: FailureStamp): boolean =>
  isUnchanged(failed, join(dataDir, RUN_DB), kovoCredentialsDir(dataDir))

/** None for a machine's failure, and for one at a path that would itself have to be cleaned: both are tried again. */
function stampFor(
  failure: NotCopied,
  before: SourceState,
  secrets: readonly NamedSecret[],
): FailureStamp | undefined {
  const { blockedBy } = failure
  if (isMachineFailure(failure)) return undefined
  if (blockedBy !== null && redact(blockedBy, secrets) !== blockedBy) return undefined
  return stampOf(before, blockedBy)
}

function collectInto(dest: string, source: string, request: CollectRequest, work: string) {
  const dataDir = dataDirOf(source)
  const places = { source, dataDir, workRoot: realTarget(request.workRoot) }
  const before = stateOf(dataDir)
  const isCopied = ({ runId }: RunFacts) => existsSync(join(dest, 'runs', runId))
  const notFinished = ({ runId, status }: RunFacts) =>
    refusal(runId, `the run is not finished (${status})`)
  let run: RunFacts | null = null
  let secrets: readonly NamedSecret[] = []
  try {
    {
      using opened = attemptOr(DB_UNREADABLE, () =>
        openUntouched(join(dataDir, RUN_DB), places.workRoot),
      )
      const found = attemptOr(DB_UNREADABLE, () => readRunFacts(opened.db, request.runId, source))
      run = found
      if (!hasEnded(source, found.status)) return notFinished(found)
      if (isCopied(found))
        return withCollectionLock(dest, () => alreadyCollected(dest, request, found))
      secrets = loadLogins(opened.db, dataDir, found)
      checkReadable(places, found, secrets)
    }
    // Only what the copy itself says counts from here on, should the run have changed since.
    const copied = takeSnapshot(work, places, run.runId)
    run = copied.run
    secrets = copied.secrets
    if (!hasEnded(source, copied.run.status)) return notFinished(copied.run)
    return withCollectionLock(dest, () =>
      isCopied(copied.run)
        ? alreadyCollected(dest, request, copied.run)
        : attemptOr(COPY_FAILED, () =>
            deliver(dest, request, work, places, copied.run, copied.secrets),
          ),
    )
  } catch (error) {
    if (!(error instanceof NotCopied)) throw error
    const runId = run?.runId ?? request.runId
    if (runId === null) {
      const hint = error.reason === OLDER_FORMAT ? '' : '; name the run with --run-id to list it'
      return refusal(null, `${error.reason}${hint}`)
    }
    const stamp = stampFor(error, before, secrets)
    return withCollectionLock(dest, () => recordNotCopied(dest, request, runId, run, error, stamp))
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
    rmSync(work, { recursive: true, force: true })
  }
}

/**
 * Add the report of a run that was collected without one, cleaned like the rest: to its copy, or when that is no longer
 * here, at {@link lateReportPath}. The copy is not made again. Returns whether there was a report to add, and throws when it
 * could not be. `failed` is what the list says of an earlier failure: it is not repeated until something has changed.
 */
export function addLateReport({
  source,
  dest,
  runId,
  workRoot,
  failed,
}: Pick<CollectRequest, 'source' | 'dest' | 'workRoot'> & {
  readonly runId: string
  readonly failed: FailureStamp | undefined
}): boolean {
  const from = findReportNaming(realpathSync(source), runId, realTarget(workRoot))
  if (from === null) return false
  const dataDir = dataDirOf(source)
  if (failed?.blockedBy?.path === from && isUnchangedIn(dataDir, failed))
    throw new Error(UNCHANGED)
  const before = stateOf(dataDir)
  let secrets: readonly NamedSecret[] = []
  mkdirSync(workRoot, { recursive: true, mode: 0o700 })
  const work = mkdtempSync(join(workRoot, 'kovo-report-'))
  try {
    const text = decodeText(readRegularFile(from))
    if (text === null) throw new Error('the report is not readable text')
    {
      using opened = openUntouched(join(dataDir, RUN_DB), workRoot)
      secrets = loadLogins(opened.db, dataDir, readRunFacts(opened.db, runId, source))
    }
    const copied = takeSnapshot(work, { source, dataDir, workRoot }, runId)
    secrets = copied.secrets
    const cleaned = cleanFileText(text, cleanerFor(copied.run, secrets))
    withCollectionLock(dest, () => {
      const copy = join('runs', runId)
      const to = existsSync(join(dest, copy)) ? join(copy, REPORT_FILE) : lateReportPath(runId)
      placeReport(dest, runId, to, cleaned)
    })
    return true
  } catch (error) {
    if (error instanceof CollectionBusyError) throw error
    // Always about this report, so that another one is tried.
    const failure = new NotCopied('the report could not be added', messageOf(error), from)
    const stamp = isMachineFailure(error) ? undefined : stampFor(failure, before, secrets)
    withCollectionLock(dest, () =>
      updateRuns(dest, entry =>
        entry.runId === runId && entry.status === 'collected'
          ? { ...entry, reportFailure: stamp }
          : entry,
      ),
    )
    throw error
  } finally {
    rmSync(work, { recursive: true, force: true })
  }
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
