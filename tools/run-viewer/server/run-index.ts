/**
 * The runs found in the given root folders. A root may be Kovo's data folder (one database, many runs), a benchmark cell
 * holding `data/`, a folder of such folders, or the collect command's destination (`manifest.json` and `runs/<run ID>`).
 *
 * Listing reads the manifest, each run database's `runs` table and, for a copy listed without a result or version, its
 * confirmed findings, recorded Kovo version and `summary.json`; never a transcript. What a database said is kept until its files change.
 *
 * A refresh between two full looks checks only what can have news: the folders that hold the runs, the lists of copies,
 * and the runs still being written.
 */
import { existsSync, readdirSync, statSync } from 'node:fs'
import { basename, join, resolve } from 'node:path'
import type { DatabaseSync } from 'node:sqlite'
import { z } from 'zod'
import { id } from '../../../src/domain/primitives.ts'
import { redact } from '../../../src/server/redact.ts'
import { type Manifest, type ManifestEntry, manifestPath, readManifest } from '../collect/manifest.ts'
import { readRegularFile } from '../collect/redact-copy.ts'
import type { DiskReserve, FoundRuns, RunRow, RunState } from '../shared.ts'
import { databaseStamp, openUntouched } from './open-untouched.ts'

const RUN_DB = 'kovo.sqlite'
export const runDbOf = (dataDir: string): string => join(dataDir, RUN_DB)

/** What the pages cannot do without. A run whose database lacks any of it is in an older format. */
const CORE_COLUMNS = {
  runs: ['id', 'project_id', 'status', 'created_at'],
  events: ['id', 'run_id', 'kind', 'detail'],
  assignments: ['run_id', 'session_id'],
} as const

export function columnsOf(db: DatabaseSync, table: string): ReadonlySet<string> {
  const rows = db.prepare('SELECT name FROM pragma_table_info(?)').all(table)
  return new Set(rows.map(({ name }) => String(name)))
}

/** Whether the database has all of these columns, given by table. */
export const hasColumns = (
  db: DatabaseSync,
  needed: Readonly<Record<string, readonly string[]>>,
): boolean =>
  Object.entries(needed).every(([table, names]) => {
    const columns = columnsOf(db, table)
    return names.every(name => columns.has(name))
  })

/** Whether the database has everything the pages cannot do without. */
export const isCurrentFormat = (db: DatabaseSync): boolean => hasColumns(db, CORE_COLUMNS)

export interface FoundRun {
  readonly row: RunRow
  /** The folder holding the run's database; null when there is none to open. */
  readonly dataDir: string | null
  /** Working files the collect command left behind. */
  readonly omittedFiles: readonly string[]
}

const textOrNull = (value: unknown): string | null =>
  typeof value === 'string' && value !== '' ? redact(value) : null
const numberOrNull = (value: unknown): number | null => (typeof value === 'number' ? value : null)

const UNKNOWN = {
  ...{ startedAt: null, benchmark: null, app: null, kovoVersion: null, result: null },
  ...{ costUsd: null, from: null },
} as const

function readRuns(db: DatabaseSync, dataDir: string, folder: string): RunRow[] {
  const runColumns = columnsOf(db, 'runs')
  const isCurrent = isCurrentFormat(db)
  const projectColumns = columnsOf(db, 'projects')
  const names = new Map(
    projectColumns.has('id') && projectColumns.has('name')
      ? db
          .prepare('SELECT id, name FROM projects')
          .all()
          .map(project => [project.id, textOrNull(project.name)] as const)
      : [],
  )
  const wanted = ['id', 'project_id', 'status', 'created_at', 'spent_usd']
  const present = wanted.filter(column => runColumns.has(column))
  if (!runColumns.has('id'))
    return [{ key: dataDir, runId: null, folder, ...UNKNOWN, state: { kind: 'older_format' } }]
  return db
    .prepare(`SELECT ${present.join(', ')} FROM runs`)
    .all()
    .map((run): RunRow => {
      const runId = id.safeParse(run.id)
      const state: RunState = !isCurrent
        ? { kind: 'older_format' }
        : runId.success
          ? { kind: 'open', running: run.status === 'running' }
          : { kind: 'damaged', reason: 'the run has no valid ID' }
      return {
        ...UNKNOWN,
        key: `${dataDir} ${String(run.id)}`,
        runId: runId.success ? runId.data : null,
        folder,
        startedAt: numberOrNull(run.created_at),
        app: names.get(run.project_id ?? null) ?? null,
        result: textOrNull(run.status),
        costUsd: numberOrNull(run.spent_usd),
        state,
      }
    })
}

/** What a run's own files say about it. Null: not recorded. */
export interface RecordedFacts {
  readonly result: string | null
  readonly kovoVersion: string | null
}
const NO_FACTS: RecordedFacts = { result: null, kovoVersion: null }

/** The parts of the benchmark runner's `summary.json` used here; one with another type counts as absent. */
const summaryFacts = z.object({
  runId: z.string().optional().catch(undefined),
  tierCounts: z
    .object({
      tier1Proved: z.number(),
      tier2LiveVerified: z.number(),
      tier3SourceEvidenced: z.number().optional().catch(undefined),
    })
    .optional()
    .catch(undefined),
  kovoVersion: z.string().optional().catch(undefined),
  gitSha: z.string().optional().catch(undefined),
})
const summaryPath = (dir: string): string => join(dir, 'summary.json')

/** Null when there is no readable summary: it only adds to what the database says. A link is not followed. */
function readSummary(dir: string): z.output<typeof summaryFacts> | null {
  try {
    return summaryFacts.parse(JSON.parse(readRegularFile(summaryPath(dir)).toString('utf8')))
  } catch {
    return null
  }
}

/** A benchmark that could not ask git writes `unknown`. */
const versionOrNull = (value: unknown): string | null =>
  value === 'unknown' ? null : textOrNull(value)

const effectiveConfig = z.object({ kovoVersion: z.string() })

/** The version Kovo itself recorded when the run started; null for a run made before it did. */
function recordedVersion(db: DatabaseSync, runId: string): string | null {
  const columns = columnsOf(db, 'events')
  if (!['run_id', 'kind', 'detail'].every(column => columns.has(column))) return null
  const event = db
    .prepare("SELECT detail FROM events WHERE run_id = ? AND kind = 'run.effective_config' LIMIT 1")
    .get(runId)
  if (typeof event?.detail !== 'string') return null
  try {
    return versionOrNull(effectiveConfig.parse(JSON.parse(event.detail)).kovoVersion)
  } catch {
    return null // recorded without a version, or damaged: the other records may name one
  }
}

/** The commit in `benchmark_runs`, whose rows do not name their run: used only when there is one of each. */
function benchmarkCommit(db: DatabaseSync, runCount: number): string | null {
  if (runCount !== 1 || !columnsOf(db, 'benchmark_runs').has('git_sha')) return null
  const rows = db.prepare('SELECT git_sha FROM benchmark_runs LIMIT 2').all()
  return rows.length === 1 ? versionOrNull(rows[0]!.git_sha) : null
}

/**
 * How the run ended, what it confirmed and which Kovo made it, as recorded in its database and in the `summary.json` in
 * `resultDir`. A folder's name never counts as a record.
 */
export function recordedFacts(db: DatabaseSync, runId: string, resultDir: string): RecordedFacts {
  const runCount = Number(db.prepare('SELECT count(*) AS n FROM runs').get()?.n)
  const run = db.prepare('SELECT status FROM runs WHERE id = ?').get(runId)
  if (run === undefined) return NO_FACTS
  const found = readSummary(resultDir)
  // A summary that names no run can only be about the folder's one run.
  const isOwn = found?.runId === undefined ? runCount === 1 : found.runId === runId
  const summary = isOwn ? found : null
  const kovoVersion =
    recordedVersion(db, runId) ??
    versionOrNull(summary?.kovoVersion) ??
    versionOrNull(summary?.gitSha) ??
    benchmarkCommit(db, runCount)

  const status = textOrNull(run.status)
  const findings = columnsOf(db, 'findings')
  if (status === null || !findings.has('run_id') || !findings.has('status'))
    return { result: status, kovoVersion }
  const confirmed = Number(
    db
      .prepare("SELECT count(*) AS n FROM findings WHERE run_id = ? AND status = 'confirmed'")
      .get(runId)?.n,
  )
  const {
    tier1Proved = 0,
    tier2LiveVerified = 0,
    tier3SourceEvidenced = 0,
  } = summary?.tierCounts ?? {}
  const parts = [status, `${confirmed} confirmed`]
  // Tier 1 is the confirmed findings, so it says something new only when the report counted differently.
  if (tier1Proved > 0 && tier1Proved !== confirmed) parts.push(`${tier1Proved} in Tier 1`)
  const flaws = (count: number) => (count === 1 ? '1 flaw' : `${count} flaws`)
  if (tier2LiveVerified > 0) parts.push(`${flaws(tier2LiveVerified)} seen live (advisory)`)
  if (tier3SourceEvidenced > 0) parts.push(`${flaws(tier3SourceEvidenced)}, source only (advisory)`)
  return { result: parts.join(' · '), kovoVersion }
}

/** {@link recordedFacts} of a collected copy, whose result files are next to its database. */
export function readRecordedFacts(dataDir: string, runId: string, workRoot: string): RecordedFacts {
  using opened = openUntouched(runDbOf(dataDir), workRoot)
  return recordedFacts(opened.db, runId, dataDir)
}

/** `entry` with its gaps filled; the same object when `facts` fills none. */
export function withFacts<Entry extends ManifestEntry>(entry: Entry, facts: RecordedFacts): Entry {
  const result = entry.result ?? facts.result
  const kovoVersion = entry.kovoVersion ?? facts.kovoVersion
  if (result === entry.result && kovoVersion === entry.kovoVersion) return entry
  return { ...entry, result, kovoVersion }
}

function manifestRow(root: string, entry: ManifestEntry, state: RunState): RunRow {
  const { runId, from, startedAt, benchmark, app, kovoVersion, result, costUsd } = entry
  return {
    ...{ key: `${root} ${runId}`, runId, folder: runId, from, startedAt, benchmark, app },
    ...{ kovoVersion, result, costUsd, state, plantedFlawFound: entry.plantedFlawFound ?? null },
  }
}

export function subfolders(dir: string): string[] {
  if (!existsSync(dir)) return []
  return readdirSync(dir, { withFileTypes: true })
    .filter(entry => entry.isDirectory() && !entry.name.startsWith('.'))
    .map(entry => join(dir, entry.name))
}

/** Where `folder` keeps its run database: itself, or `data/` beside a benchmark's result files. */
export const dataDirOf = (folder: string): string | null =>
  [folder, join(folder, 'data')].find(dir => existsSync(runDbOf(dir))) ?? null

/** Of two entries for one run the better one is listed: a run in progress, then a copy, then a run in place. */
function preference({ row }: FoundRun): number {
  switch (row.state.kind) {
    case 'open':
      return row.state.running ? 5 : row.from !== null ? 4 : 3
    case 'older_format':
      return 2
    case 'damaged':
      return 1
    case 'not_copied':
      return 0
  }
}

/** Of several folders' notes: one that says collecting stopped, else the newest. */
function pickReserve(reserves: readonly DiskReserve[]): DiskReserve | null {
  const [first = null] = [...reserves].sort(
    (a, b) =>
      Number(b.diskReserveReached) - Number(a.diskReserveReached) ||
      Date.parse(b.checkedAt) - Date.parse(a.checkedAt),
  )
  return first
}

/** How long a finished run may go unchecked. Its files rarely change again, and looking at all of them takes a while. */
const FULL_LOOK_MS = 60_000

/** What the folders hold, and since when each run is known. */
export interface IndexedRuns extends FoundRuns {
  /** When the newest run came in. */
  readonly asOf: number
  /** When `run` came in; 0 for all that were there at the first look. */
  readonly arrivedAt: (run: RunRow) => number
}

/** One folder as it was last looked at. */
interface Look {
  /** Null: it holds no run database, or none yet. */
  readonly dataDir: string | null
  /** Changes whenever the database, its unmerged changes or the summary do. */
  readonly stamp: string
  /** Some Kovo has the database open, or died with it open. */
  readonly isOpen: boolean
}

function lookAt(folder: string): Look {
  const dataDir = dataDirOf(folder)
  if (dataDir === null) return { dataDir, stamp: '', isOpen: false }
  const database = databaseStamp(runDbOf(dataDir))
  const stamp = `${database} ${fileStamp(summaryPath(dataDir))}`
  return { dataDir, stamp, isOpen: !database.endsWith(' absent absent') }
}

function fileStamp(path: string): string {
  const stat = statSync(path, { throwIfNoEntry: false })
  return stat ? `${stat.ino}:${stat.size}:${stat.mtimeMs}` : 'absent'
}

const copiesIn = (root: string): string => join(root, 'runs')

/** Changes whenever a folder is added or removed, or the list of copies is written. */
const rootStamp = (root: string): string =>
  [root, copiesIn(root), manifestPath(root)].map(fileStamp).join(' ')

const idOf = (run: RunRow): string => run.runId ?? run.key

const isRunning = ({ state }: RunRow): boolean => state.kind === 'open' && state.running

export class RunIndex {
  private readonly roots: readonly string[]
  private readonly workRoot: string
  private scanned = new Map<string, { readonly stamp: string; readonly rows: readonly RunRow[] }>()
  private recorded = new Map<string, { readonly stamp: string; readonly facts: RecordedFacts }>()
  private found: ReadonlyMap<string, FoundRun> = new Map()
  private looks = new Map<string, Look>()
  private manifests = new Map<string, { readonly stamp: string; readonly manifest: Manifest }>()
  private rootStamps: ReadonlyMap<string, string> = new Map()
  /** Folders looked at on every refresh. */
  private watched: readonly string[] = []
  /** Kept when a run goes away, so that a folder missing for a moment brings no "new" runs back. */
  private readonly arrivals = new Map<string, number>()
  private latest: IndexedRuns | null = null
  private fullLookAt = -Infinity

  constructor(roots: readonly string[], workRoot: string) {
    this.roots = [...new Set(roots.map(root => resolve(root)))]
    this.workRoot = workRoot
  }

  /** Looks at every run folder. */
  list(): IndexedRuns {
    this.looks.clear()
    this.manifests.clear()
    this.fullLookAt = performance.now()
    return this.build()
  }

  /** The same without looking again at finished runs, but for a full look now and then. The same object: nothing changed. */
  refresh(): IndexedRuns {
    if (this.latest === null || performance.now() - this.fullLookAt >= FULL_LOOK_MS)
      return this.list()
    return this.hasNews() ? this.build() : this.latest
  }

  find(runId: string): FoundRun | null {
    if (!this.found.has(runId)) this.refresh()
    if (!this.found.has(runId)) this.list()
    return this.found.get(runId) ?? null
  }

  private hasNews(): boolean {
    let isChanged = false
    for (const folder of this.watched) {
      const known = this.looks.get(folder)
      try {
        const now = lookAt(folder)
        if (now.dataDir === known?.dataDir && now.stamp === known.stamp) continue
        this.looks.set(folder, now)
      } catch {
        this.looks.delete(folder) // building the list looks again, and says which folder cannot be read
      }
      isChanged = true
    }
    try {
      return isChanged || this.roots.some(root => this.rootStamps.get(root) !== rootStamp(root))
    } catch {
      return true // as above
    }
  }

  private build(): IndexedRuns {
    const problems: string[] = []
    const machines = new Map<string, string>()
    const reserves: DiskReserve[] = []
    const best = new Map<string, FoundRun>()
    const scanned: typeof this.scanned = new Map()
    const recorded: typeof this.recorded = new Map()
    const looks: typeof this.looks = new Map()
    const rootStamps = new Map<string, string>()
    for (const root of this.roots) {
      try {
        // Taken first: a change made while the folder is read shows at the next refresh.
        rootStamps.set(root, rootStamp(root))
        for (const run of this.runsIn(root, scanned, recorded, looks, machines, reserves, problems)) {
          const key = idOf(run.row)
          const other = best.get(key)
          if (!other || preference(run) > preference(other)) best.set(key, run)
        }
      } catch {
        problems.push(`The folder ${root} could not be read.`)
        rootStamps.delete(root) // so the next refresh tries again
      }
    }
    this.scanned = scanned
    this.recorded = recorded
    this.looks = looks
    this.rootStamps = rootStamps
    this.found = best
    this.watched = [...looks]
      .filter(
        ([folder, { dataDir, isOpen }]) =>
          dataDir === null ||
          isOpen ||
          this.roots.includes(folder) ||
          scanned.get(runDbOf(dataDir))?.rows.some(isRunning),
      )
      .map(([folder]) => folder)
    const asOf = this.noteArrivals(best.keys())
    this.latest = {
      runs: [...best.values()]
        .map(({ row }) => row)
        // Pages need one fixed order, also among runs that started together or have no start time.
        .sort(
          (a, b) =>
            (b.startedAt ?? -Infinity) - (a.startedAt ?? -Infinity) ||
            (idOf(a) < idOf(b) ? -1 : 1),
        ),
      machines: [...machines]
        .map(([name, lastDeliveryAt]) => ({ name, lastDeliveryAt }))
        .sort((a, b) => a.name.localeCompare(b.name)),
      problems,
      diskReserve: pickReserve(reserves),
      asOf,
      arrivedAt: run => this.arrivals.get(idOf(run)) ?? 0,
    }
    return this.latest
  }

  /** Returns when the newest run came in. Later runs always get a later time, whatever the clock does. */
  private noteArrivals(ids: Iterable<string>): number {
    const before = this.latest?.asOf ?? null
    const now = before === null ? Date.now() : Math.max(Date.now(), before + 1)
    let hasNew = false
    for (const id of ids) {
      if (this.arrivals.has(id)) continue
      this.arrivals.set(id, before === null ? 0 : now)
      hasNew = true
    }
    return before === null || hasNew ? now : before
  }

  private *runsIn(
    root: string,
    scanned: typeof this.scanned,
    recorded: typeof this.recorded,
    looks: typeof this.looks,
    machines: Map<string, string>,
    reserves: DiskReserve[],
    problems: string[],
  ): Generator<FoundRun> {
    if (!existsSync(root)) {
      problems.push(`The folder ${root} does not exist.`)
      return
    }
    let manifest: Manifest | null = null
    try {
      manifest = this.manifestOf(root)
    } catch {
      problems.push(`The list of copied runs in ${root} is damaged, so its details are missing.`)
    }
    for (const [name, { lastDeliveryAt }] of Object.entries(manifest?.machines ?? {}))
      if (lastDeliveryAt > (machines.get(name) ?? '')) machines.set(name, lastDeliveryAt)

    if (manifest?.diskReserve) reserves.push(manifest.diskReserve)

    const copies = copiesIn(root)
    const listed = new Map(Object.entries(manifest?.runs ?? {}))
    const look = (folder: string): Look => {
      const seen = looks.get(folder) ?? this.looks.get(folder) ?? lookAt(folder)
      looks.set(folder, seen)
      return seen
    }
    const isRun = look(root).dataDir !== null
    for (const folder of isRun ? [root] : [...subfolders(root), ...subfolders(copies)]) {
      const { dataDir, stamp } = look(folder)
      if (dataDir === null) continue
      const name = basename(folder)
      const entry = folder === join(copies, name) ? listed.get(name) : undefined
      if (entry?.status === 'collected') {
        listed.delete(name)
        const { omittedFiles } = entry
        const facts =
          entry.result === null || entry.kovoVersion === null
            ? this.factsOf(dataDir, stamp, entry.runId, recorded)
            : NO_FACTS
        const row = manifestRow(root, withFacts(entry, facts), { kind: 'open', running: false })
        yield { row, dataDir, omittedFiles }
      } else
        for (const row of this.scan(dataDir, stamp, name, scanned))
          yield { row, dataDir, omittedFiles: [] }
    }
    for (const entry of listed.values()) {
      const state: RunState =
        entry.status === 'not_copied'
          ? { kind: 'not_copied', reason: entry.reason }
          : { kind: 'damaged', reason: 'its copy is missing' }
      yield { row: manifestRow(root, entry, state), dataDir: null, omittedFiles: [] }
    }
  }

  /** Read again only when it was written: it lists every copy. Throws when it is damaged. */
  private manifestOf(root: string): Manifest {
    const stamp = fileStamp(manifestPath(root))
    const known = this.manifests.get(root)
    if (known?.stamp === stamp) return known.manifest
    this.manifests.delete(root)
    const manifest = readManifest(root)
    this.manifests.set(root, { stamp, manifest })
    return manifest
  }

  /** What a copy listed without a result or version says itself; read again only when its files change. */
  private factsOf(
    dataDir: string,
    stamp: string,
    runId: string,
    recorded: typeof this.recorded,
  ): RecordedFacts {
    const known = this.recorded.get(dataDir)
    let facts = NO_FACTS
    if (known?.stamp === stamp) facts = known.facts
    else
      try {
        facts = readRecordedFacts(dataDir, runId, this.workRoot)
      } catch {
        // A copy that cannot be read says nothing; its own page tells why.
      }
    recorded.set(dataDir, { stamp, facts })
    return facts
  }

  private scan(
    dataDir: string,
    stamp: string,
    folder: string,
    scanned: typeof this.scanned,
  ): readonly RunRow[] {
    const path = runDbOf(dataDir)
    const known = this.scanned.get(path)
    const rows = known?.stamp === stamp ? known.rows : this.readDatabase(path, dataDir, folder)
    scanned.set(path, { stamp, rows })
    return rows
  }

  private readDatabase(path: string, dataDir: string, folder: string): RunRow[] {
    try {
      using opened = openUntouched(path, this.workRoot)
      return readRuns(opened.db, dataDir, folder)
    } catch {
      const state = { kind: 'damaged', reason: 'its database could not be read' } as const
      return [{ key: dataDir, runId: null, folder, ...UNKNOWN, state }]
    }
  }
}
