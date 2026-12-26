/**
 * The runs found in the given root folders. A root may be Kovo's data folder (one database, many runs), a benchmark cell
 * holding `data/`, a folder of such folders, or the collect command's destination (`manifest.json` and `runs/<run ID>`).
 *
 * Listing reads the manifest and each run database's `runs` table, never a transcript or an event. What a database said is
 * kept until its files change.
 */
import { existsSync, readdirSync } from 'node:fs'
import { basename, join, resolve } from 'node:path'
import type { DatabaseSync } from 'node:sqlite'
import { id } from '../../../src/domain/primitives.ts'
import { redact } from '../../../src/server/redact.ts'
import { type Manifest, type ManifestEntry, readManifest } from '../collect/manifest.ts'
import type { DiskReserve, RunRow, RunsList, RunState } from '../shared.ts'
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

/** Whether the database has everything the pages cannot do without. */
export const isCurrentFormat = (db: DatabaseSync): boolean =>
  Object.entries(CORE_COLUMNS).every(([table, needed]) => {
    const columns = columnsOf(db, table)
    return needed.every(column => columns.has(column))
  })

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

function manifestRow(root: string, entry: ManifestEntry, state: RunState): RunRow {
  const { runId, from, startedAt, benchmark, app, kovoVersion, result, costUsd } = entry
  return {
    ...{ key: `${root} ${runId}`, runId, folder: runId, from, startedAt, benchmark, app },
    ...{ kovoVersion, result, costUsd, state },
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

export class RunIndex {
  private readonly roots: readonly string[]
  private readonly workRoot: string
  private scanned = new Map<string, { readonly stamp: string; readonly rows: readonly RunRow[] }>()
  private found: ReadonlyMap<string, FoundRun> = new Map()

  constructor(roots: readonly string[], workRoot: string) {
    this.roots = [...new Set(roots.map(root => resolve(root)))]
    this.workRoot = workRoot
  }

  list(): RunsList {
    const problems: string[] = []
    const machines = new Map<string, string>()
    const reserves: DiskReserve[] = []
    const best = new Map<string, FoundRun>()
    const scanned: typeof this.scanned = new Map()
    for (const root of this.roots) {
      try {
        for (const run of this.runsIn(root, scanned, machines, reserves, problems)) {
          const key = run.row.runId ?? run.row.key
          const other = best.get(key)
          if (!other || preference(run) > preference(other)) best.set(key, run)
        }
      } catch {
        problems.push(`The folder ${root} could not be read.`)
      }
    }
    this.scanned = scanned
    this.found = best
    return {
      runs: [...best.values()]
        .map(({ row }) => row)
        .sort((a, b) => (b.startedAt ?? -Infinity) - (a.startedAt ?? -Infinity) || 0),
      machines: [...machines]
        .map(([name, lastDeliveryAt]) => ({ name, lastDeliveryAt }))
        .sort((a, b) => a.name.localeCompare(b.name)),
      problems,
      diskReserve: pickReserve(reserves),
    }
  }

  find(runId: string): FoundRun | null {
    if (!this.found.has(runId)) this.list()
    return this.found.get(runId) ?? null
  }

  private *runsIn(
    root: string,
    scanned: typeof this.scanned,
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
      manifest = readManifest(root)
    } catch {
      problems.push(`The list of copied runs in ${root} is damaged, so its details are missing.`)
    }
    for (const [name, { lastDeliveryAt }] of Object.entries(manifest?.machines ?? {}))
      if (lastDeliveryAt > (machines.get(name) ?? '')) machines.set(name, lastDeliveryAt)

    if (manifest?.diskReserve) reserves.push(manifest.diskReserve)

    const copies = join(root, 'runs')
    const listed = new Map(Object.entries(manifest?.runs ?? {}))
    const isRun = dataDirOf(root) !== null
    for (const folder of isRun ? [root] : [...subfolders(root), ...subfolders(copies)]) {
      const dataDir = dataDirOf(folder)
      if (dataDir === null) continue
      const name = basename(folder)
      const entry = folder === join(copies, name) ? listed.get(name) : undefined
      if (entry?.status === 'collected') {
        listed.delete(name)
        const { omittedFiles } = entry
        const row = manifestRow(root, entry, { kind: 'open', running: false })
        yield { row, dataDir, omittedFiles }
      } else
        for (const row of this.scan(dataDir, name, scanned))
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

  private scan(dataDir: string, folder: string, scanned: typeof this.scanned): readonly RunRow[] {
    const path = runDbOf(dataDir)
    const stamp = databaseStamp(path)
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
