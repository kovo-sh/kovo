/**
 * Collect every finished run under the benchmark folders someone named, one after the other. A run that cannot be copied
 * is reported and never stops the ones after it.
 */
import { existsSync, lstatSync, readdirSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { parseRunId } from '../../../src/server/core/ids/custody-ids.ts'
import { redact } from '../../../src/server/redact.ts'
import { assertNever } from '../../../src/shared/run-status.ts'
import { openUntouched } from '../server/open-untouched.ts'
import { columnsOf, dataDirOf, runDbOf, subfolders } from '../server/run-index.ts'
import { collectRun, hasEnded, isInside, realTarget } from './collect-run.ts'
import { type Manifest, readManifest } from './manifest.ts'

const DAY_MS = 86_400_000

export interface SweepRequest {
  readonly roots: readonly string[]
  readonly dest: string
  /** Name of this machine, as the runs list shows it. */
  readonly from: string
  /** Folder for private work copies; outside every root. */
  readonly workRoot: string
}

/** What became of one folder or run. `runId` is null when the folder does not say which run it holds. */
export type SweepOutcome =
  | { readonly status: 'collected' | 'already_collected' | 'unfinished'; readonly runId: string }
  | {
      readonly status: 'not_copied' | 'refused'
      readonly runId: string | null
      readonly reason: string
      readonly detail: string
    }

const messageOf = (error: unknown): string =>
  redact(error instanceof Error ? error.message : String(error))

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

interface ListedRun {
  readonly id: string | null
  /** Null: an older format without one. */
  readonly status: string | null
}

function runsOf(dataDir: string, workRoot: string): ListedRun[] {
  using opened = openUntouched(runDbOf(dataDir), workRoot)
  const columns = columnsOf(opened.db, 'runs')
  if (!columns.has('id')) return [{ id: null, status: null }]
  const rows = opened.db.prepare('SELECT * FROM runs').all()
  return rows.map(({ id, status }) => ({
    id: parseRunId(id),
    status: typeof status === 'string' ? status : null,
  }))
}

function sweepRun(source: string, run: ListedRun, request: SweepRequest): SweepOutcome {
  const { id: runId, status } = run
  if (runId === null) {
    const detail = `${source} names no run`
    return { status: 'not_copied', runId, reason: 'older format', detail }
  }
  // Read anew each time: another machine may have delivered the run meanwhile.
  if (readManifest(request.dest).runs[runId]?.status === 'collected')
    return { status: 'already_collected', runId }
  if (status !== null && !hasEnded(source, status)) return { status: 'unfinished', runId }
  const labels = { benchmark: null, app: null, kovoVersion: null, result: null, costUsd: null }
  const { dest, from, workRoot } = request
  const result = collectRun({ source, dest, from, runId, labels, workRoot })
  switch (result.status) {
    case 'collected':
    case 'already_collected':
      return { status: result.status, runId }
    case 'not_copied':
      return { status: result.status, runId, reason: result.reason, detail: result.detail }
    case 'refused':
      return { status: result.status, runId, reason: result.reason, detail: source }
    default:
      return assertNever(result)
  }
}

/** Every run in the roots: each root is a run folder itself or holds run folders. Other folders are passed over. */
export function* sweepRoots(request: SweepRequest): Generator<SweepOutcome> {
  for (const root of request.roots) {
    let folders: string[]
    try {
      if (!existsSync(root)) throw new Error('the folder does not exist')
      folders = dataDirOf(root) === null ? subfolders(root) : [root]
    } catch (error) {
      const reason = 'root could not be read'
      yield { status: 'refused', runId: null, reason, detail: `${root}: ${messageOf(error)}` }
      continue
    }
    for (const source of folders) {
      const dataDir = dataDirOf(source)
      if (dataDir === null) continue
      let runs: ListedRun[]
      try {
        runs = runsOf(dataDir, request.workRoot)
      } catch (error) {
        const reason = 'run database could not be read'
        const detail = `${source}: ${messageOf(error)}`
        yield { status: 'not_copied', runId: null, reason, detail }
        continue
      }
      for (const run of runs) {
        try {
          yield sweepRun(source, run, request)
        } catch (error) {
          const detail = `${source}: ${messageOf(error)}`
          yield { status: 'refused', runId: run.id, reason: 'unexpected failure', detail }
        }
      }
    }
  }
}

export interface StorageReport {
  readonly totalRuns: number
  readonly totalBytes: number
  /** Over the time since the first copy, counted as one day at least. */
  readonly bytesPerDay: number
}

function bytesUnder(dir: string): number {
  return readdirSync(dir, { recursive: true, encoding: 'utf8' })
    .map(name => lstatSync(join(dir, name)))
    .reduce((sum, stat) => sum + (stat.isFile() ? stat.size : 0), 0)
}

export function storageReport(dest: string, manifest: Manifest, now: number): StorageReport {
  const collected = Object.values(manifest.runs).filter(entry => entry.status === 'collected')
  const copies = join(dest, 'runs')
  const totalBytes = existsSync(copies) ? bytesUnder(copies) : 0
  const first = Math.min(now, ...collected.map(entry => Date.parse(entry.collectedAt)))
  const days = Math.max(1, (now - first) / DAY_MS)
  return { totalRuns: collected.length, totalBytes, bytesPerDay: Math.round(totalBytes / days) }
}
