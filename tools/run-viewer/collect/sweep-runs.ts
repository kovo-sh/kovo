/**
 * Collect every finished run under the benchmark folders someone named, one after the other. A run that cannot be copied
 * is reported and never stops the ones after it.
 */
import { existsSync } from 'node:fs'
import { join } from 'node:path'
import { parseRunId } from '../../../src/server/core/ids/custody-ids.ts'
import { redact } from '../../../src/server/redact.ts'
import { assertNever } from '../../../src/shared/run-status.ts'
import type { DiskReserve } from '../shared.ts'
import { openUntouched } from '../server/open-untouched.ts'
import { columnsOf } from '../server/run-index.ts'
import { addLateReport, collectRun, hasEnded, isOlderFormat } from './collect-run.ts'
import { realTarget, reserveReached, setting } from './destination.ts'
import { findRunFolders, labelsFromPath } from './find-run-folders.ts'
import { OLDER_FORMAT, ownerOnlyDir, readManifest } from './manifest.ts'
import { REPORT_FILE, runDbOf } from './run-copy.ts'

export interface SweepRequest {
  readonly roots: readonly string[]
  readonly dest: string
  /** Name of this machine, as the runs list shows it. */
  readonly from: string
  /** Folder for private work copies; outside every root. */
  readonly workRoot: string
  /** The Kovo that made these runs; default: `KOVO_VERSION`. Never taken from a folder name. */
  readonly kovoVersion?: string | null
  /** Asked before each copy, see {@link checkDiskReserve}. */
  readonly checkReserve: () => DiskReserve
}

/** What became of one folder or run. `runId` is null when the folder does not say which run it holds. */
export type SweepOutcome =
  | { readonly status: 'collected' | 'already_collected' | 'unfinished'; readonly runId: string }
  /** Passed over without a line in the runs list. */
  | { readonly status: 'older_format'; readonly runId: string | null }
  /** The sweep ends here: the disk is down to its floor. */
  | { readonly status: 'disk_reserve_reached'; readonly reserve: DiskReserve }
  /** A folder below a root, often a sandbox's own, that this user may not list. */
  | { readonly status: 'unreadable_folder'; readonly detail: string }
  | {
      readonly status: 'not_copied' | 'refused'
      readonly runId: string | null
      readonly reason: string
      readonly detail: string
    }

const messageOf = (error: unknown): string =>
  redact(error instanceof Error ? error.message : String(error))

interface ListedRun {
  readonly id: string | null
  /** Null: not recorded. */
  readonly status: string | null
  readonly older: boolean
}

function runsOf(dataDir: string, workRoot: string): ListedRun[] {
  using opened = openUntouched(runDbOf(dataDir), workRoot)
  const older = isOlderFormat(opened.db)
  if (!columnsOf(opened.db, 'runs').has('id')) return [{ id: null, status: null, older }]
  const rows = opened.db.prepare('SELECT * FROM runs').all()
  return rows.map(({ id, status }) => ({
    id: parseRunId(id),
    status: typeof status === 'string' ? status : null,
    older,
  }))
}

function sweepRun(
  root: string,
  source: string,
  run: ListedRun,
  request: SweepRequest,
): SweepOutcome {
  const { id: runId, status, older } = run
  if (runId === null)
    return older
      ? { status: 'older_format', runId }
      : { status: 'not_copied', runId, reason: 'the run has no valid ID', detail: source }
  // Read anew each time: another machine may have delivered the run meanwhile.
  const listed = readManifest(request.dest).runs[runId]
  if (listed?.status === 'collected') {
    const hasReport = listed.hasReport || existsSync(join(request.dest, 'runs', runId, REPORT_FILE))
    if (!hasReport && !older)
      try {
        addLateReport({ source, dest: request.dest, runId, workRoot: request.workRoot })
      } catch (error) {
        const reason = 'the report of this collected run could not be added'
        return { status: 'not_copied', runId, reason, detail: `${source}: ${messageOf(error)}` }
      }
    return { status: 'already_collected', runId }
  }
  if (older) return { status: 'older_format', runId }
  if (status !== null && !hasEnded(source, status)) return { status: 'unfinished', runId }
  const labels = {
    ...labelsFromPath(root, source),
    kovoVersion: setting(request.kovoVersion ?? undefined, 'KOVO_VERSION') ?? null,
    ...{ result: null, costUsd: null },
  }
  const { dest, from, workRoot, checkReserve } = request
  const reserve = reserveReached(dest, checkReserve)
  if (reserve) return { status: 'disk_reserve_reached', reserve }
  const result = collectRun({ source, dest, from, runId, labels, workRoot })
  switch (result.status) {
    case 'collected':
    case 'already_collected':
      return { status: result.status, runId }
    case 'not_copied':
      if (result.reason === OLDER_FORMAT) return { status: 'older_format', runId }
      return { status: result.status, runId, reason: result.reason, detail: result.detail }
    case 'refused':
      return { status: result.status, runId, reason: result.reason, detail: source }
    default:
      return assertNever(result)
  }
}

/** Every run in the roots, however deep: see {@link findRunFolders}. */
export function* sweepRoots(request: SweepRequest): Generator<SweepOutcome> {
  ownerOnlyDir(request.dest)
  // Also with nothing new to copy, so that an earlier note is taken back once there is space.
  const reserve = reserveReached(request.dest, request.checkReserve)
  if (reserve) {
    yield { status: 'disk_reserve_reached', reserve }
    return
  }
  const visited = new Set<string>()
  for (const named of request.roots) {
    if (!existsSync(named)) {
      yield rootRefused(named, 'the folder does not exist')
      continue
    }
    const root = realTarget(named)
    for (const found of findRunFolders(root, visited)) {
      switch (found.kind) {
        case 'run':
          for (const outcome of sweepFolder(root, found, request)) {
            yield outcome
            if (outcome.status === 'disk_reserve_reached') return
          }
          break
        case 'unreadable': {
          const why = messageOf(found.error)
          yield found.path === root
            ? rootRefused(named, why)
            : { status: 'unreadable_folder', detail: `${found.path}: ${why}` }
          break
        }
        default:
          assertNever(found)
      }
    }
  }
}

const rootRefused = (root: string, why: string): SweepOutcome => ({
  ...{ status: 'refused', runId: null, reason: 'root could not be read' },
  detail: `${root}: ${why}`,
})

function* sweepFolder(
  root: string,
  { source, dataDir }: { readonly source: string; readonly dataDir: string },
  request: SweepRequest,
): Generator<SweepOutcome> {
  let runs: ListedRun[]
  try {
    runs = runsOf(dataDir, request.workRoot)
  } catch (error) {
    const reason = 'run database could not be read'
    const detail = `${source}: ${messageOf(error)}`
    yield { status: 'not_copied', runId: null, reason, detail }
    return
  }
  for (const run of runs) {
    try {
      yield sweepRun(root, source, run, request)
    } catch (error) {
      const detail = `${source}: ${messageOf(error)}`
      yield { status: 'refused', runId: run.id, reason: 'unexpected failure', detail }
    }
  }
}
