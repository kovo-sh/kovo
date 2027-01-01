/**
 * The drainer's own claims that nobody works on any more. A claim outlives the drainer that made it and the dispatch it
 * was made for, so whether work goes on is read from what exists, on every tick: a live process, a live DAG run, a
 * branch, a merge ticket (coord-backlog-orphans.mts), or the end of its job in the log of its dispatch.
 *
 * A claim needs no age: a dispatch that has not registered its run yet is a live process, and only the drainer that holds
 * the lock asks, never while it starts a wave itself.
 */
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { isErr, mapResult, ok, type Result } from '../../src/server/core/fx/result.ts'
import { readBacklog } from './coord-backlog.mts'
import {
  CLAIMED_BY,
  releaseClaims,
  WAVE_LOG,
  WAVE_MANIFEST,
  WAVES_DIR,
} from './coord-backlog-drainer.mts'
import { type DagSummaryRow, neverRan, parseDagSummary } from './coord-backlog-drainer-requeue.mts'
import {
  ownerOf,
  type OwnersUnread,
  readClaimOwners,
  readOwners,
} from './coord-backlog-orphans.mts'

/** Exits of a job that a stop signal ended: SIGINT, and SIGTERM. */
const STOPPED: ReadonlySet<string> = new Set(['130', '143'])

/**
 * Streams whose job ran and came to an end of its own, by the log of the newest wave that lists them. They wait for a
 * person: started again, they would fail again on every tick. A log older than its manifest is of an earlier wave.
 */
function endedStreams(stateDir: string): Set<string> {
  const root = join(stateDir, WAVES_DIR)
  const newest = new Map<string, { readonly at: number; readonly dir: string }>()
  for (const name of statSync(root, { throwIfNoEntry: false }) ? readdirSync(root) : []) {
    const dir = join(root, name)
    const manifest = join(dir, WAVE_MANIFEST)
    const at = statSync(manifest, { throwIfNoEntry: false })?.mtimeMs
    if (at === undefined) continue // stopped before its manifest: it claimed nothing
    const { jobs } = JSON.parse(readFileSync(manifest, 'utf8')) as { jobs: { stream: string }[] }
    for (const { stream } of jobs)
      if (at > (newest.get(stream)?.at ?? -1)) newest.set(stream, { at, dir })
  }
  const ended = new Set<string>()
  for (const [stream, { at, dir }] of newest) {
    const log = join(dir, WAVE_LOG)
    const written = statSync(log, { throwIfNoEntry: false })?.mtimeMs
    if (written === undefined || written < at) continue
    const rows = parseDagSummary(readFileSync(log, 'utf8'))
    const row = rows?.get(stream)
    if (rows && row && !neverRan(row) && !wasStopped(rows, row)) ended.add(stream)
  }
  return ended
}

/** A stopped dispatch says so in at least one row; then no failure in it is the job's own. */
const wasStopped = (rows: ReadonlyMap<string, DagSummaryRow>, row: DagSummaryRow): boolean =>
  row.status !== 'ok' && [...rows.values()].some(r => STOPPED.has(r.exit))

/** Opens the abandoned ones among the drainer's claims, except `running`, this process's own; returns their ids. */
export function releaseAbandonedClaims(o: {
  readonly env: Record<string, string | undefined>
  readonly backlog: string
  readonly repoDir: string
  readonly stateDir: string
  readonly running: ReadonlySet<string>
}): Result<readonly string[], OwnersUnread> {
  const own = readBacklog(o.backlog).filter(
    i => i.status === 'claimed' && i.claimedBy === CLAIMED_BY && !o.running.has(i.id),
  )
  if (own.length === 0) return ok([])
  const owners = readClaimOwners(o.env, o.repoDir)
  if (isErr(owners)) return owners
  const idle = own.filter(i => ownerOf(i, owners.value) === null).map(i => i.id)
  if (idle.length === 0) return ok([])
  return mapResult(
    readOwners('dispatch_logs', () => endedStreams(o.stateDir)),
    ended =>
      releaseClaims(
        o.backlog,
        idle.filter(id => !ended.has(id)),
      ),
  )
}
