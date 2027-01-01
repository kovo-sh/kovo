/**
 * The drainer's own work that nobody does any more: backlog rows it claimed and wave streams it started. Both outlive the
 * drainer and its dispatch, so whether work goes on is read from what exists, on every tick: a live process, a live DAG
 * run, a branch, a merge ticket (coord-backlog-orphans.mts), or the end of its job in the log of its dispatch. A wave
 * stream has no claim at all: the manifest that lists it says that it started.
 *
 * Work needs no age: a dispatch that has not registered its run yet is a live process, and only the drainer that holds
 * the lock starts any, never while it asks.
 */
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'
import {
  flatMapResult,
  isErr,
  mapResult,
  ok,
  type Result,
  unwrapOr,
} from '../../src/server/core/fx/result.ts'
import type { WaveReadyJob } from '../wave-ledger.mts'
import { readBacklog } from './coord-backlog.mts'
import {
  CLAIMED_BY,
  listedStreams,
  releaseClaims,
  unstartedWaveJobs,
  WAVE_LOG,
  WAVE_MANIFEST,
  WAVES_DIR,
} from './coord-backlog-drainer.mts'
import {
  type DagSummaryRow,
  neverRan,
  parseDagSummary,
  readRequeueState,
  requeueStatePath,
} from './coord-backlog-drainer-requeue.mts'
import { hasGivenUp } from './coord-backlog-drainer-wait.mts'
import {
  ownerOf,
  type OwnersUnread,
  readClaimOwners,
  readOwners,
  type Worked,
} from './coord-backlog-orphans.mts'

/** Exits of a job that a stop signal ended: SIGINT, and SIGTERM. */
const STOPPED: ReadonlySet<string> = new Set(['130', '143'])

interface Asked {
  readonly env: Record<string, string | undefined>
  readonly repoDir: string
  readonly stateDir: string
  /** What this process itself works on. */
  readonly running: ReadonlySet<string>
}
/** The newest wave that lists a stream: when its manifest was written, and its folder. */
type Newest = ReadonlyMap<string, { readonly at: number; readonly dir: string }>

function readNewest(stateDir: string): Result<Newest, OwnersUnread> {
  return readOwners('dispatch_logs', () => {
    const root = join(stateDir, WAVES_DIR)
    const newest = new Map<string, { readonly at: number; readonly dir: string }>()
    for (const name of statSync(root, { throwIfNoEntry: false }) ? readdirSync(root) : []) {
      const dir = join(root, name)
      const manifest = join(dir, WAVE_MANIFEST)
      const at = statSync(manifest, { throwIfNoEntry: false })?.mtimeMs
      if (at === undefined) continue // stopped before its manifest: it started nothing
      for (const stream of listedStreams(manifest))
        if (at > (newest.get(stream)?.at ?? -1)) newest.set(stream, { at, dir })
    }
    return newest
  })
}

/**
 * The job ran and came to an end of its own, or its turn never came and its tries are used (`givenUp`). It waits for a
 * person: started again, it would end like that again. A log older than its manifest is of an earlier wave.
 */
function endedByItself(
  stream: string,
  { at, dir }: { readonly at: number; readonly dir: string },
  givenUp: boolean,
): boolean {
  const log = join(dir, WAVE_LOG)
  const written = statSync(log, { throwIfNoEntry: false })?.mtimeMs
  if (written === undefined || written < at) return false
  const rows = parseDagSummary(readFileSync(log, 'utf8'))
  const row = rows?.get(stream)
  if (!rows || !row) return false
  return neverRan(row) ? givenUp : !wasStopped(rows, row)
}

/** A stopped dispatch says so in at least one row; then no failure in it is the job's own. */
const wasStopped = (rows: ReadonlyMap<string, DagSummaryRow>, row: DagSummaryRow): boolean =>
  row.status !== 'ok' && [...rows.values()].some(r => STOPPED.has(r.exit))

/**
 * Which of `started` may start again. The owners are read before the logs: a job is in one of them until it has ended. A
 * retry that its dispatch has asked for, and that no later wave has started, may do so over its own branch. `others` are
 * streams of their own: work on `a-tests` is no follow-up of `a` then.
 */
function idleOnes(
  started: readonly Worked[],
  newest: Result<Newest, OwnersUnread>,
  others: ReadonlySet<string>,
  o: Asked,
): Result<ReadonlySet<string>, OwnersUnread> {
  if (started.length === 0) return ok(new Set())
  const owners = readClaimOwners(o.env, o.repoDir)
  if (isErr(owners)) return owners
  if (isErr(newest)) return newest
  const waits = readOwners('retry_waits', () => readRequeueState(requeueStatePath(o.stateDir)))
  return flatMapResult(waits, waiting =>
    readOwners('dispatch_logs', () => {
      const idle = started.filter(item => {
        const wave = newest.value.get(item.id)
        const wait = waiting[item.id]
        const retry =
          wave !== undefined && wait !== undefined && wait.transient > 0 && wait.notBefore > wave.at
        const { processes, dagStreams, branches, tickets, landed } = owners.value
        const its = (streams: ReadonlySet<string>) =>
          new Set([...streams].filter(s => s === item.id || !others.has(s)))
        const own = its(branches)
        if (retry) own.delete(item.id)
        const owner = ownerOf(item, {
          processes: its(processes),
          dagStreams: its(dagStreams),
          branches: own,
          tickets: its(tickets),
          landed: its(landed),
        })
        if (owner !== null) return false
        return retry || wave === undefined || !endedByItself(item.id, wave, hasGivenUp(wait))
      })
      return new Set(idle.map(item => item.id))
    }),
  )
}

/** Opens the abandoned ones among the drainer's claims; returns their ids. */
export function releaseAbandonedClaims(
  o: Asked & { readonly backlog: string },
): Result<readonly string[], OwnersUnread> {
  const own = readBacklog(o.backlog).filter(
    i => i.status === 'claimed' && i.claimedBy === CLAIMED_BY && !o.running.has(i.id),
  )
  if (own.length === 0) return ok([])
  const idle = idleOnes(own, readNewest(o.stateDir), new Set(), o)
  return mapResult(idle, ids => (ids.size === 0 ? [] : releaseClaims(o.backlog, [...ids])))
}

/**
 * The approved wave jobs that may start now: those that never started, and those that nothing works on any more. What
 * cannot be read holds back every job it could be about. A job that only the mark of an old drainer says has started
 * stays: nobody knows how it ended.
 */
export function startableJobs(
  ready: readonly WaveReadyJob[],
  o: Asked,
): { readonly jobs: readonly WaveReadyJob[]; readonly unread: readonly OwnersUnread[] } {
  const free = ready.filter(job => !o.running.has(job.stream))
  if (free.length === 0) return { jobs: [], unread: [] }
  const newest = readNewest(o.stateDir)
  if (isErr(newest)) return { jobs: [], unread: [newest.error] }
  const hasStarted = (job: WaveReadyJob) =>
    (newest.value.get(job.stream)?.at ?? -1) >= Date.parse(job.registeredAt)
  const started = free.filter(hasStarted).map(job => ({ id: job.stream }))
  const idle = idleOnes(started, newest, new Set(newest.value.keys()), o)
  const first = unstartedWaveJobs(
    free.filter(job => !hasStarted(job) && !job.marked),
    o.repoDir,
  )
  const again = unwrapOr(idle, new Set<string>())
  return {
    jobs: free.filter(job => first.includes(job) || again.has(job.stream)),
    unread: isErr(idle) ? [idle.error] : [],
  }
}
