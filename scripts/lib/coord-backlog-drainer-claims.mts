/**
 * The drainer's own work that nobody does any more: backlog rows it claimed and wave streams it started. Both outlive the
 * drainer and its dispatch, so whether work goes on is read from what exists, on every tick: a live process, a live DAG
 * run, a branch, a merge ticket (coord-backlog-orphans.mts), or the end of its job in the log of its dispatch. A wave
 * stream has no claim at all: the manifest that lists it says that it started.
 *
 * A claimed row whose job came to an end of its own is settled by that end (coord-backlog-drainer-endings.mts).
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
import { markRoomSignoffsDue } from '../coord-backlog.mts'
import { type BacklogItem, mutateBacklog, readBacklog } from './coord-backlog.mts'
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
  type Ending,
  endingOf,
  type JobEnd,
  settleEnding,
} from './coord-backlog-drainer-endings.mts'
import { TRUSTED_MAINLINE_REFS } from './dispatch-branch-changes.mts'
import { gateGitRead } from './gate-git.mts'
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
import { commitInHistory, spawnGitRun } from './landed-on-main.mts'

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
 * How the job ended, when it ran and came to an end of its own, or its turn never came and its tries are used (`givenUp`).
 * Started again as it is, it would end like that again. A log older than its manifest is of an earlier wave.
 */
function endOf(
  stream: string,
  { at, dir }: { readonly at: number; readonly dir: string },
  givenUp: boolean,
): JobEnd | null {
  const outputPath = join(dir, WAVE_LOG)
  const written = statSync(outputPath, { throwIfNoEntry: false })?.mtimeMs
  if (written === undefined || written < at) return null
  const output = readFileSync(outputPath, 'utf8')
  const rows = parseDagSummary(output)
  const row = rows?.get(stream)
  if (!rows || !row) return null
  const ended = neverRan(row) ? givenUp : !wasStopped(rows, row)
  return ended ? { row, output, outputPath } : null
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
        return retry || wave === undefined || endOf(item.id, wave, hasGivenUp(wait)) === null
      })
      return new Set(idle.map(item => item.id))
    }),
  )
}

type AskedOfBacklog = Asked & { readonly backlog: string }

/** The drainer's claims that this process does not work on. */
const ownClaims = (o: AskedOfBacklog): BacklogItem[] =>
  readBacklog(o.backlog).filter(
    i => i.status === 'claimed' && i.claimedBy === CLAIMED_BY && !o.running.has(i.id),
  )

interface Ended {
  readonly item: BacklogItem
  readonly ending: Ending
}

/** A transient exit can leave an empty branch behind. Keep a branch with unpublished commits in place. */
function retryBranchIsEmpty(repoDir: string, id: string): boolean {
  const refs = gateGitRead(repoDir, [
    'for-each-ref',
    '--format=%(objectname)',
    `refs/heads/agents/${id}`,
    `refs/remotes/*/agents/${id}`,
  ]).trim()
  const git = spawnGitRun(repoDir)
  return refs
    .split('\n')
    .filter(Boolean)
    .every(sha => commitInHistory(sha, TRUSTED_MAINLINE_REFS, git) !== null)
}

/**
 * How the jobs of the drainer's claims ended that nothing works on any more. The job's own branch holds a claim when
 * a person needs to act or a transient exit left unpublished commits.
 */
function endedClaims(o: AskedOfBacklog): Result<readonly Ended[], OwnersUnread> {
  const own = ownClaims(o)
  if (own.length === 0) return ok([])
  const newest = readNewest(o.stateDir)
  if (isErr(newest)) return newest
  const waits = readOwners('retry_waits', () => readRequeueState(requeueStatePath(o.stateDir)))
  if (isErr(waits)) return waits
  const ended = readOwners('dispatch_logs', () =>
    own.flatMap((item): Ended[] => {
      const wave = newest.value.get(item.id)
      const end = wave && endOf(item.id, wave, hasGivenUp(waits.value[item.id]))
      return end ? [{ item, ending: endingOf(item, end, o) }] : []
    }),
  )
  if (isErr(ended) || ended.value.length === 0) return ended
  return flatMapResult(readClaimOwners(o.env, o.repoDir), owners =>
    readOwners('branches', () =>
      ended.value.filter(({ item, ending }) => {
        const branches = new Set(owners.branches)
        const canIgnoreBranch =
          ending.kind !== 'needs_person' &&
          (ending.kind !== 'retry' ||
            !branches.has(item.id) ||
            retryBranchIsEmpty(o.repoDir, item.id))
        if (canIgnoreBranch) branches.delete(item.id)
        return ownerOf(item, { ...owners, branches }) === null
      }),
    ),
  )
}

type Emit = (event: object, line: string) => unknown

/** Says what could not be read, so what it could be about stays as it is. */
export const unreadReporter =
  (emit: Emit) =>
  ({ source, why }: OwnersUnread): unknown =>
    emit(
      { status: 'claims-unchecked', source, why },
      `claims-unchecked: cannot read ${source} (${why}); what it could be about stays`,
    )

/**
 * Settles the drainer's claims that nothing works on any more: each ended job by its ending, and the abandoned ones are open
 * again. True when a row moved. An end that needs a person is told once by each drainer process.
 */
export function claimSettler(emit: Emit): (o: AskedOfBacklog) => boolean {
  const unread = unreadReporter(emit)
  const told = new Map<string, string>()
  const settle = (o: AskedOfBacklog, { item, ending }: Ended): boolean => {
    const { id, source, originRooms = [] } = item
    const now = new Date().toISOString()
    const after = mutateBacklog(o.backlog, items => {
      const next = settleEnding(items, id, ending, now)
      return { items: next, result: next }
    })
    const { kind, ...facts } = ending.kind === 'kernel_refused' ? withoutText(ending) : ending
    const said = JSON.stringify(facts)
    if (after === null && (kind !== 'needs_person' || told.get(id) === said)) return false
    told.set(id, said)
    emit(
      { status: 'claim-ended', id, ending: kind, source, originRooms, ...facts },
      `claim-ended ${id} ${kind} (from ${source}) ${said}`,
    )
    if (after === null) return false
    const closed = after.filter(i => i.id === id && i.status === 'done')
    // The lines go to stderr: stdout is the event stream.
    const io = { env: o.env, cwd: o.repoDir, now, stdout: process.stderr, stderr: process.stderr }
    markRoomSignoffsDue(closed, after, io)
    return true
  }
  return o => {
    const ended = endedClaims(o)
    const settled = isErr(ended) ? 0 : ended.value.filter(e => settle(o, e)).length
    const given = releaseAbandonedClaims(o)
    if (isErr(given)) unread(given.error)
    // Both read mostly the same sources: what neither could read is said once.
    if (isErr(ended) && !(isErr(given) && given.error.why === ended.error.why)) unread(ended.error)
    const ids = unwrapOr(given, [])
    if (ids.length)
      emit({ status: 'reopened', ids }, `reopened abandoned claims: ${ids.join(', ')}`)
    return settled + ids.length > 0
  }
}

/** The event names the brief; its text is on disk. */
const withoutText = ({ brief, ...ending }: Extract<Ending, { kind: 'kernel_refused' }>) => ({
  ...ending,
  briefPath: brief.path,
})

/** Opens the abandoned ones among the drainer's claims; returns their ids. */
export function releaseAbandonedClaims(o: AskedOfBacklog): Result<readonly string[], OwnersUnread> {
  const own = ownClaims(o)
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
