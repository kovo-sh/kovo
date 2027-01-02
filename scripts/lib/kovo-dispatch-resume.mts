/**
 * Same-conversation worker resume + the `--after-branch` producer fail-fast (kovo-dispatch.mjs wires both).
 *
 * Failure class: a pre-enqueue / merge-gate / merge-conflict bounce started a FRESH repair worker, discarding the
 * original worker's KV prompt cache and verbatim memory of the change (Law 1, Tenet 6); and an `--after-branch` wait
 * polled for hours on a branch whose producer dispatch had already died without landing.
 *
 * The record of a stream's job (its dispatcher, folder, kept session and how it ended) is one state with one writer:
 * kovo-dispatch-session.mts.
 *
 *   Session custody   An auto-merging Claude implement job runs with a host-minted session id the dispatcher exports
 *                     on its job command (WORKER_SESSION_ENV); worker-exec's spawn seam (kovo-dispatch-worker-session)
 *                     pins it and reports the session it ran on the job log; the dispatcher ledgers it. A LOCAL session
 *                     keeps its worktree + transcript; a REMOTE one is stashed in the node's stream-keyed store
 *                     (`{ sessionId, node, stream, remoteWorktreeDir, storeFile }`, the worktree is re-cut per run).
 *   Repair resume     `resolveResume` is a closed union: `resumed` (a local session's worktree and transcript are both
 *                     on this host, or a remote session's node is still placeable) or `session_gone` /
 *                     `node_unreachable` (typed reason). Only a record THIS dispatcher armed for the same branch is
 *                     resumable (pid + startedAt + branch: a stale ledger of an earlier / merged dispatch never is).
 *                     `resumed` pins the repair to the session's node (local, or `--pool remote` restricted to node N)
 *                     and delivers the structured failure brief as the session's next turn (a remote one is a `cpuFloor`
 *                     job: it never waits for the node's CPU headroom alone); every other outcome, and a
 *                     pinned remote run the node refuses (placement refusal, POOL_UNAVAILABLE), logs
 *                     REPAIR_RESUME_FALLBACK and THEN dispatches a fresh repair worker on any node (never silently).
 *   Terminal cleanup  When the dispatcher finishes, every ledgered stream settles once, under the stream's claim: its
 *                     session transcript is removed (a remote store over ssh), and a landed job's clean local worktree
 *                     is removed (`git worktree remove`, never --force: a dirty tree is kept and named) when no other
 *                     dispatcher claimed the stream since and its HEAD is on a branch. A failed job keeps its worktree
 *                     (handoff / WIP). A stream another dispatcher has claimed is left as it is.
 *   Producer verdict  `--after-branch <b>` fails fast (AFTER_BRANCH_PRODUCER_FAILED) only when NO producer of <b> is
 *                     live, judged first from host facts (the ledgered dispatcher pid, a live `--dag` node / stream
 *                     dispatch claim / parked re-dispatch of the stream: a parked, codex or untracked re-dispatch never
 *                     rewrites the record), and only then the record: it is not `landed`, no merge-train ticket for <b>
 *                     is queued / in flight, and <b> has not landed on main since the producer started. Anything else
 *                     (no record, unreadable record, a live producer, queued ticket, an undecidable landing) keeps the
 *                     normal wait (fail closed). ONE watch (`watchProducers`) re-judges it every poll for the
 *                     dispatch-wide park and every DAG node's `afterBranches` wait alike. A failure stands only once
 *                     a restarted producer had the time to register (kovo-dispatch-producer-restart.mts).
 *   Landing           Both "did the job land?" reads (terminal cleanup, producer verdict) go through the ONE
 *                     landed-on-main primitive, anchored `committed-since` the job's ledgered `startedAt` (stream
 *                     names are reused: an old landed tip of the same name is not this job's landing).
 */
import { randomUUID } from 'node:crypto'
import { existsSync, readFileSync, rmSync } from 'node:fs'
import { resolve } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { TRUSTED_MAINLINE_REFS } from './dispatch-branch-changes.mts'
import {
  type GitRun,
  type LandedOnMain,
  landedOnMain,
  readTrainLandingRecords,
  spawnGitRun,
} from './landed-on-main.mts'
import { assertNever } from './merge-infra-verdict.mts'
import {
  type FailedVerdict,
  type ProducerVerdict,
  createProducerRestartHold,
} from './kovo-dispatch-producer-restart.mts'
import { type StreamLiveWork, streamLiveWork } from './kovo-dispatch-lease-queue.mts'
import { createLandingMemo, type LandingMemo } from './landing-judge-memo.mts'
import { queuePath, readQueue } from './merge-train-queue-store.mts'
import { statCached } from './stat-cached-read.mts'
import { STREAM_BRANCH_PREFIX, streamKeyOf } from './merge-train-stream-key.mts'
import { bootIdentity } from './boot-safe-lock.mts'
import {
  changeSession,
  type Dispatch,
  dispatcherAlive,
  lastClaimIsOurs,
  OnSession,
  readSession,
  type Refusal,
  sameDispatch,
  type Session,
  storedKind,
} from './kovo-dispatch-session.mts'
import {
  type RemoteSessionPorts,
  WORKER_SESSION_ENV,
  type WorkerSession,
  type WorkerSessionFacts,
  parseSessionMarker,
} from './kovo-dispatch-worker-session.mts'

type Env = Readonly<Record<string, string | undefined>>
type Say = (line: string) => void
type Git = (
  cwd: string,
  args: readonly string[],
) => { code: number; stdout: string; stderr?: string }
const PRE = '[kovo-dispatch]'

type ResumeOutcome =
  | {
      readonly kind: 'resumed'
      readonly sessionId: string
      readonly node: string
      /** `local`: the coordinator worktree; `remote`: the store on `node` (the repair worktree is re-cut there). */
      readonly at:
        | { readonly kind: 'local'; readonly worktreePath: string }
        | { readonly kind: 'remote' }
    }
  | { readonly kind: 'session_gone'; readonly reason: string }
  | { readonly kind: 'node_unreachable'; readonly reason: string }

const errText = (err: unknown) => String((err as Error)?.message ?? err).split('\n')[0]

// ---------------------------------------------------------------------------------------------
// Landing: the ONE landed-on-main primitive
// ---------------------------------------------------------------------------------------------

/** Whether `branch` landed on a trusted main ref with a tip committed at/after `since` (throws on git / queue faults). */
function branchLanding(branch: string, since: string, env: Env, git: GitRun): LandedOnMain {
  return landedOnMain(
    {
      branch,
      tipRefs: [`refs/heads/${branch}`, `refs/remotes/origin/${branch}`],
      mainRefs: TRUSTED_MAINLINE_REFS,
      landingRecords: readTrainLandingRecords(queuePath({ ...env })),
      witnessedTip: null,
      freshness: { kind: 'committed-since', since },
    },
    git,
  )
}

// ---------------------------------------------------------------------------------------------
// The dispatcher's per-run session tracker
// ---------------------------------------------------------------------------------------------

interface PlanJob {
  stream: string
  mode: string
  model: string
  branch: string | null
  autoMerge: unknown
  baseSha: string
  local: { worktree: string }
  runBatchJob: { cmd: string; cpuFloor?: true }
  workerSession?: WorkerSession | null
}
interface BatchJob {
  readonly name: string
  readonly node?: string | null
  readonly logPath?: string
}
interface SettledRow {
  readonly stream: string
  readonly exit: number | null
  readonly detail?: string | null
}
interface Tracked {
  readonly job: Dispatch
  readonly baseSha: string
  readonly startTip: string | null
  lastRow: SettledRow | null
}

interface WorkerSessionTracker {
  /** Before run-batch: ledger each tracked job `running` and export its session on the local-only env line. */
  arm(plan: { repoRoot: string; jobs: PlanJob[] }): void
  /** After a job ran: ledger the session its worker-exec reported (or none) and the node it ran on. */
  observe(bj: BatchJob): void
  /** The plan's final rows (after repairs): the last row per stream decides its terminal state at close. */
  settled(rows: readonly SettledRow[]): void
  /**
   * A merge-failed row's repair dispatch: `run` it on the ledgered session pinned to its node, or log the typed
   * REPAIR_RESUME_FALLBACK and `run` a fresh worker (also after a pinned remote run the node refused).
   */
  runRepair<O extends RepairOpts, R extends RepairResult>(o: O, run: RepairRun<O, R>): Promise<R>
  /** Attach a repair's resume session to its freshly built plan (consumed by `arm`). */
  pin<P extends { jobs: PlanJob[] }>(plan: P, session: WorkerSession | null): P
  /** Dispatcher end: settle every tracked stream once (state, transcript, landed worktree). */
  close(): void
}

type RepairOpts = { jobs: { stream: string }[]; pool?: string }
interface RepairResult {
  readonly rows: readonly { readonly exit: number | null }[]
}
/** One repair dispatch: `pinNode` restricts a remote run to that pool node (null = normal placement). */
type RepairRun<O, R> = (
  opts: O,
  session: WorkerSession | null,
  pinNode: string | null,
) => Promise<R>
type FallbackReason = 'session_gone' | 'node_unreachable' | 'placement_refused'

/** Whether `job` runs a persisted Claude session: an auto-merging implement job, or a pinned resume. */
const tracksSession = (j: PlanJob, isLocalCliModel: (m: string) => boolean) =>
  j.mode === 'implement' &&
  Boolean(j.branch) &&
  !isLocalCliModel(j.model) &&
  (Boolean(j.autoMerge) || Boolean(j.workerSession))

const sessionLine = (s: WorkerSession) =>
  `${WORKER_SESSION_ENV}=${s.kind}:${s.sessionId}; export ${WORKER_SESSION_ENV}`

function resolveResume(
  stream: string,
  t: Tracked,
  deps: {
    readonly env: Env
    readonly localDisabled: () => boolean
    readonly remote: RemoteSessionPorts
  },
): ResumeOutcome {
  const read = readSession(stream, deps.env)
  if (!read.ok) return { kind: 'session_gone', reason: `ledger unreadable: ${read.error.why}` }
  const now = read.value
  if (now.kind === 'Free') return { kind: 'session_gone', reason: 'no dispatch-job ledger record' }
  const { pid, startedAt, branch } = now.job
  if (!sameDispatch(now.job, t.job) || branch !== t.job.branch)
    return {
      kind: 'session_gone',
      reason: `ledger record is another dispatch's (pid=${pid} branch=${branch} started=${startedAt})`,
    }
  if (now.kind !== 'Kept')
    return {
      kind: 'session_gone',
      reason: `worker on node=${now.kind === 'Bare' ? now.node : '-'} kept no session (codex/agy keep none; an older worker-exec on a remote node)`,
    }
  const { session } = now
  if (session.kind === 'remote') {
    if (session.stream !== stream)
      return { kind: 'session_gone', reason: `remote store is keyed to stream ${session.stream}` }
    const at = deps.remote.remoteNode(session.node)
    if (at.kind === 'offline') return { kind: 'node_unreachable', reason: at.reason }
    return {
      kind: 'resumed',
      sessionId: session.sessionId,
      node: session.node,
      at: { kind: 'remote' },
    }
  }
  if (deps.localDisabled())
    return {
      kind: 'node_unreachable',
      reason: `session node ${session.node} is disabled in the pool registry`,
    }
  if (!existsSync(session.worktreePath))
    return { kind: 'session_gone', reason: `worktree ${session.worktreePath} is gone` }
  if (!existsSync(session.sessionFile))
    return { kind: 'session_gone', reason: `transcript ${session.sessionFile} is gone` }
  return {
    kind: 'resumed',
    sessionId: session.sessionId,
    node: session.node,
    at: { kind: 'local', worktreePath: session.worktreePath },
  }
}

export function createWorkerSessionTracker(deps: {
  readonly env: Env
  readonly git: Git
  readonly say: Say
  readonly isLocalCliModel: (model: string) => boolean
  readonly localDisabled: () => boolean
  readonly abortExit: number
  /** The ledgered remote node's placeability + the terminal drop of its stream store. */
  readonly remote: RemoteSessionPorts
  /** run-batch's "no eligible node" row exit (the pinned node took no job). */
  readonly unavailableExit: number
  /** A plan-time placement refusal (e.g. a dirty resume worktree pins the job local): fall back, never crash. */
  readonly isPlacementRefusal: (err: unknown) => boolean
}): WorkerSessionTracker {
  const { env, git, say } = deps
  const tracked = new Map<string, Tracked>()
  let root: string | null = null // the first armed plan's repo (every plan of one dispatcher shares it)
  const tipOf = (root: string, branch: string) => {
    const r = git(root, ['rev-parse', '--verify', '-q', `refs/heads/${branch}^{commit}`])
    return r.code === 0 ? r.stdout.trim() || null : null
  }
  /** Remove a session's transcript (a remote store over ssh; a failed drop is left to the node's TTL sweep). */
  const dropSession = (stream: string, s: WorkerSessionFacts): 'removed' | 'kept' => {
    if (s.kind === 'local') {
      rmSync(s.sessionFile, { force: true })
      return 'removed'
    }
    const why = deps.remote.dropRemoteSession(s.node, s.stream)
    if (why === null) return 'removed'
    say(
      `${PRE} REMOTE_SESSION_DROP_FAILED job=${stream} node=${s.node} reason=${JSON.stringify(why)} ` +
        '(the node sweeps it after its TTL)',
    )
    return 'kept'
  }
  const refused = (stream: string, what: string, r: Refusal) =>
    say(
      `${PRE} WORKER_SESSION_${what} job=${stream} reason=${r.kind} detail=${JSON.stringify(r.why)}`,
    )
  // A fresh session supersedes the ledgered one: drop its transcript when this dispatcher owned it (an escalated or
  // fallback re-dispatch) or its dispatcher died unsettled (kill -9). A live foreign owner keeps it.
  const dropSuperseded = (stream: string) => (from: Session) => {
    if (from.kind === 'Kept' && (from.job.pid === process.pid || !dispatcherAlive(from.job)))
      dropSession(stream, from.session)
  }
  /** Whether the job's own commits are on main. An unknown landing counts as none: the folder is kept. */
  const landedOwnWork = (stream: string, t: Tracked, root: string): boolean => {
    const tip = tipOf(root, t.job.branch)
    if (tip === null || tip === t.baseSha || tip === t.startTip) return false
    const run: GitRun = args => {
      const r = git(root, args)
      return { status: r.code, stdout: r.stdout, stderr: r.stderr ?? '' }
    }
    try {
      return branchLanding(t.job.branch, t.job.startedAt, env, run).kind === 'landed'
    } catch (err) {
      say(
        `${PRE} WORKER_SESSION_LANDING_UNKNOWN job=${stream} reason=${JSON.stringify(errText(err))} ` +
          '(settling as not landed: the worktree is kept)',
      )
      return false
    }
  }
  /** Remove a landed job's folder, unless somebody else may need it. Runs under the stream's claim. */
  const removeFolder = (stream: string, root: string, folder: string): string => {
    if (resolve(folder) === resolve(root) || !existsSync(folder)) return 'kept'
    if (!lastClaimIsOurs(stream, env)) return 'kept:another dispatcher claimed the stream since'
    const on = ['for-each-ref', '--count=1', '--contains', 'HEAD', 'refs/heads', 'refs/remotes']
    const branches = git(folder, on)
    if (branches.code !== 0 || !branches.stdout.trim()) return 'kept:its HEAD is on no branch'
    const rm = git(root, ['worktree', 'remove', folder])
    if (rm.code === 0) return 'removed'
    return `kept:${(rm.stderr ?? '').trim().split('\n')[0] || `exit ${rm.code}`}`
  }
  const settleOne = (stream: string, t: Tracked, root: string) => {
    const { job, lastRow: row } = t
    const landed = landedOwnWork(stream, t, root) // before the claim: it may take a while
    const event = landed
      ? OnSession.Land({ job })
      : row?.exit === deps.abortExit
        ? OnSession.Cancel({ job, reason: 'aborted' })
        : OnSession.Fail({
            job,
            reason: row ? String(row.detail ?? `exit ${row.exit}`) : 'no settled row',
          })
    let dropped = 'none'
    let wt = 'kept'
    const end = changeSession(stream, env, event, from => {
      if (from.kind !== 'Kept') return
      dropped = dropSession(stream, from.session)
      if (landed && from.session.kind === 'local')
        wt = removeFolder(stream, root, from.session.worktreePath)
    })
    if (!end.ok) return refused(stream, 'LEFT', end.error) // a newer dispatch owns the stream now
    const ended = end.value.kind.toLowerCase()
    say(
      `${PRE} WORKER_SESSION_CLOSED job=${stream} state=${ended} session=${dropped} ` +
        `worktree=${JSON.stringify(wt)}`,
    )
  }
  return {
    arm(plan) {
      root ??= plan.repoRoot
      for (const j of plan.jobs) {
        if (
          !tracksSession(j, deps.isLocalCliModel) ||
          j.runBatchJob.cmd.includes(`${WORKER_SESSION_ENV}=`)
        )
          continue
        const session: WorkerSession = j.workerSession ?? { kind: 'fresh', sessionId: randomUUID() }
        const branch = j.branch as string
        let t = tracked.get(j.stream)
        if (!t) {
          const job: Dispatch = {
            branch,
            worktreePath: j.local.worktree,
            pid: process.pid,
            owner: bootIdentity(process.pid),
            startedAt: new Date().toISOString(),
          }
          t = { job, baseSha: j.baseSha, startTip: tipOf(root, branch), lastRow: null }
        }
        const job = { ...t.job, branch, worktreePath: j.local.worktree }
        const armed =
          session.kind === 'fresh'
            ? changeSession(j.stream, env, OnSession.Dispatch({ job }), dropSuperseded(j.stream))
            : changeSession(j.stream, env, OnSession.Resume({ job }), () => {})
        if (!armed.ok) {
          refused(j.stream, 'UNTRACKED', armed.error) // the worker runs, but keeps no session
          continue
        }
        tracked.set(j.stream, t)
        const cmd = `${sessionLine(session)}\n${j.runBatchJob.cmd}`
        const kept = armed.value.kind === 'Kept' ? armed.value.session.kind : 'none'
        const cpuFloor = kept === 'remote' ? { cpuFloor: true as const } : {}
        j.runBatchJob = { ...j.runBatchJob, ...cpuFloor, cmd }
      }
    },
    observe(bj) {
      const t = tracked.get(bj.name)
      if (!t) return
      let log = ''
      try {
        log = bj.logPath ? readFileSync(bj.logPath, 'utf8') : ''
      } catch {
        log = '' // no job log: the worker kept no session we can attest
      }
      const session = parseSessionMarker(log)
      if (session === null && !bj.node) return // it never ran
      const event = session
        ? OnSession.KeptSession({ job: t.job, session })
        : OnSession.KeptNone({ job: t.job, node: String(bj.node) })
      const done = changeSession(bj.name, env, event, () => {})
      if (!done.ok) refused(bj.name, 'REPORT_IGNORED', done.error)
    },
    settled(rows) {
      for (const r of rows) {
        const t = tracked.get(r.stream)
        if (t) t.lastRow = r
      }
    },
    async runRepair<O extends RepairOpts, R extends RepairResult>(
      o: O,
      run: RepairRun<O, R>,
    ): Promise<R> {
      const stream = o.jobs[0]?.stream ?? ''
      const fresh = (reason: FallbackReason, detail: string) => {
        say(
          `${PRE} REPAIR_RESUME_FALLBACK job=${stream} reason=${reason} ` +
            `detail=${JSON.stringify(detail)} (dispatching a fresh repair worker)`,
        )
        return run(o, null, null)
      }
      const t = tracked.get(stream)
      const outcome = t
        ? resolveResume(stream, t, deps)
        : ({ kind: 'session_gone', reason: 'stream not tracked by this dispatcher' } as const)
      if (outcome.kind !== 'resumed') return fresh(outcome.kind, outcome.reason)
      const session: WorkerSession = { kind: 'resume', sessionId: outcome.sessionId }
      const resumed = `${PRE} REPAIR_RESUME_SESSION job=${stream} session=${outcome.sessionId} node=${outcome.node}`
      const brief = "(the failure brief is the session's next turn)"
      switch (outcome.at.kind) {
        case 'local':
          say(`${resumed} worktree=${outcome.at.worktreePath} ${brief}`)
          return run({ ...o, pool: 'local' }, session, null)
        case 'remote': {
          if (o.pool === 'local')
            return fresh(
              'node_unreachable',
              `repair pool is local; the session lives on node ${outcome.node}`,
            )
          say(`${resumed} pool=remote pinned ${brief}`)
          let res: R
          try {
            res = await run({ ...o, pool: 'remote' }, session, outcome.node)
          } catch (err) {
            if (!deps.isPlacementRefusal(err)) throw err
            return fresh('placement_refused', errText(err))
          }
          if (!res.rows.some(r => r.exit === deps.unavailableExit)) return res
          return fresh(
            'node_unreachable',
            `pinned node ${outcome.node} took no job (pool unavailable)`,
          )
        }
        default:
          return assertNever(outcome.at)
      }
    },
    pin(plan, session) {
      if (session) for (const j of plan.jobs) j.workerSession = session
      return plan
    },
    close() {
      for (const [stream, t] of tracked) {
        try {
          if (root !== null) settleOne(stream, t, root)
        } catch (err) {
          say(
            `${PRE} WORKER_SESSION_CLOSE_FAILED job=${stream} reason=${JSON.stringify(errText(err))}`,
          )
        }
      }
      tracked.clear()
    },
  }
}

// ---------------------------------------------------------------------------------------------
// --after-branch: the producer fail-fast
// ---------------------------------------------------------------------------------------------

/** Why a live producer keeps the wait: judged from host liveness facts BEFORE the ledger record's state. */
type ProducerLiveness = StreamLiveWork | { readonly kind: 'ledger-pid'; readonly pid: number }

interface ProducerDeps {
  readonly env: Env
  readonly repoDir: string
  /** The dag-runs state dir the queue scans (live `--dag` runs, parked re-dispatches). */
  readonly stateDir: string
}
/** The waiter: its own DAG node (never its own producer) or null for the dispatch-wide wait. */
interface ProducerWaiter {
  readonly nodeId: string | null
  readonly say: Say
  readonly memo: LandingMemo
}

interface TrainTickets {
  readonly entries: readonly { readonly branch?: string; readonly state?: string }[]
}
const readTrainTickets = statCached(file => readQueue(file) as TrainTickets)

/** What keeps the wait although no producer is live, or null when nothing does. */
type Hold = Exclude<ProducerVerdict, FailedVerdict> | null

function trainTicketHold(branch: string, env: Env): Hold {
  try {
    const q = readTrainTickets(queuePath({ ...env }))
    return q.entries.some(e => e.branch === branch && e.state !== 'failed' && e.state !== 'landed')
      ? { kind: 'waiting', why: 'merge-train ticket queued' }
      : null
  } catch (err) {
    // an unreadable train queue proves nothing: keep waiting (fail closed)
    return { kind: 'undecided', why: `merge-train queue unreadable: ${errText(err)}` }
  }
}

/** The producer's landing keeps the wait: it landed since `since`, or it cannot be judged (fail closed). */
function landingHold(branch: string, since: string, deps: ProducerDeps, memo: LandingMemo): Hold {
  let v: LandedOnMain
  try {
    const records = readTrainLandingRecords(queuePath({ ...deps.env }))
    const refs = [`refs/heads/${branch}`, `refs/remotes/origin/${branch}`, ...TRUSTED_MAINLINE_REFS]
    const inputs = JSON.stringify([since, records.filter(r => r.branch === branch)])
    v = memo.judge(branch, refs, inputs, () =>
      branchLanding(branch, since, deps.env, spawnGitRun(deps.repoDir)),
    )
  } catch (err) {
    return { kind: 'undecided', why: `landing check failed: ${errText(err)}` }
  }
  switch (v.kind) {
    case 'landed':
      return { kind: 'waiting', why: `landed on main via ${v.via}` }
    case 'main_absent':
      return { kind: 'undecided', why: 'no main ref to judge the landing against' }
    case 'pending':
      return v.reason === 'fork_point_unknown'
        ? { kind: 'undecided', why: 'landing undecidable (fork point unknown)' }
        : null
    case 'no_own_commits':
    case 'missing':
      return null
    default:
      return assertNever(v)
  }
}

/** A live producer of `stream` (the ledgered dispatcher, a re-dispatch in flight / claimed / parked), else `none`. */
async function producerLiveness(
  stream: string,
  job: Dispatch,
  deps: ProducerDeps,
  w: ProducerWaiter,
): Promise<ProducerLiveness> {
  if (dispatcherAlive(job)) return { kind: 'ledger-pid', pid: job.pid }
  const onUndecodable = (file: string, why: string) =>
    w.say(`${PRE} AFTER_BRANCH_PARKED_ENTRY_UNDECODABLE file=${file} reason=${JSON.stringify(why)}`)
  return streamLiveWork(stream, {
    stateDir: deps.stateDir,
    env: deps.env,
    nodeId: w.nodeId,
    onUndecodable,
  })
}

function livenessWhy(live: Exclude<ProducerLiveness, { kind: 'none' }>): string {
  switch (live.kind) {
    case 'ledger-pid':
      return `producer pid=${live.pid} alive`
    case 'in-flight':
      return `producer in flight in dag run ${live.runId}`
    case 'claim-held':
      return `producer stream claim held by pid=${live.pid}`
    case 'queued-redispatch':
      return `producer re-dispatch pid=${live.pid} parked in the queue`
    default:
      return assertNever(live)
  }
}

/**
 * The ledgered producer of `branch`: `failed` only when it provably exited without landing (see header). Liveness is
 * judged first: a stale `failed` record of an earlier run never fails a live (re-dispatched) producer.
 */
async function producerVerdict(
  branch: string,
  deps: ProducerDeps,
  w: ProducerWaiter,
): Promise<ProducerVerdict> {
  const stream = streamKeyOf(branch)
  const read = readSession(stream, deps.env)
  if (!read.ok) return { kind: 'undecided', why: read.error.why }
  const r = read.value
  if (r.kind === 'Free') return { kind: 'undecided', why: 'no ledger record' }
  const live = await producerLiveness(stream, r.job, deps, w)
  if (live.kind !== 'none') {
    // `unknown(<fault>)`: the claim probe itself failed, so nobody was seen holding the claim.
    const faulted = live.kind === 'claim-held' && live.pid.startsWith('unknown(')
    return { kind: faulted ? 'undecided' : 'waiting', why: livenessWhy(live) }
  }
  if (r.kind === 'Landed') return { kind: 'waiting', why: 'ledgered landed' }
  const ref = `${STREAM_BRANCH_PREFIX}${stream}`
  const hold = trainTicketHold(ref, deps.env) ?? landingHold(ref, r.job.startedAt, deps, w.memo)
  if (hold !== null) return hold
  const reason = 'reason' in r ? r.reason : 'dispatcher exited before settling the job'
  const { pid, startedAt } = r.job
  return { kind: 'failed', branch, stream, pid, startedAt, state: storedKind(r), reason }
}

const failedLine = (v: FailedVerdict, label: string) =>
  `${PRE} AFTER_BRANCH_PRODUCER_FAILED${label} branch=${v.branch} stream=${v.stream} state=${v.state} pid=${v.pid} ` +
  `reason=${JSON.stringify(v.reason)} (producer exited without landing; no live replacement, no merge-train ticket)`

/** The first awaited branch whose producer's failure stands (`hold`), else null. A probe fault decides nothing. */
async function firstFailed(
  branches: readonly string[],
  deps: ProducerDeps,
  w: ProducerWaiter,
  hold: ReturnType<typeof createProducerRestartHold>,
): Promise<FailedVerdict | null> {
  for (const b of branches) {
    let v: ProducerVerdict
    try {
      v = await producerVerdict(b, deps, w)
    } catch (err) {
      const why = errText(err)
      w.say(
        `${PRE} AFTER_BRANCH_PRODUCER_CHECK_FAILED branch=${b} reason=${JSON.stringify(why)} (waiting)`,
      )
      v = { kind: 'undecided', why }
    }
    const standing = hold.judge(b, v)
    if (standing) return standing
  }
  return null
}

/** One fail-fast-watched wait: it ran to its own end, or a producer failed before / while it parked. */
type WatchedWait<R> =
  | { readonly kind: 'settled'; readonly value: R }
  | { readonly kind: 'failed-before-wait'; readonly verdict: FailedVerdict }
  | { readonly kind: 'failed-mid-wait'; readonly verdict: FailedVerdict; readonly value: R }

type WatchDeps = ProducerDeps & {
  readonly say: Say
  readonly pollMs: number
  /** Monotonic ms: times how long a failed producer may take to run again. */
  readonly now: () => number
  /** Told of each wait a failed producer ended: its DAG node (null: the dispatch-wide wait) and the branch. */
  readonly onDropped: (nodeId: string | null, branch: string) => void
}

/**
 * THE `--after-branch` producer fail-fast (dispatch-wide and per DAG node alike): judge every awaited producer before
 * the wait starts (a failed one never parks), then re-judge every `pollMs` while `wait` parks and abort it the moment
 * a producer's failure stands (AFTER_BRANCH_PRODUCER_FAILED, logged once). An outside abort goes straight to `wait`.
 */
async function watchProducers<R>(
  branches: readonly string[],
  deps: WatchDeps,
  at: { readonly nodeId: string | null; readonly signal: AbortSignal | null },
  wait: (signal: AbortSignal) => Promise<R>,
): Promise<WatchedWait<R>> {
  const memo = createLandingMemo(deps.repoDir)
  const w: ProducerWaiter = { nodeId: at.nodeId, say: deps.say, memo }
  const label = at.nodeId === null ? '' : ` id=${at.nodeId}`
  // Bound before the awaited initial probe: an abort while it runs (or already raised) still reaches the wait.
  const ctl = new AbortController()
  const onAbort = () => ctl.abort()
  at.signal?.addEventListener('abort', onAbort, { once: true })
  if (at.signal?.aborted) ctl.abort()
  const hold = createProducerRestartHold({ say: deps.say, label, now: deps.now })
  const nextMs = () => Math.min(deps.pollMs, hold.dueInMs() ?? deps.pollMs)
  let failed: FailedVerdict | null = null
  let timer: NodeJS.Timeout | null = null
  let done = false
  const poll = async () => {
    const v = await firstFailed(branches, deps, w, hold)
    if (done || ctl.signal.aborted) return
    if (v) {
      failed = v
      deps.say(failedLine(v, label))
      ctl.abort()
      return
    }
    timer = setTimeout(poll, nextMs())
  }
  try {
    while (!ctl.signal.aborted) {
      const initial = await firstFailed(branches, deps, w, hold)
      if (ctl.signal.aborted) break
      if (initial) {
        deps.say(failedLine(initial, label))
        return { kind: 'failed-before-wait', verdict: initial }
      }
      if (hold.dueInMs() === null) break
      await delay(nextMs(), undefined, { signal: ctl.signal }).catch((err: unknown) => {
        if (!ctl.signal.aborted) throw err
      })
    }
    if (branches.length) timer = setTimeout(poll, nextMs())
    const value = await wait(ctl.signal)
    const f = failed as FailedVerdict | null
    return f ? { kind: 'failed-mid-wait', verdict: f, value } : { kind: 'settled', value }
  } finally {
    done = true
    if (timer) clearTimeout(timer)
    at.signal?.removeEventListener('abort', onAbort)
  }
}

/**
 * The dispatch-wide `--after-branch` park under the producer fail-fast watch: `failedExit` when a producer already
 * failed (the park never starts), else the park's own exit (an abort mid-wait is its fail-closed exit).
 */
export async function failFastDispatchQueue(
  branches: readonly string[],
  deps: WatchDeps & { readonly failedExit: number },
  park: (signal: AbortSignal) => Promise<number>,
): Promise<number> {
  const r = await watchProducers(branches, deps, { nodeId: null, signal: null }, park)
  switch (r.kind) {
    case 'failed-before-wait':
      deps.onDropped(null, r.verdict.branch)
      return deps.failedExit
    case 'failed-mid-wait':
      if (r.value !== 0) deps.onDropped(null, r.verdict.branch) // 0: the park had already cleared
      return r.value
    case 'settled':
      return r.value
    default:
      return assertNever(r)
  }
}

type NodeQueueResult =
  | { ok: true; waitedSec: number; release: () => void }
  | { ok: false; reason: string; waitedSec: number; pending: string }
type NodeQueueWait = (
  branches: readonly string[],
  at: { id: string; signal: AbortSignal },
) => Promise<NodeQueueResult>

/**
 * A per-node `afterBranches` waiter under the producer fail-fast watch: a failed producer yields
 * `{ ok: false, reason: 'producer-failed' }` (the DAG fails the node) unless the wait already cleared.
 */
export function failFastQueueWaiter(inner: NodeQueueWait, deps: WatchDeps): NodeQueueWait {
  return async (branches, at) => {
    const started = Date.now()
    const r = await watchProducers(branches, deps, { nodeId: at.id, signal: at.signal }, signal =>
      inner(branches, { ...at, signal }),
    )
    const failed = (f: FailedVerdict): NodeQueueResult => {
      deps.onDropped(at.id, f.branch)
      return {
        ok: false,
        reason: 'producer-failed',
        waitedSec: Math.round((Date.now() - started) / 1000),
        pending: `branch:${f.branch}(producer-failed)`,
      }
    }
    switch (r.kind) {
      case 'settled':
        return r.value
      case 'failed-before-wait':
        return failed(r.verdict)
      case 'failed-mid-wait':
        return r.value.ok ? r.value : failed(r.verdict)
      default:
        return assertNever(r)
    }
  }
}
