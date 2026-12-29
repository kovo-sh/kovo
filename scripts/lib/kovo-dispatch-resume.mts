/**
 * Same-conversation worker resume + the `--after-branch` producer fail-fast (kovo-dispatch.mjs wires both).
 *
 * Failure class: a pre-enqueue / merge-gate / merge-conflict bounce started a FRESH repair worker, discarding the
 * original worker's KV prompt cache and verbatim memory of the change (Law 1, Tenet 6); and an `--after-branch` wait
 * polled for hours on a branch whose producer dispatch had already died without landing.
 *
 * One per-stream dispatch job ledger (`<state>/dispatch-jobs/<stream>.json`, one file per stream: zero contention)
 * records the producer dispatcher's pid, the job's worktree, the worker session `(sessionId, node, worktreePath)` and
 * its state (`running` until the dispatcher settles it `landed` / `failed` / `cancelled`).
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
 *   Terminal cleanup  When the dispatcher finishes, every ledgered stream settles once: its session transcript is
 *                     removed (a remote store over ssh), and a landed job's clean local worktree is removed (`git
 *                     worktree remove`, never --force: a dirty tree is kept and named). A failed job keeps its
 *                     worktree (handoff / WIP).
 *   Producer verdict  `--after-branch <b>` fails fast (AFTER_BRANCH_PRODUCER_FAILED) only when NO producer of <b> is
 *                     live, judged first from host facts (the ledgered dispatcher pid, a live `--dag` node / stream
 *                     dispatch claim / parked re-dispatch of the stream: a parked, codex or untracked re-dispatch never
 *                     rewrites the record), and only then the record: it is not `landed`, no merge-train ticket for <b>
 *                     is queued / in flight, and <b> has not landed on main since the producer started. Anything else
 *                     (no record, unreadable record, a live producer, queued ticket, an undecidable landing) keeps the
 *                     normal wait (fail closed). ONE watch (`watchProducers`) re-judges it every poll for the
 *                     dispatch-wide park and every DAG node's `afterBranches` wait alike.
 *   Landing           Both "did the job land?" reads (terminal cleanup, producer verdict) go through the ONE
 *                     landed-on-main primitive, anchored `committed-since` the job's ledgered `startedAt` (stream
 *                     names are reused: an old landed tip of the same name is not this job's landing).
 */
import { randomUUID } from 'node:crypto'
import { existsSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { TRUSTED_MAINLINE_REFS } from './dispatch-branch-changes.mts'
import { resolveKovoStateDir } from './kovo-state-dir.mts'
import {
  type GitRun,
  type LandedOnMain,
  landedOnMain,
  readTrainLandingRecords,
  spawnGitRun,
} from './landed-on-main.mts'
import { assertNever } from './merge-infra-verdict.mts'
import { type StreamLiveWork, streamLiveWork } from './kovo-dispatch-lease-queue.mts'
import { createLandingMemo, type LandingMemo } from './landing-judge-memo.mts'
import { queuePath, readQueue } from './merge-train-queue-store.mts'
import { statCached } from './stat-cached-read.mts'
import { STREAM_BRANCH_PREFIX, streamKeyOf } from './merge-train-stream-key.mts'
import {
  type BootIdentity,
  bootIdentity,
  ownerAlive,
  parseBootIdentity,
} from './boot-safe-lock.mts'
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

const LEDGER_SCHEMA = 'kovo.dispatch-job/v1'

type JobLedgerState =
  | { readonly kind: 'running' }
  | { readonly kind: 'landed' }
  | { readonly kind: 'failed'; readonly reason: string }
  | { readonly kind: 'cancelled'; readonly reason: string }

interface DispatchJobRecord {
  readonly schema: typeof LEDGER_SCHEMA
  readonly stream: string
  readonly branch: string
  readonly pid: number
  /** bootIdentity(pid); null = a pre-boot-id record (PID probe only). */
  readonly owner: BootIdentity | null
  readonly worktreePath: string
  /** null: the last worker kept no session (a codex / agy backend, an older remote worker-exec, or it never spawned). */
  readonly session: WorkerSessionFacts | null
  readonly node: string | null
  readonly state: JobLedgerState
  /** ISO-8601 instant this dispatcher first armed the job: the landing freshness anchor. */
  readonly startedAt: string
  readonly updatedAt: string
}

type LedgerRead =
  | { readonly kind: 'ok'; readonly record: DispatchJobRecord }
  | { readonly kind: 'missing' }
  | { readonly kind: 'unreadable'; readonly why: string }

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
// The per-stream dispatch job ledger
// ---------------------------------------------------------------------------------------------

const ledgerPath = (stream: string, env: Env) =>
  join(resolveKovoStateDir(env), 'dispatch-jobs', `${stream}.json`)

function readJobRecord(stream: string, env: Env): LedgerRead {
  let text: string
  try {
    text = readFileSync(ledgerPath(stream, env), 'utf8')
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') return { kind: 'missing' }
    return { kind: 'unreadable', why: errText(err) }
  }
  try {
    const r = JSON.parse(text)
    const shaped =
      r?.schema === LEDGER_SCHEMA &&
      r.stream === stream &&
      Number.isInteger(r.pid) &&
      typeof r.startedAt === 'string' &&
      r.state?.kind
    return shaped
      ? { kind: 'ok', record: { ...r, owner: parseBootIdentity(r.owner) } as DispatchJobRecord }
      : { kind: 'unreadable', why: 'off-schema record' }
  } catch (err) {
    return { kind: 'unreadable', why: errText(err) }
  }
}

function writeJobRecord(record: DispatchJobRecord, env: Env): void {
  const file = ledgerPath(record.stream, env)
  mkdirSync(dirname(file), { recursive: true })
  const tmp = `${file}.${process.pid}.tmp`
  writeFileSync(tmp, `${JSON.stringify(record)}\n`, { mode: 0o600 })
  renameSync(tmp, file)
}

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
  readonly branch: string
  readonly worktreePath: string
  readonly baseSha: string
  readonly startTip: string | null
  readonly startedAt: string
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
  const read = readJobRecord(stream, deps.env)
  if (read.kind === 'missing')
    return { kind: 'session_gone', reason: 'no dispatch-job ledger record' }
  if (read.kind === 'unreadable')
    return { kind: 'session_gone', reason: `ledger unreadable: ${read.why}` }
  const { session, node, pid, startedAt, branch } = read.record
  if (pid !== process.pid || startedAt !== t.startedAt || branch !== t.branch)
    return {
      kind: 'session_gone',
      reason: `ledger record is another dispatch's (pid=${pid} branch=${branch} started=${startedAt})`,
    }
  if (!session)
    return {
      kind: 'session_gone',
      reason: `worker on node=${node ?? '-'} kept no session (codex/agy keep none; an older worker-exec on a remote node)`,
    }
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
  // A fresh session supersedes the ledgered one: drop its transcript when this dispatcher owned it (an escalated or
  // fallback re-dispatch) or its dispatcher died unsettled (kill -9). A live foreign owner keeps it.
  const dropSupersededTranscript = (stream: string, prior: LedgerRead) => {
    if (prior.kind !== 'ok' || !prior.record.session) return
    if (prior.record.pid === process.pid || !ownerAlive(prior.record.pid, prior.record.owner))
      dropSession(stream, prior.record.session)
  }
  const settleOne = (stream: string, t: Tracked, root: string | null) => {
    const read = readJobRecord(stream, env)
    if (read.kind !== 'ok' || read.record.pid !== process.pid) return // a newer dispatch owns the stream now
    const tip = root ? tipOf(root, t.branch) : null
    const ownTip = tip !== null && tip !== t.baseSha && tip !== t.startTip
    let onMain = false
    if (ownTip && root !== null) {
      const run: GitRun = args => {
        const r = git(root, args)
        return { status: r.code, stdout: r.stdout, stderr: r.stderr ?? '' }
      }
      try {
        onMain = branchLanding(t.branch, t.startedAt, env, run).kind === 'landed'
      } catch (err) {
        say(
          `${PRE} WORKER_SESSION_LANDING_UNKNOWN job=${stream} reason=${JSON.stringify(errText(err))} ` +
            '(settling as not landed: the worktree is kept)',
        )
      }
    }
    const row = t.lastRow
    const state: JobLedgerState = onMain
      ? { kind: 'landed' }
      : row?.exit === deps.abortExit
        ? { kind: 'cancelled', reason: 'aborted' }
        : {
            kind: 'failed',
            reason: row ? String(row.detail ?? `exit ${row.exit}`) : 'no settled row',
          }
    const s = read.record.session
    const dropped = s ? dropSession(stream, s) : 'none'
    let wt = 'kept'
    if (
      state.kind === 'landed' &&
      s?.kind === 'local' &&
      root &&
      resolve(s.worktreePath) !== resolve(root) &&
      existsSync(s.worktreePath)
    ) {
      const rm = git(root, ['worktree', 'remove', s.worktreePath])
      wt =
        rm.code === 0
          ? 'removed'
          : `kept:${
              String(rm.stderr ?? '')
                .trim()
                .split('\n')[0] || `exit ${rm.code}`
            }`
    }
    writeJobRecord({ ...read.record, state, updatedAt: new Date().toISOString() }, env)
    say(
      `${PRE} WORKER_SESSION_CLOSED job=${stream} state=${state.kind} session=${dropped} ` +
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
        if (!tracked.has(j.stream)) {
          const startTip = root ? tipOf(root, branch) : null
          tracked.set(j.stream, {
            branch,
            worktreePath: j.local.worktree,
            baseSha: j.baseSha,
            startTip,
            startedAt: new Date().toISOString(),
            lastRow: null,
          })
        }
        const prior = readJobRecord(j.stream, env)
        if (session.kind === 'fresh') dropSupersededTranscript(j.stream, prior)
        const keep = session.kind === 'resume' && prior.kind === 'ok' ? prior.record.session : null
        writeJobRecord(
          {
            schema: LEDGER_SCHEMA,
            stream: j.stream,
            branch,
            pid: process.pid,
            owner: bootIdentity(process.pid),
            worktreePath: j.local.worktree,
            session: keep,
            node: keep?.node ?? null,
            state: { kind: 'running' },
            startedAt: (tracked.get(j.stream) as Tracked).startedAt,
            updatedAt: new Date().toISOString(),
          },
          env,
        )
        const cmd = `${sessionLine(session)}\n${j.runBatchJob.cmd}`
        const cpuFloor = keep?.kind === 'remote' ? { cpuFloor: true as const } : {}
        j.runBatchJob = { ...j.runBatchJob, ...cpuFloor, cmd }
      }
    },
    observe(bj) {
      if (!tracked.has(bj.name)) return
      let log = ''
      try {
        log = bj.logPath ? readFileSync(bj.logPath, 'utf8') : ''
      } catch {
        log = '' // no job log: the worker kept no session we can attest
      }
      const read = readJobRecord(bj.name, env)
      if (read.kind !== 'ok') return
      // No marker: a codex / older remote run keeps none (`arm` cleared it); a resume that never spawned keeps its session.
      const session = parseSessionMarker(log) ?? read.record.session
      const node = session?.node ?? bj.node ?? null
      writeJobRecord({ ...read.record, session, node, updatedAt: new Date().toISOString() }, env)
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
          settleOne(stream, t, root)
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

type FailedVerdict = {
  readonly kind: 'failed'
  readonly branch: string
  readonly stream: string
  readonly pid: number
  readonly state: JobLedgerState['kind']
  readonly reason: string
}
type ProducerVerdict = { readonly kind: 'waiting'; readonly why: string } | FailedVerdict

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

function trainTicketLive(branch: string, env: Env): boolean {
  try {
    const q = readTrainTickets(queuePath({ ...env }))
    return q.entries.some(e => e.branch === branch && e.state !== 'failed' && e.state !== 'landed')
  } catch {
    return true // an unreadable train queue proves nothing: keep waiting (fail closed)
  }
}

/** Why the producer's landing keeps the wait: it landed since `since`, or it cannot be judged (fail closed); else null. */
function landingHold(
  branch: string,
  since: string,
  deps: ProducerDeps,
  memo: LandingMemo,
): string | null {
  let v: LandedOnMain
  try {
    const records = readTrainLandingRecords(queuePath({ ...deps.env }))
    const refs = [`refs/heads/${branch}`, `refs/remotes/origin/${branch}`, ...TRUSTED_MAINLINE_REFS]
    const inputs = JSON.stringify([since, records.filter(r => r.branch === branch)])
    v = memo.judge(branch, refs, inputs, () =>
      branchLanding(branch, since, deps.env, spawnGitRun(deps.repoDir)),
    )
  } catch (err) {
    return `landing check failed: ${errText(err)}`
  }
  switch (v.kind) {
    case 'landed':
      return `landed on main via ${v.via}`
    case 'main_absent':
      return 'no main ref to judge the landing against'
    case 'pending':
      return v.reason === 'fork_point_unknown' ? 'landing undecidable (fork point unknown)' : null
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
  record: DispatchJobRecord,
  deps: ProducerDeps,
  w: ProducerWaiter,
): Promise<ProducerLiveness> {
  if (ownerAlive(record.pid, record.owner)) return { kind: 'ledger-pid', pid: record.pid }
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
  const read = readJobRecord(stream, deps.env)
  if (read.kind !== 'ok')
    return { kind: 'waiting', why: read.kind === 'missing' ? 'no ledger record' : read.why }
  const r = read.record
  const live = await producerLiveness(stream, r, deps, w)
  if (live.kind !== 'none') return { kind: 'waiting', why: livenessWhy(live) }
  if (r.state.kind === 'landed') return { kind: 'waiting', why: 'ledgered landed' }
  const ref = `${STREAM_BRANCH_PREFIX}${stream}`
  if (trainTicketLive(ref, deps.env)) return { kind: 'waiting', why: 'merge-train ticket queued' }
  const hold = landingHold(ref, r.startedAt, deps, w.memo)
  if (hold !== null) return { kind: 'waiting', why: hold }
  const reason =
    r.state.kind === 'running' ? 'dispatcher exited before settling the job' : r.state.reason
  return { kind: 'failed', branch, stream, pid: r.pid, state: r.state.kind, reason }
}

const failedLine = (v: FailedVerdict, label: string) =>
  `${PRE} AFTER_BRANCH_PRODUCER_FAILED${label} branch=${v.branch} stream=${v.stream} state=${v.state} pid=${v.pid} ` +
  `reason=${JSON.stringify(v.reason)} (producer exited without landing; no live replacement, no merge-train ticket)`

/** The first awaited branch whose producer failed terminally, else null. A probe fault keeps the wait (fail closed). */
async function firstFailed(
  branches: readonly string[],
  deps: ProducerDeps,
  w: ProducerWaiter,
): Promise<FailedVerdict | null> {
  for (const b of branches) {
    let v: ProducerVerdict
    try {
      v = await producerVerdict(b, deps, w)
    } catch (err) {
      w.say(
        `${PRE} AFTER_BRANCH_PRODUCER_CHECK_FAILED branch=${b} reason=${JSON.stringify(errText(err))} (waiting)`,
      )
      continue
    }
    if (v.kind === 'failed') return v
  }
  return null
}

/** One fail-fast-watched wait: it ran to its own end, or a producer failed before / while it parked. */
type WatchedWait<R> =
  | { readonly kind: 'settled'; readonly value: R }
  | { readonly kind: 'failed-before-wait'; readonly verdict: FailedVerdict }
  | { readonly kind: 'failed-mid-wait'; readonly verdict: FailedVerdict; readonly value: R }

type WatchDeps = ProducerDeps & { readonly say: Say; readonly pollMs: number }

/**
 * THE `--after-branch` producer fail-fast (dispatch-wide and per DAG node alike): judge every awaited producer before
 * the wait starts (a failed one never parks), then re-judge every `pollMs` while `wait` parks and abort it the moment
 * a producer failed (AFTER_BRANCH_PRODUCER_FAILED, logged once).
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
  let failed: FailedVerdict | null = null
  let timer: NodeJS.Timeout | null = null
  let done = false
  const poll = async () => {
    const v = await firstFailed(branches, deps, w)
    if (done) return
    if (v) {
      failed = v
      deps.say(failedLine(v, label))
      ctl.abort()
      return
    }
    timer = setTimeout(poll, deps.pollMs)
  }
  try {
    const initial = await firstFailed(branches, deps, w)
    if (initial) {
      deps.say(failedLine(initial, label))
      return { kind: 'failed-before-wait', verdict: initial }
    }
    if (branches.length) timer = setTimeout(poll, deps.pollMs)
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
      return deps.failedExit
    case 'failed-mid-wait':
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
    const failed = (f: FailedVerdict): NodeQueueResult => ({
      ok: false,
      reason: 'producer-failed',
      waitedSec: Math.round((Date.now() - started) / 1000),
      pending: `branch:${f.branch}(producer-failed)`,
    })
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
