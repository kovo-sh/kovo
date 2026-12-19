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
 *   Session custody   An auto-merging Claude implement job on the LOCAL node runs with a host-minted session id: the
 *                     dispatcher exports it on a local-only env line (WORKER_SESSION_ENV, like the resume tip), and
 *                     worker-exec's spawn seam swaps dispatch-worker's `--no-session-persistence` for
 *                     `--session-id <id>` (a fresh worker) or `--resume <id>` (a repair turn). worker-exec reports
 *                     the session it ran on the job log (WORKER_SESSION_MARKER); the dispatcher ledgers it. A remote
 *                     node never persists one: pool-scheduler remote-exec tears its worktree down after every job.
 *   Repair resume     `resolveResume` is a closed union: `resumed` (the ledgered session's worktree and transcript are
 *                     both on this host) or `session_gone` / `node_unreachable` (typed reason). Only `resumed` pins the
 *                     repair local and delivers the structured failure brief as the session's next turn; every other
 *                     outcome logs REPAIR_RESUME_FALLBACK and THEN dispatches a fresh repair worker (never silently).
 *   Terminal cleanup  When the dispatcher finishes, every ledgered stream settles once: its session transcript is
 *                     removed, and a landed job's clean local worktree is removed (`git worktree remove`, never
 *                     --force: a dirty tree is kept and named). A failed job keeps its worktree (handoff / WIP).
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
import {
  existsSync,
  mkdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { homedir } from 'node:os'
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
import { queuePath, readQueue } from './merge-train-queue.mjs'
import { STREAM_BRANCH_PREFIX, streamKeyOf } from './merge-train-stream-key.mts'
import { pidAlive } from './pid-claim.mts'

type Env = Readonly<Record<string, string | undefined>>
type Say = (line: string) => void
type Git = (
  cwd: string,
  args: readonly string[],
) => { code: number; stdout: string; stderr?: string }
const PRE = '[kovo-dispatch]'

/** Local-only env line the dispatcher sets for worker-exec: `fresh:<uuid>` or `resume:<uuid>`. */
const WORKER_SESSION_ENV = 'KOVO_JOB_SESSION'
/** worker-exec reports the session it ran on this job-log line (base64 JSON WorkerSessionFacts). */
const WORKER_SESSION_MARKER = '[kovo-dispatch] WORKER_SESSION b64='
const NO_PERSIST_FLAG = '--no-session-persistence'
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/
const LEDGER_SCHEMA = 'kovo.dispatch-job/v1'

type WorkerSession =
  | { readonly kind: 'fresh'; readonly sessionId: string }
  | { readonly kind: 'resume'; readonly sessionId: string }

/** The session one worker-exec actually ran on (host facts from the executing node). */
interface WorkerSessionFacts {
  readonly sessionId: string
  readonly node: string
  readonly worktreePath: string
  /** The Claude transcript the session persists to (`<config>/projects/<cwd>/<id>.jsonl`). */
  readonly sessionFile: string
}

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
  readonly worktreePath: string
  /** null: the last worker kept no session (a remote node, a codex / agy backend, or it never spawned). */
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
      readonly worktreePath: string
    }
  | { readonly kind: 'session_gone'; readonly reason: string }
  | { readonly kind: 'node_unreachable'; readonly reason: string }

const errText = (err: unknown) => String((err as Error)?.message ?? err).split('\n')[0]

// ---------------------------------------------------------------------------------------------
// worker-exec: the session spawn seam
// ---------------------------------------------------------------------------------------------

/** The Claude Code transcript path of `sessionId` started in `cwd` (its projects dir is the cwd, non-alnum -> '-'). */
function claudeSessionFile(cwd: string, sessionId: string, env: Env): string {
  const config = env.CLAUDE_CONFIG_DIR?.trim() || join(env.HOME?.trim() || homedir(), '.claude')
  let real = resolve(cwd)
  try {
    real = realpathSync(real)
  } catch {
    // not created yet: the spawn creates nothing either; resolveResume then reports the transcript gone
  }
  return join(config, 'projects', real.replace(/[^A-Za-z0-9]/g, '-'), `${sessionId}.jsonl`)
}

const isClaudePrintArgs = (args: readonly string[]) =>
  args.includes('-p') && args.includes('--output-format') && args.includes('stream-json')

function sessionArgs(
  args: readonly string[],
  flag: '--session-id' | '--resume',
  sessionId: string,
): string[] {
  const i = args.indexOf(NO_PERSIST_FLAG)
  if (i < 0)
    throw new Error(
      `dispatch-worker claude args no longer carry ${NO_PERSIST_FLAG}; cannot pin session ${sessionId}`,
    )
  return [...args.slice(0, i), flag, sessionId, ...args.slice(i + 1)]
}

type SpawnImpl = (
  command: string,
  args: readonly string[],
  options: { cwd?: string; env?: Env },
) => unknown

interface WorkerExecSession {
  /** Wraps the claude spawn: fresh = `--session-id` (a re-spawn of a persisted transcript resumes it), else `--resume`. */
  wrap(spawnImpl: SpawnImpl): SpawnImpl
  /** The WORKER_SESSION_MARKER job-log line once a claude spawn ran on the session, else null. */
  marker(): string | null
}

/**
 * worker-exec's session for this run: only a local Claude implement worker whose dispatcher exported
 * WORKER_SESSION_ENV pins one (otherwise `wrap` is the identity: dispatch-worker keeps `--no-session-persistence`).
 * A malformed value throws.
 */
export function openWorkerExecSession(i: {
  readonly implement: boolean
  readonly remote: boolean
  readonly claude: boolean
  readonly env: Env
  readonly node: string
  readonly worktree: string
}): WorkerExecSession {
  const raw = i.env[WORKER_SESSION_ENV]
  if (!i.implement || i.remote || !i.claude || raw === undefined || raw === '')
    return { wrap: spawnImpl => spawnImpl, marker: () => null }
  const [kind, sessionId = ''] = raw.split(':')
  if ((kind !== 'fresh' && kind !== 'resume') || !UUID_RE.test(sessionId))
    throw new Error(`${WORKER_SESSION_ENV} must be fresh:<uuid> or resume:<uuid>`)
  const session: WorkerSession = { kind, sessionId }
  let facts: WorkerSessionFacts | null = null
  return {
    wrap: spawnImpl => (command, args, options) => {
      if (!Array.isArray(args) || !isClaudePrintArgs(args)) return spawnImpl(command, args, options)
      const sessionFile = claudeSessionFile(
        String(options?.cwd ?? i.worktree),
        sessionId,
        options?.env ?? i.env,
      )
      const resume = session.kind === 'resume' || (facts !== null && existsSync(sessionFile))
      facts = { sessionId, node: i.node, worktreePath: i.worktree, sessionFile }
      return spawnImpl(
        command,
        sessionArgs(args, resume ? '--resume' : '--session-id', sessionId),
        options,
      )
    },
    marker: () =>
      facts &&
      `${WORKER_SESSION_MARKER}${Buffer.from(JSON.stringify(facts), 'utf8').toString('base64')}`,
  }
}

function parseSessionMarker(log: string): WorkerSessionFacts | null {
  const line = log.split('\n').findLast(l => l.startsWith(WORKER_SESSION_MARKER))
  if (!line) return null
  try {
    const f = JSON.parse(
      Buffer.from(line.slice(WORKER_SESSION_MARKER.length), 'base64').toString('utf8'),
    )
    const ok = ['sessionId', 'node', 'worktreePath', 'sessionFile'].every(
      k => typeof f?.[k] === 'string',
    )
    return ok && UUID_RE.test(f.sessionId) ? f : null
  } catch {
    return null // a torn marker is "no session": resolveResume then falls back loudly
  }
}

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
      ? { kind: 'ok', record: r as DispatchJobRecord }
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
  runBatchJob: { cmd: string }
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
  /** A merge-failed row's repair dispatch: resume the ledgered session, or log the typed fallback first. */
  repair<O extends { jobs: { stream: string }[]; pool?: string }>(
    o: O,
  ): { opts: O; session: WorkerSession | null }
  /** Attach a repair's resume session to its freshly built plan (consumed by `arm`). */
  pin<P extends { jobs: PlanJob[] }>(plan: P, session: WorkerSession | null): P
  /** Dispatcher end: settle every tracked stream once (state, transcript, landed worktree). */
  close(): void
}

/** Whether `job` runs a persisted Claude session: an auto-merging implement job, or a pinned resume. */
const tracksSession = (j: PlanJob, isLocalCliModel: (m: string) => boolean) =>
  j.mode === 'implement' &&
  Boolean(j.branch) &&
  !isLocalCliModel(j.model) &&
  (Boolean(j.autoMerge) || Boolean(j.workerSession))

const sessionLine = (s: WorkerSession) =>
  `if [ "\${KOVO_POOL_REMOTE:-0}" != 1 ]; then ${WORKER_SESSION_ENV}=${s.kind}:${s.sessionId}; export ${WORKER_SESSION_ENV}; fi`

function resolveResume(
  stream: string,
  deps: { readonly env: Env; readonly localDisabled: () => boolean },
): ResumeOutcome {
  const read = readJobRecord(stream, deps.env)
  if (read.kind === 'missing')
    return { kind: 'session_gone', reason: 'no dispatch-job ledger record' }
  if (read.kind === 'unreadable')
    return { kind: 'session_gone', reason: `ledger unreadable: ${read.why}` }
  const { session, node } = read.record
  if (!session)
    return {
      kind: 'session_gone',
      reason: `worker on node=${node ?? '-'} kept no session (remote-exec worktrees are torn down; codex/agy keep none)`,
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
    worktreePath: session.worktreePath,
  }
}

export function createWorkerSessionTracker(deps: {
  readonly env: Env
  readonly git: Git
  readonly say: Say
  readonly isLocalCliModel: (model: string) => boolean
  readonly localDisabled: () => boolean
  readonly abortExit: number
}): WorkerSessionTracker {
  const { env, git, say } = deps
  const tracked = new Map<string, Tracked>()
  let root: string | null = null // the first armed plan's repo (every plan of one dispatcher shares it)
  const tipOf = (root: string, branch: string) => {
    const r = git(root, ['rev-parse', '--verify', '-q', `refs/heads/${branch}^{commit}`])
    return r.code === 0 ? r.stdout.trim() || null : null
  }
  // A fresh session supersedes the ledgered one: drop its transcript when this dispatcher owned it (an escalated or
  // fallback re-dispatch) or its dispatcher died unsettled (kill -9). A live foreign owner keeps it.
  const dropSupersededTranscript = (prior: LedgerRead) => {
    if (prior.kind !== 'ok' || !prior.record.session) return
    if (prior.record.pid === process.pid || !pidAlive(prior.record.pid))
      rmSync(prior.record.session.sessionFile, { force: true })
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
    if (s) rmSync(s.sessionFile, { force: true })
    let wt = 'kept'
    if (
      state.kind === 'landed' &&
      s &&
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
      `${PRE} WORKER_SESSION_CLOSED job=${stream} state=${state.kind} session=${s ? 'removed' : 'none'} ` +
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
        if (session.kind === 'fresh') dropSupersededTranscript(prior)
        const keep = session.kind === 'resume' && prior.kind === 'ok' ? prior.record.session : null
        writeJobRecord(
          {
            schema: LEDGER_SCHEMA,
            stream: j.stream,
            branch,
            pid: process.pid,
            worktreePath: j.local.worktree,
            session: keep,
            node: keep?.node ?? null,
            state: { kind: 'running' },
            startedAt: (tracked.get(j.stream) as Tracked).startedAt,
            updatedAt: new Date().toISOString(),
          },
          env,
        )
        j.runBatchJob = { ...j.runBatchJob, cmd: `${sessionLine(session)}\n${j.runBatchJob.cmd}` }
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
      // No marker: a remote / codex run keeps none (`arm` cleared it); a resume that never spawned keeps its session.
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
    repair(o) {
      const stream = o.jobs[0]?.stream ?? ''
      const outcome = tracked.has(stream)
        ? resolveResume(stream, deps)
        : ({ kind: 'session_gone', reason: 'stream not tracked by this dispatcher' } as const)
      switch (outcome.kind) {
        case 'resumed':
          say(
            `${PRE} REPAIR_RESUME_SESSION job=${stream} session=${outcome.sessionId} node=${outcome.node} ` +
              `worktree=${outcome.worktreePath} (the failure brief is the session's next turn)`,
          )
          return {
            opts: { ...o, pool: 'local' },
            session: { kind: 'resume', sessionId: outcome.sessionId },
          }
        case 'session_gone':
        case 'node_unreachable':
          say(
            `${PRE} REPAIR_RESUME_FALLBACK job=${stream} reason=${outcome.kind} ` +
              `detail=${JSON.stringify(outcome.reason)} (dispatching a fresh repair worker)`,
          )
          return { opts: o, session: null }
        default:
          return assertNever(outcome)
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
}

function trainTicketLive(branch: string, env: Env): boolean {
  try {
    const q = readQueue(queuePath({ ...env })) as {
      entries: readonly { branch?: string; state?: string }[]
    }
    return q.entries.some(e => e.branch === branch && e.state !== 'failed' && e.state !== 'landed')
  } catch {
    return true // an unreadable train queue proves nothing: keep waiting (fail closed)
  }
}

/** Why the producer's landing keeps the wait: it landed since `since`, or it cannot be judged (fail closed); else null. */
function landingHold(branch: string, since: string, deps: ProducerDeps): string | null {
  let v: LandedOnMain
  try {
    v = branchLanding(branch, since, deps.env, spawnGitRun(deps.repoDir))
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
  if (pidAlive(record.pid)) return { kind: 'ledger-pid', pid: record.pid }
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
  const hold = landingHold(ref, r.startedAt, deps)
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
  const w: ProducerWaiter = { nodeId: at.nodeId, say: deps.say }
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
