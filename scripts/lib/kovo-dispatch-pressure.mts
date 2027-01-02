/**
 * kovo-dispatch-pressure (BACKPRESSURE-2 a, coordinator half): the dispatcher's merge-train admission handshake.
 *
 * Right before a job's worker is placed / spawned (after --validate / --dry-run and the --after-branch park), every
 * job of the plan is admitted by merge-train-pressure.mts `admit` (in process: no CLI subprocess). A `park` answer
 * logs one `[kovo-dispatch] PRESSURE_PARK stream=<s> oldest_queued_wait_min=<n> position=<k>` line and re-polls at $0
 * (no LLM, no worker) every --queue-poll-ms until `admit` answers `admit` (a landing released it, the train dropped
 * under target, main went red, ...). The park is bounded by --queue-max-wait-sec (exit QUEUE_WAIT_TIMEOUT_EXIT_CODE)
 * and a SIGINT / SIGTERM anywhere in the handshake (mid-park OR during an in-flight `admit` that answers `admit`)
 * ends it (exit `abortExitCode`: the dispatcher's ABORT_EXIT_CODE); both `abandon` a live park without
 * granting a release, so it never takes a later landing release and its next dispatch is judged afresh. A run that
 * parked re-cuts its plan at the post-park HEAD before `execute`, so its worker never branches from the stale base. An unexpected admission error fails OPEN (one PRESSURE_FAIL_OPEN line, the job proceeds), matching
 * merge-train-pressure.mts's own fail-open rule, so a broken pressure state never deadlocks dispatch.
 *
 * Request: stream, priority = the job's merge lane (`effectiveMergeLane`, default normal), mode, the job's critical
 * reason (`pressureReason`: `namedCriticalReason`, else `p0` for a job whose merge or fleet lane is `critical`,
 * TD-FASTTRACK b: it starts its worker at once), the DAG node lease, and the repair class (NEVER-AGAIN a, `repairClassOf`):
 * the job's effective `targetBranch` (CLI `--target-branch` or the DAG node's own) makes it a conflict repair,
 * else its stream prefix decides; a repair run is admitted, never parked. A held plan (`--hold`) whose lease is tests only
 * is admitted too: its branch never reaches the train.
 * A stream admitted once stays admitted for the rest of this dispatch run (auto-escalation tiers, timeout resumes).
 * A critical admission (`operator_critical` / `critical_priority`) logs `PRESSURE_ADMIT ... why=<reason>` at once.
 */
import { setTimeout as delay } from 'node:timers/promises'
import {
  QUEUE_POLL_MS,
  QUEUE_WAIT_BUDGET_SEC,
  QUEUE_WAIT_TIMEOUT_EXIT_CODE,
} from './kovo-dispatch-lease-queue.mts'
import { effectiveMergeLane } from './merge-train-drum.mts'
import {
  admit,
  abandon,
  repairClassOf,
  type AdmitRequest,
  type Decision,
} from './merge-train-pressure.mts'
import type { RunMode } from './merge-train-pressure-ledger.mts'
import type { CriticalReason, TicketPriority } from './merge-train-priority.mts'

export const CRITICAL_REASON_FLAG = '--critical-reason'
/** The admission reason of a `critical` job whose operator names none (TD-FASTTRACK b): never its merge ticket's. */
const DEFAULT_PRESSURE_REASON: CriticalReason = 'p0'
const SIGNALS = ['SIGINT', 'SIGTERM'] as const
const errText = (err: unknown): string =>
  err instanceof Error ? err.message : String((err as { message?: unknown } | null)?.message ?? err)

type Env = NodeJS.ProcessEnv
type Say = (line: string) => void

/** The lane-bearing fields of a dispatch job / the CLI options (`effectiveMergeLane`). */
interface LaneFields {
  readonly mergePriority?: TicketPriority
  readonly priority?: TicketPriority
}
/** A job's / the CLI's explicit critical reason (DAG `criticalReason`, `--critical-reason`). */
interface CriticalFields {
  readonly criticalReason?: CriticalReason | null
}
/** One dispatch job as the dispatcher (kovo-dispatch.mjs) hands it over. */
interface DispatchJob extends LaneFields, CriticalFields {
  readonly stream: string
  readonly mode: RunMode
  readonly model?: string
}
/** The dispatcher options this handshake reads. */
interface DispatchOpts extends LaneFields, CriticalFields {
  readonly jobs: readonly DispatchJob[]
  readonly dryRun?: boolean
  /** The job's integration branch (`--target-branch`, or the DAG node's effective target); null = lands on main. */
  readonly targetBranch?: string | null
  readonly queuePollMs?: number
  readonly queueMaxWaitSec?: number
}
interface PlanJob {
  readonly stream: string
  readonly lease?: unknown
}
interface DispatchPlan {
  readonly jobs?: readonly PlanJob[]
  /** Set only on a plan none of whose jobs lands (`planIsHeld`). */
  readonly hold?: boolean
}
interface SignalTarget {
  on(signal: NodeJS.Signals, listener: () => void): unknown
  off(signal: NodeJS.Signals, listener: () => void): unknown
}
interface ExecDeps {
  readonly signalTarget?: SignalTarget
}
interface ResultRow {
  readonly stream: string
  readonly mode: RunMode
  readonly model: string | undefined
  readonly node: null
  readonly exit: number
  readonly detail: string
  readonly tail: string
}
interface ExecResult {
  readonly exitCode: number
  readonly rows: readonly unknown[]
}
type Execute<P, O, D> = (plan: P, opts: O, deps: D) => Promise<ExecResult> | ExecResult
type ParkEnd = 'timeout' | 'aborted'
export type PressureAdmission =
  | { readonly kind: 'admitted'; readonly parked: boolean }
  | { readonly kind: ParkEnd }
interface ParkCtx {
  readonly env: Env
  readonly say: Say
  readonly pollMs: number
  readonly maxWaitSec: number
  readonly signal: AbortSignal
}

/**
 * The critical reason the operator NAMED for a job (DAG `criticalReason`, else the CLI `--critical-reason`), else null.
 * It is the only one a job's merge ticket carries: top worker priority alone never makes a landing an emergency
 * (STRICT-CRITICAL; merge-train-priority.mts `admitTicketLane` caps such a ticket to `high`).
 */
export const namedCriticalReason = (
  job: CriticalFields,
  opts: CriticalFields,
): CriticalReason | null => job.criticalReason ?? opts.criticalReason ?? null

/** The reason that admits a job past merge-train pressure: the named one, else a default for a `critical` lane. */
export function pressureReason(
  job: LaneFields & CriticalFields,
  opts: LaneFields & CriticalFields,
): CriticalReason | null {
  const critical =
    effectiveMergeLane(job, opts) === 'critical' || (job.priority ?? opts.priority) === 'critical'
  return namedCriticalReason(job, opts) ?? (critical ? DEFAULT_PRESSURE_REASON : null)
}

/** The merge-train-pressure admission request of one dispatch job (its entry in `plan` carries the lease). */
export function pressureRequest(
  job: DispatchJob,
  plan: DispatchPlan,
  opts: DispatchOpts,
): AdmitRequest {
  const planJob = plan.jobs?.find(j => j.stream === job.stream)
  return {
    stream: job.stream,
    priority: effectiveMergeLane(job, opts) ?? 'normal',
    mode: job.mode,
    criticalReason: pressureReason(job, opts),
    lease: Array.isArray(planJob?.lease) ? (planJob.lease as string[]) : [],
    repair: repairClassOf({
      stream: job.stream,
      targetBranch: opts.targetBranch ?? null,
    }),
    held: plan.hold === true,
  }
}

/** `admit`, failing open on anything it throws (its own input / ledger failures already fail open inside). */
async function admitOrFailOpen(req: AdmitRequest, env: Env): Promise<Decision> {
  try {
    return await admit(req, env, process.pid)
  } catch (err) {
    return { kind: 'admit', stream: req.stream, why: { kind: 'fail_open', error: errText(err) } }
  }
}

function abandonParked(stream: string, env: Env, say: Say, reason: ParkEnd): void {
  let outcome: string
  try {
    outcome = abandon(stream, process.pid, env).kind
  } catch (err) {
    outcome = `error:${JSON.stringify(errText(err))}` // the owner-gone drop still frees it once this dispatcher exits
  }
  say(`[kovo-dispatch] PRESSURE_PARK_END stream=${stream} reason=${reason} park=${outcome}`)
}

/**
 * An `admit` answer leaves no ledger state to abandon (the admit row is audit only; a consumed release dies with it),
 * so an admission a signal overtook is only logged: the next dispatch of the stream is judged afresh.
 */
function unspentAdmission(stream: string, say: Say): void {
  say(`[kovo-dispatch] PRESSURE_PARK_END stream=${stream} reason=aborted park=admission_unspent`)
}

/**
 * Admit one request, parking ($0) while merge-train-pressure answers `park`. `signal` is the handshake-wide abort
 * (SIGINT / SIGTERM): it is re-checked after EVERY answer, so a signal landing during an in-flight `admit` that answers
 * `admit` still ends the handshake `aborted` (the admission is never spent on a worker). `parked` tells the
 * caller the run waited, so its pre-park plan (baseSha) is stale.
 */
export async function awaitPressureAdmission(
  req: AdmitRequest,
  { env, say, pollMs, maxWaitSec, signal }: ParkCtx,
): Promise<PressureAdmission> {
  const deadline = Date.now() + maxWaitSec * 1000
  let parked = false
  for (;;) {
    const d = await admitOrFailOpen(req, env)
    if (d.kind === 'admit') {
      if (signal.aborted) {
        unspentAdmission(req.stream, say)
        return { kind: 'aborted' }
      }
      if (d.why.kind === 'fail_open')
        say(
          `[kovo-dispatch] PRESSURE_FAIL_OPEN stream=${req.stream} error=${JSON.stringify(d.why.error)}`,
        )
      else if (parked || isCriticalAdmission(d.why))
        say(`[kovo-dispatch] PRESSURE_ADMIT stream=${req.stream} why=${admitTag(d.why)}`)
      return { kind: 'admitted', parked }
    }
    if (!parked) {
      say(
        `[kovo-dispatch] PRESSURE_PARK stream=${req.stream} oldest_queued_wait_min=${d.prediction.oldestWaitMin} position=${d.position}`,
      )
      parked = true
    }
    const left = deadline - Date.now()
    const outcome = signal.aborted
      ? 'aborted'
      : left <= 0
        ? 'timeout'
        : await sleep(Math.min(pollMs, left), signal)
    if (outcome !== 'slept') {
      abandonParked(req.stream, env, say, outcome)
      return { kind: outcome }
    }
  }
}

type AdmitWhy = Extract<Decision, { kind: 'admit' }>['why']
const isCriticalAdmission = (why: AdmitWhy): boolean =>
  why.kind === 'exempt' &&
  (why.reason === 'operator_critical' || why.reason === 'critical_priority')
/** `critical_priority` / `operator_critical` for a critical exemption, else the admission kind. */
const admitTag = (why: AdmitWhy): string =>
  isCriticalAdmission(why) && why.kind === 'exempt' ? why.reason : why.kind

async function sleep(ms: number, signal: AbortSignal): Promise<'slept' | 'aborted'> {
  try {
    await delay(ms, undefined, { signal })
    return 'slept'
  } catch (err) {
    if ((err as { name?: unknown } | null)?.name === 'AbortError') return 'aborted'
    throw err
  }
}

/**
 * Wrap a plan executor `(plan, opts, deps) => { exitCode, rows }` with the admission handshake. `deps.signalTarget`
 * (the DAG's run-scoped signal fan-out) wakes a park; a single-job dispatch listens on `process`. The SIGINT / SIGTERM
 * listener spans the WHOLE handshake (every job's admit plus the gap before `execute`), so a signal at any point of it
 * ends it `aborted` and never spawns a worker. A handshake that parked re-cuts its plan with `replan`
 * (the dispatcher's `planFor`: the plan at the CURRENT HEAD), so the worker branches from the post-park tip, never the
 * stale pre-park baseSha.
 */
export function withMergeTrainPressure<
  P extends DispatchPlan,
  O extends DispatchOpts,
  D extends ExecDeps,
>(
  execute: Execute<P, O, D>,
  {
    env,
    say,
    abortExitCode,
    replan,
  }: {
    readonly env: Env
    readonly say: Say
    readonly abortExitCode: number
    readonly replan: (opts: O) => P
  },
): (plan: P, opts: O, deps?: D) => Promise<ExecResult> {
  const admitted = new Set<string>() // run-scoped (this dispatch): a re-executed admitted stream never re-parks
  return async (plan, opts, deps = {} as D) => {
    if (opts.dryRun) return execute(plan, opts, deps) // a dry run never parks nor writes the ledger
    const pending = opts.jobs.filter(j => !admitted.has(j.stream))
    if (pending.length === 0) return execute(plan, opts, deps)
    const signalTarget = deps.signalTarget ?? process
    const ac = new AbortController()
    const wake = () => ac.abort()
    for (const s of SIGNALS) signalTarget.on(s, wake)
    const ctx: ParkCtx = {
      env,
      say,
      pollMs: opts.queuePollMs ?? QUEUE_POLL_MS,
      maxWaitSec: opts.queueMaxWaitSec ?? QUEUE_WAIT_BUDGET_SEC,
      signal: ac.signal,
    }
    const fresh: string[] = [] // admitted by THIS handshake (unspent on a late signal)
    let parked = false
    let next: P
    try {
      for (const job of pending) {
        const r = await awaitPressureAdmission(pressureRequest(job, plan, opts), ctx)
        if (r.kind !== 'admitted') return parkFailed(opts, r.kind, abortExitCode)
        fresh.push(job.stream)
        parked ||= r.parked
      }
      next = parked ? replan(opts) : plan // the post-park tip: landings moved HEAD while this run waited
      if (ac.signal.aborted) {
        for (const s of fresh) unspentAdmission(s, say)
        return parkFailed(opts, 'aborted', abortExitCode)
      }
    } finally {
      for (const s of SIGNALS) signalTarget.off(s, wake)
    }
    for (const s of fresh) admitted.add(s)
    return execute(next, opts, deps)
  }
}

function parkFailed(opts: DispatchOpts, kind: ParkEnd, abortExitCode: number): ExecResult {
  const exit = kind === 'aborted' ? abortExitCode : QUEUE_WAIT_TIMEOUT_EXIT_CODE
  const detail = `pressure-park-${kind}`
  const rows = opts.jobs.map((j): ResultRow => ({
    stream: j.stream,
    mode: j.mode,
    model: j.model,
    node: null,
    exit,
    detail,
    tail: '',
  }))
  return { exitCode: exit, rows }
}
