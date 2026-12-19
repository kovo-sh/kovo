#!/usr/bin/env node
/**
 * merge-train-pressure (BACKPRESSURE-2 a): admit or park a new dispatch run by the merge train's predicted wait,
 * replacing the manual "no new non-P0 work while queued > 15" rule. The dispatcher (kovo-dispatch-pressure.mts) calls
 * the exported `admit` before starting a run and re-polls it for a parked stream until it answers `admit`.
 *
 *   node scripts/lib/merge-train-pressure.mts admit --stream <s> --priority critical|high|normal|low
 *        --mode implement|research|review|ops [--critical-reason merge-infra|main-red|p0] [--lease a,b,...]
 *        [--repair-class conflict-repair|post-merge-p0|flaky-fix] [--json]
 *     -> {"kind":"admit","stream":…,"why":{"kind":…}} | {"kind":"park","stream":…,"predictedWaitMin":…,"position":…}
 *   node scripts/lib/merge-train-pressure.mts release --stream <s> [--json]   operator release of a parked run
 *   node scripts/lib/merge-train-pressure.mts status [--json]                 predicted wait, parked runs, last release
 *
 * Train host: every CLI verb reads / writes train-host state (the queue + landing bus the prediction rests on, the
 * ledger the train host's admissions write), so it runs only where `<queue dir>/merge-train-host.json` names this host;
 * elsewhere merge-train-host.mts `routeTrainCli` forwards the exact argv over ssh (stdout / exit code relayed) and a
 * missing record or an unreachable train host fails closed (exit 1), never an admission judged on a stale local queue.
 *
 * Predicted wait (min) = work ahead / branches landed in the last 60 min * 60, where (PRESSURE-PREDICTOR a)
 *   - work ahead = `queued` + `in_flight` tickets of `<queue dir>/merge-train-queue.json` + runs in their
 *     `pre-enqueue-check` phase: live `pre-enqueue-check` pool leases (pool-leases.mjs; a post-job cooldown lease is a
 *     finished job), the last step before a branch enqueues. A coding run that has not reached its check is NOT work
 *     ahead (counting every started run predicted 166 min against a ~49 min real queue wait). A run never counts
 *     itself: its own stream's ticket and every check lease held by its own dispatcher (`ownerPid`) or by the live
 *     DAG run holding its stream (`<state>/dag-runs/<run>/meta.json` pid: its siblings) are excluded; a parked run
 *     holds no check lease. A corrupt / unreadable DAG run descriptor is skipped and reported (stderr
 *     `DISPATCH_BACKPRESSURE_DAG_RUN_SKIPPED`, status `skippedDagRuns`), never an input failure;
 *   - landings = distinct (sha, branch) events of the landing bus `<queue dir>/main-landings.jsonl`.
 * No work ahead predicts 0; an idle train (nothing queued or in flight) predicts 0 even with zero landings in the hour
 * (a quiet hour / overnight must not park forever); a busy train with zero landings in the hour is `stalled` (over
 * target). The target is `FIRST_E2L_SLOWEST_10PCT_TARGET_MS` (15 min, Will 12-18 FIRST-E2L-SLO), defined once here.
 *
 * Rules: under target admits every run; over target parks it. Never parked: `--mode research|review|ops`, an operator
 * `--critical-reason`, a red main (`main-red.lock` in the gate dir), a lease that is wholly merge-train tooling
 * (merge-train-priority.mts `isTrainToolingDiff`), and (NEVER-AGAIN a, superseding BACKPRESSURE-2's "a post-merge P0
 * fix parks") every queue-unblocking repair run (`repairClassOf`): a conflict repair (`targetBranch` / `remerge-*`), a
 * post-merge P0 fix (`closesPostReviews` / `fix-p0-*` / `r305-close-*`) or a flaky-test fix (`fix-flaky-*`). Any other
 * `--priority critical` run (TD-FASTTRACK b, `critical_priority`; the dispatcher defaults its reason to `p0`) is
 * admitted too. Each branch landing after a park releases one parked
 * run (priority, then oldest park), except that while over target every 5th such landing is held (QUEUE-DRAIN a, merge-train-pressure-ledger.mts); a landing
 * with nobody parked before it releases nothing, ever (no banking: eligibility is `parkedAt < mergedAt`).
 * A parked run whose dispatcher (`ownerPid`: the CLI's parent pid / the in-process dispatcher) is gone is dropped.
 *
 * State: the append-only ledger `<state>/dispatch-backpressure.jsonl` (one row per admit / park / release / hold /
 * drop) is the single source of truth; parked runs are its replay. Writers (`admit`, `release`) hold the file-lock.mts
 * lock on it; `status` is a read-only preview. Any failure to read an input (queue, landing bus, DAG runs, ledger) or
 * a busy lock fails OPEN: the run is admitted with `why.kind = fail_open` and the error, and the row is still written.
 * A torn or foreign ledger line is skipped and reported (stderr `DISPATCH_BACKPRESSURE_LEDGER_MALFORMED`, status
 * `malformedLedgerLines`); the next append terminates a torn tail first so it never glues onto it.
 */
import { existsSync, readFileSync, readdirSync } from 'node:fs'
import { join } from 'node:path'
import { parseArgs } from 'node:util'
import { withFileLockSync } from './file-lock.mts'
import { routeTrainCli } from './merge-train-host.mts'
import {
  resolveKovoStateDir,
  resolveKovoStatePath,
  resolveMergeTrainQueueDir,
} from './kovo-state-dir.mts'
import { mainLandingPathsIn, readMainLandingEventsSince } from './main-landing-bus.mts'
import {
  TICKET_PRIORITIES,
  isTrainToolingDiff,
  parseCriticalReason,
  parseTicketPriority,
  type CriticalReason,
  type TicketPriority,
} from './merge-train-priority.mts'
import {
  REPAIR_CLASSES,
  RUN_MODES,
  appendRows,
  applyRow,
  errCode,
  parkedInOrder,
  pidAlive,
  positionOf,
  readLedger,
  reconcile,
  replay,
  replayLedger,
  type AdmitWhy,
  type ExemptReason,
  type Landing,
  type LedgerRow,
  type LedgerState,
  type ParkRow,
  type RepairClass,
  type RunMode,
  type WorkAhead,
} from './merge-train-pressure-ledger.mts'

/** First-enqueue-to-land slowest-10% target (Will 12-18 FIRST-E2L-SLO): the admission threshold. */
export const FIRST_E2L_SLOWEST_10PCT_TARGET_MS = 15 * 60_000
/** The landing-rate window (rule 1: branches landed in the last 60 min). */
const LANDING_RATE_WINDOW_MS = 60 * 60_000
const LEDGER_LOCK = {
  staleMs: 30_000,
  timeoutMs: 10_000,
  retryMs: 20,
  label: 'merge-train-pressure',
  busyCode: 'DISPATCH_BACKPRESSURE_LOCK_BUSY',
} as const
const QUEUE_SCHEMA = 'kovo.merge-train-queue/v1' // merge-train-queue.mjs QUEUE_SCHEMA (not imported: ~0.6 s load)
const LIVE_TICKET_STATES = ['queued', 'in_flight'] as const
// post-job-placement.mts POST_JOB_KIND.preEnqueue / kovo-dispatch-helpers.mjs recordCooldownLease (not imported: ~0.8 s)
const PRE_ENQUEUE_LEASE_KIND = 'pre-enqueue-check'
const COOLDOWN_LEASE_CALLER = 'kovo-dispatch:cooldown'
/** NEVER-AGAIN (a) stream fallback: the prefixes the repair producers mint, for callers without structured fields. */
const REPAIR_STREAM_PREFIXES: readonly (readonly [string, RepairClass])[] = [
  ['remerge-', 'conflict_repair'], // coordinator conflict re-merge of a train-rejected branch
  ['fix-p0-', 'post_merge_p0'], // post-merge-p0-id.mts fix-forward streams
  ['r305-close-', 'post_merge_p0'], // kernel-post-merge-review.mts R3-05 closer branches
  ['fix-flaky-', 'flaky_fix'], // flaky-test-ledger.mts `flakyStream`
]
type Env = NodeJS.ProcessEnv

// ---------------------------------------------------------------------------------------------
// ADTs
// ---------------------------------------------------------------------------------------------

type Prediction =
  | { readonly kind: 'flowing'; readonly waitMin: number }
  | { readonly kind: 'stalled' } // work queued / in flight, zero landings in the window
interface Pressure {
  readonly workAhead: WorkAhead
  readonly landingsLastHour: number
  readonly prediction: Prediction
  readonly overTarget: boolean
}

export type Decision =
  | { readonly kind: 'admit'; readonly stream: string; readonly why: AdmitWhy }
  | {
      readonly kind: 'park'
      readonly stream: string
      readonly predictedWaitMin: number | null
      readonly position: number
      readonly parkedCount: number
      readonly targetMin: number
      readonly workAhead: WorkAhead
      readonly landingsLastHour: number
    }

export interface AdmitRequest {
  readonly stream: string
  readonly priority: TicketPriority
  readonly mode: RunMode
  readonly criticalReason: CriticalReason | null
  readonly lease: readonly string[]
  /** NEVER-AGAIN (a): a queue-unblocking repair run (`repairClassOf`) never parks; null = an ordinary run. */
  readonly repair: RepairClass | null
}

/** The structured repair facts of one run (kovo-dispatch: the job / node target and its post-review closes). */
export interface RepairFacts {
  readonly stream: string
  readonly targetBranch: string | null
  readonly closesPostReviews: readonly string[]
}

/** NEVER-AGAIN (a): the run's repair class from its structured fields, else its stream's producer prefix. */
export function repairClassOf(f: RepairFacts): RepairClass | null {
  if (f.targetBranch !== null) return 'conflict_repair'
  if (f.closesPostReviews.length > 0) return 'post_merge_p0'
  return REPAIR_STREAM_PREFIXES.find(([prefix]) => f.stream.startsWith(prefix))?.[1] ?? null
}

/** One live DAG run's facts: its dispatcher pid (its check leases) and every node stream (membership). */
interface DagRunFacts {
  readonly pid: number
  readonly members: ReadonlySet<string>
}
/** Raw input facts; the pressure is derived per caller (who is asking, who is parked) under the ledger lock. */
interface Inputs {
  readonly tickets: readonly LiveTicket[]
  /** Owner pid of every live non-cooldown `pre-enqueue-check` lease (one per lease). */
  readonly preEnqueueLeasePids: readonly number[]
  readonly dagRuns: readonly DagRunFacts[]
  readonly skippedDagRuns: readonly string[]
  readonly landings: readonly Landing[]
  readonly landingsLastHour: number
  readonly malformedLandingLines: number
}

// ---------------------------------------------------------------------------------------------
// Paths
// ---------------------------------------------------------------------------------------------

function paths(env: Env) {
  const queueDir = resolveMergeTrainQueueDir(env)
  return {
    ledger: join(resolveKovoStateDir(env), 'dispatch-backpressure.jsonl'),
    queue: join(queueDir, 'merge-train-queue.json'),
    landings: mainLandingPathsIn(queueDir).logPath,
    dagRuns: join(resolveKovoStateDir(env), 'dag-runs'), // kovo-dispatch-dag-inbox.mts dagRunsDir
    redLock: join(resolveKovoStatePath('gate', env), 'main-red.lock'),
  }
}
type Paths = ReturnType<typeof paths>

const errText = (err: unknown): string => String((err as Error)?.message ?? err)
const round1 = (n: number): number => Math.round(n * 10) / 10
const targetMin = FIRST_E2L_SLOWEST_10PCT_TARGET_MS / 60_000

// ---------------------------------------------------------------------------------------------
// Inputs (any throw here is an input failure: the caller fails open)
// ---------------------------------------------------------------------------------------------

interface LiveTicket {
  readonly branch: string
  readonly stream: string | null
  readonly state: (typeof LIVE_TICKET_STATES)[number]
}

function readLiveTickets(file: string): LiveTicket[] {
  if (!existsSync(file)) return []
  const data = JSON.parse(readFileSync(file, 'utf8')) as { schema?: unknown; entries?: unknown }
  if (!data || data.schema !== QUEUE_SCHEMA || !Array.isArray(data.entries))
    throw new Error(`merge-train queue ${file} has an unexpected schema`)
  const live: LiveTicket[] = []
  for (const e of data.entries as { branch?: unknown; stream?: unknown; state?: unknown }[]) {
    const state = (LIVE_TICKET_STATES as readonly unknown[]).includes(e?.state)
      ? (e.state as LiveTicket['state'])
      : null
    if (state === null) continue
    if (typeof e.branch !== 'string')
      throw new Error(`merge-train queue ${file}: live ticket without a branch`)
    live.push({ branch: e.branch, stream: typeof e.stream === 'string' ? e.stream : null, state })
  }
  return live
}

/**
 * Live (open, owner alive) DAG runs: dispatcher pid + node membership. A corrupt / unreadable entry (malformed JSON,
 * EACCES, EISDIR, a truncated or foreign descriptor) is skipped and reported, never fails the whole admission open.
 */
async function readDagRuns(dir: string): Promise<{ runs: DagRunFacts[]; skipped: string[] }> {
  let names: string[]
  try {
    names = readdirSync(dir).filter(n => !n.startsWith('.')) // dot dirs are mid-init (published by rename)
  } catch (err) {
    if (errCode(err) === 'ENOENT') return { runs: [], skipped: [] }
    throw err
  }
  if (names.length === 0) return { runs: [], skipped: [] }
  const { readDagRunMeta } = await import('./kovo-dispatch-dag-inbox.mts')
  const runs: DagRunFacts[] = []
  const skipped: string[] = []
  for (const name of names.sort()) {
    let read: ReturnType<typeof readDagRunMeta>
    try {
      read = readDagRunMeta(join(dir, name))
    } catch (err) {
      read = { ok: false, why: errText(err) }
    }
    if (!read.ok) {
      if (read.why === 'no meta.json') continue
      skipped.push(`${name}: ${read.why}`)
      process.stderr.write(
        `merge-train-pressure: DISPATCH_BACKPRESSURE_DAG_RUN_SKIPPED run=${name} ${read.why}\n`,
      )
      continue
    }
    const { meta } = read
    if (meta.closed || !pidAlive(meta.pid)) continue
    runs.push({ pid: meta.pid, members: new Set(meta.nodes.flatMap(n => n.stream ?? [])) })
  }
  return { runs, skipped }
}

/** Owner pids of the live `pre-enqueue-check` leases (pool-leases.mjs prunes dead / expired ones on read). */
async function readPreEnqueueLeasePids(env: Env): Promise<number[]> {
  const { readLeaseSnapshot } = await import('./pool-leases.mjs')
  return readLeaseSnapshot({ env }).leases.flatMap(l =>
    l.jobKind === PRE_ENQUEUE_LEASE_KIND &&
    l.caller !== COOLDOWN_LEASE_CALLER &&
    typeof l.pid === 'number' &&
    Number.isInteger(l.pid)
      ? [l.pid]
      : [],
  )
}

/**
 * PRESSURE-PREDICTOR (a): runs in their `pre-enqueue-check` phase ahead of `self`: every live check lease except
 * those of `self`'s own dispatcher (`ownerPid`) and of the live DAG run holding `self` (its siblings).
 */
function countPreEnqueueAhead(
  inputs: Inputs,
  self: string | null,
  ownerPid: number | null,
): number {
  const own = new Set<number>(ownerPid === null ? [] : [ownerPid])
  if (self !== null) for (const run of inputs.dagRuns) if (run.members.has(self)) own.add(run.pid)
  return inputs.preEnqueueLeasePids.filter(pid => !own.has(pid)).length
}

function readLandings(file: string): { landings: Landing[]; malformed: number } {
  const tail = readMainLandingEventsSince(undefined, file)
  const byKey = new Map<string, Landing>()
  for (const e of tail.events) {
    const key = `${e.sha}\0${e.branch}`
    const mergedAtMs = Date.parse(e.mergedAt)
    const cur = byKey.get(key)
    if (!cur || mergedAtMs < cur.mergedAtMs)
      byKey.set(key, { key, sha: e.sha, branch: e.branch, mergedAt: e.mergedAt, mergedAtMs })
  }
  const landings = [...byKey.values()].sort(
    (a, b) => a.mergedAtMs - b.mergedAtMs || a.key.localeCompare(b.key),
  )
  return { landings, malformed: tail.malformedLines.length }
}

function predict(workAhead: WorkAhead, landingsLastHour: number): Prediction {
  if (workAhead.total === 0) return { kind: 'flowing', waitMin: 0 }
  if (landingsLastHour === 0) {
    // An idle train starts the next ticket at once: only a busy train with no landings in the hour is stalled.
    const idle = workAhead.queued === 0 && workAhead.inFlight === 0
    return idle ? { kind: 'flowing', waitMin: 0 } : { kind: 'stalled' }
  }
  return { kind: 'flowing', waitMin: round1((workAhead.total / landingsLastHour) * 60) }
}

async function readInputs(p: Paths, env: Env, nowMs: number): Promise<Inputs> {
  const tickets = readLiveTickets(p.queue)
  const preEnqueueLeasePids = await readPreEnqueueLeasePids(env)
  const { runs: dagRuns, skipped: skippedDagRuns } = await readDagRuns(p.dagRuns)
  const { landings, malformed } = readLandings(p.landings)
  const landingsLastHour = landings.filter(
    l => l.mergedAtMs > nowMs - LANDING_RATE_WINDOW_MS,
  ).length
  return {
    tickets,
    preEnqueueLeasePids,
    dagRuns,
    skippedDagRuns,
    landings,
    landingsLastHour,
    malformedLandingLines: malformed,
  }
}

/** The pressure as seen by `self` and its dispatcher `ownerPid` (both null: an observer). */
function pressureOf(inputs: Inputs, self: string | null, ownerPid: number | null): Pressure {
  const preEnqueue = countPreEnqueueAhead(inputs, self, ownerPid)
  // A re-dispatched stream's own live ticket is the branch this run replaces, never work ahead of it.
  const ahead = inputs.tickets.filter(
    t => self === null || (t.stream !== self && t.branch !== `agents/${self}`),
  )
  const queued = ahead.filter(t => t.state === 'queued').length
  const inFlight = ahead.length - queued
  const { landingsLastHour } = inputs
  const total = queued + inFlight + preEnqueue
  const workAhead = { queued, inFlight, preEnqueue, total }
  const prediction = predict(workAhead, landingsLastHour)
  const overTarget = prediction.kind === 'stalled' || prediction.waitMin > targetMin
  return { workAhead, landingsLastHour, prediction, overTarget }
}

const predictedWaitMin = (p: Prediction): number | null => (p.kind === 'flowing' ? p.waitMin : null)

// ---------------------------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------------------------

function exemption(req: AdmitRequest, p: Paths): ExemptReason | null {
  if (req.mode !== 'implement') return 'read_only_mode'
  if (req.repair !== null) return req.repair // NEVER-AGAIN (a): a queue-unblocking repair never parks
  if (req.criticalReason !== null) return 'operator_critical'
  if (req.priority === 'critical') return 'critical_priority' // TD-FASTTRACK b: a critical run never parks
  if (existsSync(p.redLock)) return 'main_red'
  if (isTrainToolingDiff(req.lease)) return 'train_tooling'
  return null
}

/**
 * Admit or park one run. `ownerPid` is the dispatcher that re-polls a park (the CLI's parent pid; the in-process
 * dispatcher's own pid): a park whose owner is gone is dropped. Never throws on an input / ledger failure (fail open).
 */
export async function admit(req: AdmitRequest, env: Env, ownerPid: number): Promise<Decision> {
  const p = paths(env)
  const admitRow = (why: AdmitWhy, at: string): LedgerRow => ({
    v: 1,
    at,
    kind: 'admit',
    stream: req.stream,
    priority: req.priority,
    mode: req.mode,
    why,
  })
  const exempt = exemption(req, p)
  // Foreign inputs are read before the ledger lock (the lock guards the ledger only; its body stays synchronous).
  let inputs: Inputs | null = null
  let inputError: string | null = null
  try {
    inputs = await readInputs(p, env, Date.now())
  } catch (err) {
    inputError = errText(err)
  }
  try {
    return withFileLockSync(
      p.ledger,
      (): Decision => {
        const at = new Date().toISOString()
        const state = replayLedger(p.ledger)
        const pressure = inputs ? pressureOf(inputs, req.stream, ownerPid) : null
        const rows =
          inputs && pressure ? reconcile(state, inputs.landings, pressure.overTarget, at) : []
        const decision = decide(
          req,
          state,
          exempt,
          pressure,
          inputError,
          ownerPid,
          at,
          rows,
          admitRow,
        )
        appendRows(p.ledger, rows)
        return decision
      },
      LEDGER_LOCK,
    )
  } catch (err) {
    // Busy lock or an unreadable / unwritable ledger: admit and record it (one O_APPEND write, outside the lock).
    const why: AdmitWhy = { kind: 'fail_open', error: errText(err) }
    try {
      appendRows(p.ledger, [admitRow(why, new Date().toISOString())])
    } catch (writeErr) {
      process.stderr.write(
        `merge-train-pressure: DISPATCH_BACKPRESSURE_LEDGER_UNWRITABLE ${errText(writeErr)}\n`,
      )
    }
    process.stderr.write(
      `merge-train-pressure: DISPATCH_BACKPRESSURE_FAIL_OPEN stream=${req.stream} ${why.error}\n`,
    )
    return { kind: 'admit', stream: req.stream, why }
  }
}

/** The admission rules over the replayed (and reconciled) ledger; pushes this call's admit / park row onto `rows`. */
function decide(
  req: AdmitRequest,
  state: LedgerState,
  exempt: ExemptReason | null,
  pressure: Pressure | null,
  inputError: string | null,
  ownerPid: number,
  at: string,
  rows: LedgerRow[],
  admitRow: (why: AdmitWhy, at: string) => LedgerRow,
): Decision {
  const admitWith = (why: AdmitWhy): Decision => {
    const row = admitRow(why, at)
    applyRow(state, row)
    rows.push(row)
    return { kind: 'admit', stream: req.stream, why }
  }
  if (exempt) return admitWith({ kind: 'exempt', reason: exempt })
  const cur = state.streams.get(req.stream)
  if (cur?.kind === 'released') return admitWith({ kind: 'released', cause: cur.cause })
  if (!pressure) return admitWith({ kind: 'fail_open', error: inputError ?? 'inputs unavailable' })
  const waitMin = predictedWaitMin(pressure.prediction)
  if (!pressure.overTarget)
    return admitWith({ kind: 'under_target', predictedWaitMin: waitMin ?? 0, targetMin })
  if (cur?.kind !== 'parked') {
    const park: ParkRow = {
      v: 1,
      at,
      kind: 'park',
      stream: req.stream,
      priority: req.priority,
      mode: req.mode,
      ownerPid,
      predictedWaitMin: waitMin,
      position: 0,
      workAhead: pressure.workAhead,
      landingsLastHour: pressure.landingsLastHour,
    }
    applyRow(state, park)
    const placed: ParkRow = { ...park, position: positionOf(state, req.stream) }
    applyRow(state, placed)
    rows.push(placed)
  }
  return {
    kind: 'park',
    stream: req.stream,
    predictedWaitMin: waitMin,
    position: positionOf(state, req.stream),
    parkedCount: parkedInOrder(state).length,
    targetMin,
    workAhead: pressure.workAhead,
    landingsLastHour: pressure.landingsLastHour,
  }
}

export type Released =
  | { readonly kind: 'released'; readonly stream: string }
  | { readonly kind: 'not_parked'; readonly stream: string }

/** Operator release of a parked run: its own dispatcher's next admission poll admits it, once. */
export function release(stream: string, env: Env): Released {
  const p = paths(env)
  return withFileLockSync(
    p.ledger,
    () => {
      const state = replayLedger(p.ledger)
      if (state.streams.get(stream)?.kind !== 'parked') return { kind: 'not_parked', stream }
      appendRows(p.ledger, [
        {
          v: 1,
          at: new Date().toISOString(),
          kind: 'release',
          stream,
          cause: { kind: 'operator' },
        },
      ])
      return { kind: 'released', stream }
    },
    LEDGER_LOCK,
  )
}

export type Abandoned =
  | { readonly kind: 'abandoned'; readonly stream: string }
  | { readonly kind: 'not_owner'; readonly stream: string }

/**
 * A parked dispatcher (`ownerPid`) gave up (cancel / timeout): drop its park, or the unconsumed release that freed it,
 * WITHOUT granting a release, so the stream's next dispatch is judged afresh under back-pressure.
 */
export function abandon(stream: string, ownerPid: number, env: Env): Abandoned {
  const p = paths(env)
  return withFileLockSync(
    p.ledger,
    () => {
      const cur = replayLedger(p.ledger).streams.get(stream)
      const owner = cur?.kind === 'parked' ? cur.row.ownerPid : cur?.ownerPid
      if (owner !== ownerPid) return { kind: 'not_owner', stream }
      const at = new Date().toISOString()
      appendRows(p.ledger, [{ v: 1, at, kind: 'drop', stream, reason: 'abandoned', ownerPid }])
      return { kind: 'abandoned', stream }
    },
    LEDGER_LOCK,
  )
}

/** The `status` subcommand payload (read-only preview): `parked` is the parked-run list the liveness watchdog reads. */
export async function status(env: Env) {
  const p = paths(env)
  const ledger = readLedger(p.ledger)
  const state = replay(ledger.rows)
  const nowMs = Date.now()
  let inputs: Inputs | null = null
  let inputError: string | null = null
  try {
    inputs = await readInputs(p, env, nowMs)
  } catch (err) {
    inputError = errText(err)
  }
  const pressure = inputs ? pressureOf(inputs, null, null) : null
  if (inputs && pressure)
    reconcile(state, inputs.landings, pressure.overTarget, new Date(nowMs).toISOString()) // preview: never written
  const parked = parkedInOrder(state).map((r, i) => ({
    stream: r.stream,
    priority: r.priority,
    parkedAt: r.at,
    position: i + 1,
  }))
  return {
    kind: 'status' as const,
    targetMin,
    predictedWaitMin: pressure ? predictedWaitMin(pressure.prediction) : null,
    prediction: pressure?.prediction.kind ?? null,
    overTarget: pressure?.overTarget ?? null,
    workAhead: pressure?.workAhead ?? null,
    landingsLastHour: pressure?.landingsLastHour ?? null,
    malformedLandingLines: inputs?.malformedLandingLines ?? null,
    malformedLedgerLines: ledger.malformedLines,
    skippedDagRuns: inputs?.skippedDagRuns ?? null,
    inputError,
    mainRed: existsSync(p.redLock),
    parkedCount: parked.length,
    parked,
    lastRelease: state.lastRelease,
    sources: {
      ledger: p.ledger,
      queue: p.queue,
      landings: p.landings,
      dagRuns: p.dagRuns,
      redLock: p.redLock,
    },
  }
}

// ---------------------------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------------------------

class UsageError extends Error {}

const PRESSURE_CLI = 'scripts/lib/merge-train-pressure.mts'
/** CLI verbs that read / write train-host state: run only on the merge-train host (merge-train-host.mts). */
const TRAIN_HOST_COMMANDS: ReadonlySet<string | undefined> = new Set(['admit', 'release', 'status'])

function parseMode(raw: string | undefined): RunMode {
  if ((RUN_MODES as readonly unknown[]).includes(raw)) return raw as RunMode
  throw new UsageError(`--mode must be one of ${RUN_MODES.join('|')} (got '${String(raw)}')`)
}

/** `--repair-class conflict-repair|post-merge-p0|flaky-fix` (the CLI spelling of a RepairClass); absent: null. */
function parseRepairClass(raw: string | undefined): RepairClass | null {
  if (raw === undefined) return null
  const repair = raw.replaceAll('-', '_')
  if ((REPAIR_CLASSES as readonly string[]).includes(repair)) return repair as RepairClass
  const spelled = REPAIR_CLASSES.map(c => c.replaceAll('_', '-')).join('|')
  throw new UsageError(`--repair-class must be one of ${spelled} (got '${raw}')`)
}

function requireStream(raw: string | undefined): string {
  if (!raw?.trim()) throw new UsageError('--stream <s> is required')
  return raw.trim()
}

function parseAdmit(values: Record<string, string | boolean | undefined>): AdmitRequest {
  const str = (k: string) => (typeof values[k] === 'string' ? (values[k] as string) : undefined)
  let priority: TicketPriority | null
  let criticalReason: CriticalReason | null
  try {
    priority = parseTicketPriority(str('priority'))
    criticalReason = parseCriticalReason(str('critical-reason'))
  } catch (err) {
    throw new UsageError(errText(err))
  }
  if (priority === null)
    throw new UsageError(`--priority must be one of ${TICKET_PRIORITIES.join('|')}`)
  const lease = (str('lease') ?? '')
    .split(',')
    .map(s => s.trim())
    .filter(Boolean)
  const stream = requireStream(str('stream'))
  const repair =
    parseRepairClass(str('repair-class')) ??
    repairClassOf({ stream, targetBranch: null, closesPostReviews: [] })
  return { stream, priority, mode: parseMode(str('mode')), criticalReason, lease, repair }
}

function humanDecision(d: Decision): string {
  if (d.kind === 'admit')
    return `ADMIT stream=${d.stream} why=${d.why.kind}${'reason' in d.why ? `:${d.why.reason}` : ''}`
  return `PARK stream=${d.stream} position=${d.position}/${d.parkedCount} predicted_wait_min=${d.predictedWaitMin ?? 'stalled'} target_min=${d.targetMin}`
}

async function main(argv: readonly string[]): Promise<number> {
  const [cmd, ...rest] = argv
  const { values } = parseArgs({
    args: [...rest],
    options: {
      stream: { type: 'string' },
      priority: { type: 'string' },
      mode: { type: 'string' },
      'critical-reason': { type: 'string' },
      lease: { type: 'string' },
      'repair-class': { type: 'string' },
      json: { type: 'boolean', default: false },
    },
    strict: true,
  })
  if (TRAIN_HOST_COMMANDS.has(cmd)) {
    const route = routeTrainCli(PRESSURE_CLI, argv, resolveMergeTrainQueueDir(process.env))
    if (route.kind === 'forwarded') return route.code
  }
  const out = (v: unknown, human: string) =>
    process.stdout.write(`${values.json ? JSON.stringify(v) : human}\n`)
  switch (cmd) {
    case 'admit': {
      const d = await admit(parseAdmit(values), process.env, process.ppid)
      out(d, humanDecision(d))
      return 0
    }
    case 'release': {
      const r = release(requireStream(values.stream), process.env)
      out(r, `${r.kind.toUpperCase()} stream=${r.stream}`)
      return r.kind === 'released' ? 0 : 1
    }
    case 'status': {
      const s = await status(process.env)
      out(
        s,
        [
          `predicted_wait_min=${s.predictedWaitMin ?? s.prediction ?? 'unknown'} target_min=${s.targetMin} over_target=${s.overTarget}`,
          `work_ahead=${JSON.stringify(s.workAhead)} landings_last_hour=${s.landingsLastHour} main_red=${s.mainRed}`,
          `parked=${s.parkedCount}${s.parked.map(x => ` ${x.stream}(${x.priority})`).join('')}`,
          `last_release=${s.lastRelease ? `${s.lastRelease.stream}@${s.lastRelease.at} via ${s.lastRelease.cause.kind}` : 'none'}`,
          ...(s.inputError ? [`input_error=${s.inputError}`] : []),
          ...(s.malformedLedgerLines.length > 0
            ? [`malformed_ledger_lines=${s.malformedLedgerLines.join(',')}`]
            : []),
        ].join('\n'),
      )
      return 0
    }
    default:
      throw new UsageError(
        'usage: merge-train-pressure.mts admit|release|status [--json] (see the file header)',
      )
  }
}

if (import.meta.main) {
  main(process.argv.slice(2)).then(
    code => {
      process.exitCode = code
    },
    err => {
      process.stderr.write(`merge-train-pressure: ${errText(err)}\n`)
      process.exitCode =
        err instanceof UsageError || errCode(err) === 'ERR_PARSE_ARGS_UNKNOWN_OPTION' ? 2 : 1
    },
  )
}
