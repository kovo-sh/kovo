#!/usr/bin/env node
/**
 * merge-train-pressure (BACKPRESSURE-2 a): admit or park a new dispatch run by the merge train's predicted wait,
 * replacing the manual "no new non-P0 work while queued > 15" rule. The dispatcher (kovo-dispatch-pressure.mts) calls
 * the exported `admit` before starting a run and re-polls it for a parked stream until it answers `admit`.
 *
 *   node scripts/lib/merge-train-pressure.mts admit --stream <s> --priority critical|high|normal|low
 *        --mode implement|research|review|ops [--critical-reason merge-infra|main-red|p0] [--lease a,b,...]
 *        [--repair-class conflict-repair|post-merge-p0|flaky-fix] [--hold] [--json]
 *     -> {"kind":"admit","stream":…,"why":{"kind":…}} | {"kind":"park","stream":…,"prediction":{"kind":…},"position":…}
 *   node scripts/lib/merge-train-pressure.mts release --stream <s> [--json]   operator release of a parked run
 *   node scripts/lib/merge-train-pressure.mts status [--json]                 predicted wait, parked runs, last release
 *
 * Host-local, one path: the CLI verbs and the in-process dispatcher (kovo-dispatch-pressure.mts) read and write the
 * SAME `<state>/dispatch-backpressure.jsonl` on the dispatcher's host, so `release` / `status` always see the runs that
 * host parked and a park's `ownerPid` is a pid on this host. The CLI is never forwarded to the merge-train host: a
 * forwarded `admit` would record a remote sshd-shell pid (dropped `owner_gone` on the next poll), `release` / `status`
 * would read a ledger the local dispatcher never wrote, and an exempt emergency admit would be refused exactly when
 * the train host is down or unrecorded.
 *
 * Prediction (PRESSURE-FRESH-STATS a, merge-train-queue-wait.mts): the LIVE wait of the oldest non-held `queued` ticket
 * of `<queue dir>/merge-train-queue.json` (waiting since the latest of `enqueuedAt` and `requeues[].at`) that the next
 * group may take (merge-train-batch-size.mts). Left out (`WaitsFor`): a ticket whose own pre-enqueue check is being run
 * again (`recheck_pending`, its owner alive), one that gates alone, and a `low` one, which others overtake on purpose:
 * parking new work lands none of them sooner (2027-01-02: such tickets, up to 177 min old, parked 11 runs). `status`
 * names the oldest left-out one. No such queued ticket ahead always admits; otherwise it parks only while that oldest wait exceeds 20 min
 * (`PRESSURE_QUEUED_WAIT_TARGET_MS`). No queue-count cap and no historical window: the pressure clears the moment the
 * old ticket is claimed or lands. The in-flight count and the 60 min landed e2l median (merge-train-e2l.mts) are
 * `status` telemetry only. A run never counts its own stream's ticket as waiting ahead of it.
 *
 * Rules: under target admits every run; over target parks it. Never parked: `--mode research|review|ops`, an operator
 * `--critical-reason`, a red main (`main-red.lock` in the gate dir), a lease that is wholly merge-train tooling
 * (merge-train-priority.mts `isTrainToolingDiff`), a held run that may write tests only (`proof_only`: a prove-review.mts
 * review adds nothing to the train), and (NEVER-AGAIN a, superseding BACKPRESSURE-2's "a post-merge P0
 * fix parks") every queue-unblocking repair run (`repairClassOf`): a conflict repair (`targetBranch` / `remerge-*`), a
 * post-merge P0 fix (`fix-p0-*`) or a flaky-test fix (`fix-flaky-*`). Any other
 * `--priority critical` run (TD-FASTTRACK b, `critical_priority`; the dispatcher defaults its reason to `p0`) is
 * admitted too. Each branch landing after a park releases one parked
 * run (priority, then oldest park), except that while over target every 5th such landing is held (QUEUE-DRAIN a, merge-train-pressure-ledger.mts); a landing
 * with nobody parked before it releases nothing, ever (no banking: eligibility is `parkedAt < mergedAt`).
 * A parked run whose dispatcher (`ownerPid`: the CLI's parent pid / the in-process dispatcher) is gone is dropped.
 *
 * State: the append-only ledger `<state>/dispatch-backpressure.jsonl` (one row per admit / park / release / hold /
 * drop) is the single source of truth; parked runs are its replay. Writers (`admit`, `release`) hold the file-lock.mts
 * lock on it; `status` is a read-only preview. Any failure to read an input (queue, landing bus, ledger) or
 * a busy lock fails OPEN: the run is admitted with `why.kind = fail_open` and the error, and the row is still written.
 * A torn or foreign ledger line is skipped and reported (stderr `DISPATCH_BACKPRESSURE_LEDGER_MALFORMED`, status
 * `malformedLedgerLines`); the next append terminates a torn tail first so it never glues onto it.
 */
import { existsSync, readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { parseArgs } from 'node:util'
import { bootIdentity, ownerAlive, type OwnerAlive, sameOwner } from './boot-safe-lock.mts'
import { withFileLockSync } from './file-lock.mts'
import {
  resolveKovoStateDir,
  resolveKovoStatePath,
  resolveMergeTrainQueueDir,
} from './kovo-state-dir.mts'
import { mainLandingPathsIn, readMainLandingEventsSince } from './main-landing-bus.mts'
import {
  e2lMedianMin,
  latestEnqueueMs,
  measureNormalE2l,
  type NormalE2l,
} from './merge-train-e2l.mts'
import { gatesAlone } from './merge-train-batch-size.mts'
import { activeHold, type HoldView, type OperatorHold } from './merge-train-operator.mts'
import {
  PRESSURE_QUEUED_WAIT_TARGET_MS,
  assess,
  predict,
  type Prediction,
  type Pressure,
  type QueueWaiting,
} from './merge-train-queue-wait.mts'
import {
  TICKET_PRIORITIES,
  entryPriority,
  isTestsOnlyDiff,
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
} from './merge-train-pressure-ledger.mts'
import { recheckPendingFact } from './pre-enqueue-deferral.mts'
import { statCached } from './stat-cached-read.mts'

const LEDGER_LOCK = {
  staleMs: 30_000,
  timeoutMs: 10_000,
  retryMs: 20,
  label: 'merge-train-pressure',
  busyCode: 'DISPATCH_BACKPRESSURE_LOCK_BUSY',
} as const
const QUEUE_SCHEMA = 'kovo.merge-train-queue/v1' // merge-train-queue-store.mts QUEUE_SCHEMA (not imported: ~0.6 s load)
const LIVE_TICKET_STATES = ['queued', 'in_flight'] as const
/** NEVER-AGAIN (a) stream fallback: the prefixes the repair producers mint, for callers without structured fields. */
const REPAIR_STREAM_PREFIXES: readonly (readonly [string, RepairClass])[] = [
  ['remerge-', 'conflict_repair'], // coordinator conflict re-merge of a train-rejected branch
  ['fix-p0-', 'post_merge_p0'], // post-merge-p0-id.mts fix-forward streams
  ['fix-flaky-', 'flaky_fix'], // flaky-test-ledger.mts `flakyStream`
]
type Env = NodeJS.ProcessEnv

// ---------------------------------------------------------------------------------------------
// ADTs
// ---------------------------------------------------------------------------------------------

export type Decision =
  | { readonly kind: 'admit'; readonly stream: string; readonly why: AdmitWhy }
  | {
      readonly kind: 'park'
      readonly stream: string
      readonly prediction: QueueWaiting
      readonly position: number
      readonly parkedCount: number
      readonly queuedWaitTargetMin: number
    }

export interface AdmitRequest {
  readonly stream: string
  readonly priority: TicketPriority
  readonly mode: RunMode
  readonly criticalReason: CriticalReason | null
  readonly lease: readonly string[]
  /** NEVER-AGAIN (a): a queue-unblocking repair run (`repairClassOf`) never parks; null = an ordinary run. */
  readonly repair: RepairClass | null
  /** `--hold`: the run's branch is never enqueued, so it adds nothing to the train. */
  readonly held: boolean
}

/** The structured repair facts of one run (kovo-dispatch: the job / node target). */
export interface RepairFacts {
  readonly stream: string
  readonly targetBranch: string | null
}

/** NEVER-AGAIN (a): the run's repair class from its structured fields, else its stream's producer prefix. */
export function repairClassOf(f: RepairFacts): RepairClass | null {
  if (f.targetBranch !== null) return 'conflict_repair'
  return REPAIR_STREAM_PREFIXES.find(([prefix]) => f.stream.startsWith(prefix))?.[1] ?? null
}

/** Raw input facts; the pressure is derived per caller (who is asking) under the ledger lock. */
interface Inputs {
  readonly nowMs: number
  readonly tickets: readonly LiveTicket[]
  /** Telemetry only (`status`): the landed e2l of the last 60 min, never a parking trigger. */
  readonly e2l: NormalE2l
  readonly landings: readonly Landing[]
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
    redLock: join(resolveKovoStatePath('gate', env), 'main-red.lock'),
  }
}
type Paths = ReturnType<typeof paths>

const errText = (err: unknown): string => String((err as Error)?.message ?? err)
const queuedWaitTargetMin = PRESSURE_QUEUED_WAIT_TARGET_MS / 60_000

// ---------------------------------------------------------------------------------------------
// Inputs (any throw here is an input failure: the caller fails open)
// ---------------------------------------------------------------------------------------------

/**
 * What a queued ticket waits for. `operator_hold`: kept queued on purpose (merge-train-operator.mts); `own_check`: its
 * pre-enqueue check is being run again by a live process (a dead owner's ticket is claimable: it waits for the train);
 * `own_turn`: it gates alone, in no group; `higher_priority`: a `low` one, which the other lanes overtake.
 */
type WaitsFor = 'train' | 'operator_hold' | 'own_check' | 'own_turn' | 'higher_priority'

type LiveTicket =
  | {
      readonly state: 'queued'
      readonly branch: string
      readonly stream: string | null
      readonly waitsFor: WaitsFor
      readonly sinceMs: number
    }
  | { readonly state: 'in_flight'; readonly branch: string; readonly stream: string | null }

interface QueueDoc {
  readonly entries: readonly unknown[]
  readonly holds: readonly OperatorHold[]
}

/** The queue's entries and operator holds (no file: an empty queue); an unexpected schema is an input failure. */
function readQueue(file: string): QueueDoc {
  if (!existsSync(file)) return { entries: [], holds: [] }
  const data = JSON.parse(readFileSync(file, 'utf8')) as {
    schema?: unknown
    entries?: unknown
    holds?: unknown
  }
  const holds = data?.holds ?? []
  if (
    !data ||
    data.schema !== QUEUE_SCHEMA ||
    !Array.isArray(data.entries) ||
    !Array.isArray(holds)
  )
    throw new Error(`merge-train queue ${file} has an unexpected schema`)
  return { entries: data.entries, holds: holds as OperatorHold[] }
}

function waitsFor(
  q: QueueDoc,
  e: Record<string, unknown>,
  branch: string,
  queueDir: string,
): WaitsFor {
  if (activeHold(q as HoldView, branch) !== null) return 'operator_hold'
  const recheck = recheckPendingFact(e)
  if (recheck !== null && ownerAlive(recheck.pid, recheck.owner)) return 'own_check'
  if (gatesAlone({ ...e, branch, sha: String(e.sha) }, queueDir)) return 'own_turn'
  return entryPriority(e) === 'low' ? 'higher_priority' : 'train'
}

function liveTickets(file: string, q: QueueDoc): LiveTicket[] {
  const live: LiveTicket[] = []
  for (const e of q.entries as Record<string, unknown>[]) {
    if (!(LIVE_TICKET_STATES as readonly unknown[]).includes(e?.state)) continue
    if (typeof e.branch !== 'string')
      throw new Error(`merge-train queue ${file}: live ticket without a branch`)
    const ticket = { branch: e.branch, stream: typeof e.stream === 'string' ? e.stream : null }
    if (e.state === 'in_flight') {
      live.push({ ...ticket, state: 'in_flight' })
      continue
    }
    const sinceMs = latestEnqueueMs(e)
    if (Number.isNaN(sinceMs))
      throw new Error(
        `merge-train queue ${file}: queued ticket ${e.branch} without a parseable enqueue time`,
      )
    live.push({
      ...ticket,
      state: 'queued',
      waitsFor: waitsFor(q, e, e.branch, dirname(file)),
      sinceMs,
    })
  }
  return live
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

/** A parked run re-asks every poll: both files are parsed again only when they changed (read-only from here on). */
const queueDoc = statCached(readQueue)
const landingLog = statCached(readLandings)

function readInputs(p: Paths, nowMs: number): Inputs {
  const q = queueDoc(p.queue)
  const { landings, malformed } = landingLog(p.landings)
  return {
    nowMs,
    tickets: liveTickets(p.queue, q),
    e2l: measureNormalE2l(q.entries, nowMs),
    landings,
    malformedLandingLines: malformed,
  }
}

/** The pressure as seen by `self` (null: an observer). */
function pressureOf(inputs: Inputs, self: string | null): Pressure {
  // A re-dispatched stream's own live ticket is the branch this run replaces, never waiting ahead of it.
  const ahead = inputs.tickets.filter(
    t => self === null || (t.stream !== self && t.branch !== `agents/${self}`),
  )
  const prediction = predict({
    queuedSinceMs: ahead.flatMap(t =>
      t.state === 'queued' && t.waitsFor === 'train' ? [t.sinceMs] : [],
    ),
    inFlight: ahead.filter(t => t.state === 'in_flight').length,
    nowMs: inputs.nowMs,
  })
  return assess(prediction)
}

/** The longest-waiting queued ticket the pressure leaves out, so that nobody forgets it (never one held on purpose). */
function oldestLeftOut(inputs: Inputs) {
  const oldest = inputs.tickets
    .flatMap(t =>
      t.state === 'queued' && t.waitsFor !== 'train' && t.waitsFor !== 'operator_hold' ? [t] : [],
    )
    .sort((a, b) => a.sinceMs - b.sinceMs)[0]
  if (oldest === undefined) return null
  const waitMin = Math.max(0, Math.round((inputs.nowMs - oldest.sinceMs) / 60_000))
  return { branch: oldest.branch, waitMin, waitsFor: oldest.waitsFor }
}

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
  if (req.held && isTestsOnlyDiff(req.lease)) return 'proof_only'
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
    inputs = readInputs(p, Date.now())
  } catch (err) {
    inputError = errText(err)
  }
  try {
    return withFileLockSync(
      p.ledger,
      (): Decision => {
        const at = new Date().toISOString()
        const state = replayLedger(p.ledger)
        const pressure = inputs ? pressureOf(inputs, req.stream) : null
        const rows =
          inputs && pressure ? reconcile(state, inputs.landings, pressure.kind === 'over', at) : []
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
  if (pressure.kind === 'under')
    return admitWith({ kind: 'under_target', prediction: pressure.prediction, queuedWaitTargetMin })
  const { prediction } = pressure
  if (cur?.kind !== 'parked') {
    const park: ParkRow = {
      v: 1,
      at,
      kind: 'park',
      stream: req.stream,
      priority: req.priority,
      mode: req.mode,
      ownerPid,
      owner: bootIdentity(ownerPid),
      position: 0,
      prediction,
    }
    applyRow(state, park)
    const placed: ParkRow = { ...park, position: positionOf(state, req.stream) }
    applyRow(state, placed)
    rows.push(placed)
  }
  return {
    kind: 'park',
    stream: req.stream,
    prediction,
    position: positionOf(state, req.stream),
    parkedCount: parkedInOrder(state).length,
    queuedWaitTargetMin,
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

/**
 * The live dispatcher pid holding `stream` parked (or released, admission not yet consumed) under back-pressure, else
 * null. Read-only (no ledger lock, no reconcile write): a single-job dispatch parks here BEFORE it takes the stream
 * claim or cuts the branch, so this is the after-branch wait's only witness that the producer is alive. Throws on an
 * unreadable ledger (the caller fails closed: keep waiting).
 */
export function liveParkOwner(stream: string, env: Env, isPidAlive: OwnerAlive): number | null {
  const cur = replayLedger(paths(env).ledger).streams.get(stream)
  if (cur === undefined) return null
  const { ownerPid, owner } = cur.kind === 'parked' ? cur.row : cur
  return isPidAlive(ownerPid, owner) && sameOwner(ownerPid, owner) ? ownerPid : null
}

/** The `status` subcommand body (read-only preview): `parked` is the parked-run list the liveness watchdog reads. */
export async function status(env: Env) {
  const p = paths(env)
  const ledger = readLedger(p.ledger)
  const state = replay(ledger.rows)
  const nowMs = Date.now()
  let inputs: Inputs | null = null
  let inputError: string | null = null
  try {
    inputs = readInputs(p, nowMs)
  } catch (err) {
    inputError = errText(err)
  }
  const pressure = inputs ? pressureOf(inputs, null) : null
  if (inputs && pressure)
    reconcile(state, inputs.landings, pressure.kind === 'over', new Date(nowMs).toISOString()) // preview: never written
  const parked = parkedInOrder(state).map((r, i) => ({
    stream: r.stream,
    priority: r.priority,
    parkedAt: r.at,
    position: i + 1,
  }))
  return {
    kind: 'status' as const,
    queuedWaitTargetMin,
    prediction: pressure?.prediction ?? null,
    overTarget: pressure ? pressure.kind === 'over' : null,
    oldestLeftOut: inputs ? oldestLeftOut(inputs) : null,
    // Telemetry only: the landed e2l of the last 60 min (median / sample count / excluded), never a parking trigger.
    e2lMedianMin: inputs ? e2lMedianMin(inputs.e2l) : null,
    e2lSamples: inputs?.e2l.samplesMin.length ?? null,
    excludedE2lTickets: inputs?.e2l.excluded ?? null,
    malformedLandingLines: inputs?.malformedLandingLines ?? null,
    malformedLedgerLines: ledger.malformedLines,
    inputError,
    mainRed: existsSync(p.redLock),
    parkedCount: parked.length,
    parked,
    lastRelease: state.lastRelease,
    sources: {
      ledger: p.ledger,
      queue: p.queue,
      landings: p.landings,
      redLock: p.redLock,
    },
  }
}

// ---------------------------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------------------------

class UsageError extends Error {}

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
    parseRepairClass(str('repair-class')) ?? repairClassOf({ stream, targetBranch: null })
  const held = values.hold === true
  return { stream, priority, mode: parseMode(str('mode')), criticalReason, lease, repair, held }
}

/** `queued=<n> oldest_queued_wait_min=<m|none> in_flight=<k>` (queued: tickets ahead that wait for the train). */
function predictionText(p: Prediction): string {
  switch (p.kind) {
    case 'drained':
      return `queued=0 oldest_queued_wait_min=none in_flight=${p.inFlight}`
    case 'waiting':
      return `queued=${p.queued} oldest_queued_wait_min=${p.oldestWaitMin} in_flight=${p.inFlight}`
  }
}

function humanDecision(d: Decision): string {
  if (d.kind === 'admit')
    return `ADMIT stream=${d.stream} why=${d.why.kind}${'reason' in d.why ? `:${d.why.reason}` : ''}`
  return `PARK stream=${d.stream} position=${d.position}/${d.parkedCount} ${predictionText(d.prediction)} queued_wait_target_min=${d.queuedWaitTargetMin}`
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
      hold: { type: 'boolean', default: false },
      json: { type: 'boolean', default: false },
    },
    strict: true,
  })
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
          `${s.prediction ? predictionText(s.prediction) : 'prediction=unknown'} queued_wait_target_min=${s.queuedWaitTargetMin} over_target=${s.overTarget}`,
          `oldest_left_out=${s.oldestLeftOut ? `${s.oldestLeftOut.branch} wait_min=${s.oldestLeftOut.waitMin} waits_for=${s.oldestLeftOut.waitsFor}` : 'none'}`,
          `e2l_median_min=${s.e2lMedianMin ?? 'none'} e2l_samples=${s.e2lSamples} excluded_e2l_tickets=${s.excludedE2lTickets} main_red=${s.mainRed}`,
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
