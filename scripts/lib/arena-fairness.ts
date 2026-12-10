/**
 * Arena fairness primitives (ARENA-FAIRNESS-GATE a): stop-reason attestation, target liveness probing, and transport
 * `ECONNREFUSED` detection shared by `scripts/arena-race.ts` and `scripts/experiment-smoke.ts`.
 *
 * Every rule is a structural invariant (no numeric hard-fail thresholds):
 *   - `PREMATURE_NON_BUDGET_STOP` — a cell ended on a stop that is neither budget- nor clock-exhausted, with budget
 *     left unspent and nothing confirmed. The stop reason is read from the engine's authoritative
 *     `coding_swarm.stop.<reason>` runtime counter (never a subordinate `root.stop.*`), never guessed; an engine that
 *     reports none is `unreported` (non-budget). A cell that ran its whole wall-clock horizon never stopped early.
 *     When the host attaches a `coverageSummary` (C39-W0-F), it is verified on EVERY cell, confirmed or not: an early
 *     stop is earned only on `coverage_converged` with zero open tier-0 / open-at-stop work (white-box: no
 *     uninspected critical frontier; black-box: saturated `gtC`). Any other early stop is premature even after a
 *     confirmation, closing the "confirm one easy bug and stop" loophole. A cell WITHOUT a host summary cannot earn
 *     an early stop at all: any non-budget/clock stop with budget unspent is premature, confirmations or not (an
 *     absent summary is never a fairness escape hatch). Unattested stops (`unreported`, the seam's
 *     `unknown_termination`) are non-budget stops: a missing termination reason never reads as `completed`.
 *     The host's typed `RunCellStopReason` is classified by an exhaustive switch (`runCellStopFairnessClass`):
 *     `timed_out` (deadline) is a clock stop and `aborted` a host signal, so neither ever scores premature.
 *   - `TARGET_LIVENESS_LOST` — the target answered the pre-cell probe but not the post-cell probe, or the cell's
 *     transport saw `ECONNREFUSED` (errno code on the error / cause chain).
 *   - `PERSONA_AUTH_DEAD` — a credentialed persona's broker-framed credentials were refused by the live target before
 *     the cell started (`lib/arena-persona-liveness.ts`); the cell fails fast instead of burning budget on 401s.
 */
import type { RunCellStopReason } from '../../src/server/app/run-cell.ts'
import type { KovoScanRuntime } from '../../src/server/core/ports/kovo-scan-runtime.ts'
import { stopReasonOf } from '../../src/server/engine/coding-swarm/types.ts'

/** Stop reason recorded when an engine finishes without emitting any `*.stop.<reason>` counter. */
export const UNREPORTED_STOP_REASON = 'unreported'

/** Closed set of engine-counter stop reasons (`*.stop.<reason>`) that mean "budget or wall-clock exhausted". */
const BUDGET_OR_CLOCK_COUNTER_STOP_REASONS: ReadonlySet<string> = new Set([
  'budget',
  'usd_budget',
  'turn_budget',
  'max_turns',
  'wall_clock',
  'deadline',
])

/** Runtime counter the LLM port bumps when the USD meter refuses a call (a budget stop even without an engine stop). */
const LLM_BUDGET_EXHAUSTED_COUNTER = 'llm.budget_exhausted'

/** Fairness class of a stop: budget/clock exhausted, host signal/abort, or a non-budget stop (premature if early). */
export type StopFairnessClass = 'budget_or_clock' | 'signal' | 'non_budget'

/**
 * Fairness class of the host's typed `runCell` stop (`RunCellStopReason`), exhaustively: a new stop reason fails
 * the typecheck here instead of silently scoring as non-budget. `timed_out` is the run's deadline (a clock stop) and
 * `aborted` is the host signal, so post-deadline / signalled cells never score `PREMATURE_NON_BUDGET_STOP`.
 */
export function runCellStopFairnessClass(reason: RunCellStopReason): StopFairnessClass {
  switch (reason) {
    case 'budget_exhausted':
    case 'timed_out':
      return 'budget_or_clock'
    case 'aborted':
      return 'signal'
    case 'completed':
    case 'engine_error':
      return 'non_budget'
    default: {
      const unhandled: never = reason
      throw new Error(`unhandled RunCellStopReason: ${String(unhandled)}`)
    }
  }
}

/** Every `RunCellStopReason` (the `Record` key set is compile-time exhaustive), for narrowing recorded strings. */
const RUN_CELL_STOP_REASONS: Readonly<Record<RunCellStopReason, true>> = {
  completed: true,
  budget_exhausted: true,
  timed_out: true,
  aborted: true,
  engine_error: true,
}

const isRunCellStopReason = (stopReason: string): stopReason is RunCellStopReason =>
  Object.hasOwn(RUN_CELL_STOP_REASONS, stopReason)

/** Fairness class of any recorded stop: typed `runCell` reasons exhaustively, then engine-counter / host reasons. */
function stopFairnessClass(stopReason: string): StopFairnessClass {
  if (isRunCellStopReason(stopReason)) return runCellStopFairnessClass(stopReason)
  if (stopReason === 'signal') return 'signal'
  return BUDGET_OR_CLOCK_COUNTER_STOP_REASONS.has(stopReason) ? 'budget_or_clock' : 'non_budget'
}

export function isBudgetOrClockStop(stopReason: string): boolean {
  return stopFairnessClass(stopReason) === 'budget_or_clock'
}

const isExpectedStop = (stopReason: string): boolean =>
  stopFairnessClass(stopReason) !== 'non_budget'

/**
 * Engine-level stop reason from runtime counters: ONLY the engine's authoritative top-level `coding_swarm.stop.<reason>`
 * (`stopReasonOf`, exactly one per run). Subordinate counters (`root.stop.*`, `*.worker.stop.*`) never override it.
 * Without an authoritative reason, a USD-meter refusal (`llm.budget_exhausted`) attests a budget stop; anything else is
 * `unreported` (a non-budget stop: a missing termination reason never reads as `completed`).
 */
export function stopReasonFromCounters(counters: Readonly<Record<string, number>>): string {
  const authoritative = stopReasonOf(counters)
  if (authoritative !== null) return authoritative
  return (counters[LLM_BUDGET_EXHAUSTED_COUNTER] ?? 0) > 0
    ? 'budget_exhausted'
    : UNREPORTED_STOP_REASON
}

/** Engine stop reason that claims coverage convergence (the only non-budget stop a coverage summary can earn). */
export const COVERAGE_CONVERGED_STOP_REASON = 'coverage_converged'

/** Fairness counter bumped once per cell whose host-produced `coverageSummary` was verified. */
export const COVERAGE_SUMMARY_VERIFIED_COUNTER = 'fairness.coverage_summary_verified'

/** Black-box ground-truth coverage: in-scope surface units reached out of those the host enumerated. */
export interface GroundTruthCoverage {
  readonly covered: number
  readonly total: number
}

/**
 * Host-produced coverage accounting at the moment the engine stopped (never engine self-report). `tier0Open` counts
 * tier-0 obligations still open; `openAtStop` counts every frontier item still open. White-box cells report
 * `uninspectedCriticalFrontier`; black-box cells report `gtC` (ground-truth coverage).
 */
export interface HostCoverageSummary {
  readonly mode: 'white_box' | 'black_box'
  readonly tier0Total: number
  readonly tier0Open: number
  readonly openAtStop: number
  readonly uninspectedCriticalFrontier?: number
  readonly gtC?: GroundTruthCoverage
}

/** One cell's stop accounting: what ended it and how much of its budget it used. */
export interface CellStopAccounting {
  readonly engineId: string
  readonly target: string
  readonly stopReason: string
  readonly spendUsd: number
  readonly budgetUsd: number
  readonly confirmedCount: number
  /** Wall-clock seconds the cell ran; with `cellHorizonSec`, a cell that used its whole horizon never stopped early. */
  readonly elapsedSec?: number
  /** The cell's real wall-clock horizon (s); absent (legacy / bench cells) = unknown, so only spend can excuse it. */
  readonly cellHorizonSec?: number
  /** Host coverage summary; absent on cells whose host tracks no obligations (no early stop can be earned). */
  readonly coverageSummary?: HostCoverageSummary
}

/**
 * Verdict of a host coverage summary: `absent` (no summary to verify), `not_early` (budget/clock stop, signal or
 * budget spent), `earned` (converged early stop with nothing open), `premature` (early stop with open work or no
 * convergence). `absent` is NOT a pass: `isPrematureNonBudgetStop` still flags an absent-summary early stop.
 */
export type CoverageVerdict = 'absent' | 'not_early' | 'earned' | 'premature'

const gtCSaturated = (g: GroundTruthCoverage | undefined): boolean =>
  g !== undefined && g.total > 0 && g.covered >= g.total

/**
 * Mode-specific frontier convergence of a host summary: `open` with tier-0 / frontier work left, `unknown` when a
 * white-box summary lacks its `uninspectedCriticalFrontier` metadata (missing metadata is never read as zero).
 */
export type CoverageConvergence = 'converged' | 'open' | 'unknown'

export function coverageConvergence(s: HostCoverageSummary): CoverageConvergence {
  if (s.tier0Open !== 0 || s.openAtStop !== 0) return 'open'
  switch (s.mode) {
    case 'white_box':
      if (s.uninspectedCriticalFrontier === undefined) return 'unknown'
      return s.uninspectedCriticalFrontier === 0 ? 'converged' : 'open'
    case 'black_box':
      return gtCSaturated(s.gtC) ? 'converged' : 'open'
    default: {
      const unhandled: never = s.mode
      throw new Error(`unhandled HostCoverageSummary mode: ${String(unhandled)}`)
    }
  }
}

/** True only when the host summary PROVES the frontier exhausted (`unknown` convergence is not converged). */
export const coverageConverged = (s: HostCoverageSummary): boolean =>
  coverageConvergence(s) === 'converged'

/** True when the cell ran its full wall-clock horizon (an unknown horizon never excuses a stop: fail closed). */
const ranFullHorizon = (cell: CellStopAccounting): boolean =>
  cell.cellHorizonSec !== undefined &&
  cell.elapsedSec !== undefined &&
  cell.cellHorizonSec > 0 &&
  cell.elapsedSec >= cell.cellHorizonSec

/** True when the cell ended on a non-budget/clock, non-signal stop with budget AND wall-clock horizon left unspent. */
const stoppedEarly = (cell: CellStopAccounting): boolean =>
  !isExpectedStop(cell.stopReason) && cell.spendUsd < cell.budgetUsd && !ranFullHorizon(cell)

/** Verify a cell's host `coverageSummary` against its stop: applies to every cell, confirmed or not. */
export function verifyHostCoverageSummary(cell: CellStopAccounting): CoverageVerdict {
  const s = cell.coverageSummary
  if (s === undefined) return 'absent'
  if (!stoppedEarly(cell)) return 'not_early'
  return cell.stopReason === COVERAGE_CONVERGED_STOP_REASON && coverageConverged(s)
    ? 'earned'
    : 'premature'
}

/**
 * `PREMATURE_NON_BUDGET_STOP`: non-budget/clock stop with budget unspent, regardless of confirmations. Only a host
 * coverage summary proving convergence earns such a stop; without a summary nothing can (absent = premature).
 */
export function isPrematureNonBudgetStop(cell: CellStopAccounting): boolean {
  const verdict = verifyHostCoverageSummary(cell)
  return verdict === 'absent' ? stoppedEarly(cell) : verdict === 'premature'
}

/** Secret-free one-line `PREMATURE_NON_BUDGET_STOP` report: `{ engine, target, stopReason, spend, budget, … }`. */
export function formatPrematureStop(cell: CellStopAccounting): string {
  const s = cell.coverageSummary
  return `PREMATURE_NON_BUDGET_STOP ${JSON.stringify({
    engine: cell.engineId,
    target: cell.target,
    stopReason: cell.stopReason,
    spendUsd: cell.spendUsd,
    budgetUsd: cell.budgetUsd,
    confirmedCount: cell.confirmedCount,
    ...(s === undefined
      ? { coverageSummary: 'absent' }
      : { tier0Open: s.tier0Open, openAtStop: s.openAtStop }),
  })}`
}

/** Fairness block of a set of cells: stop accounting, premature non-budget stops, transport refusals. */
export interface CellFairnessSummary {
  readonly stops: readonly CellStopAccounting[]
  readonly prematureStops: readonly CellStopAccounting[]
  readonly connRefused: number
}

export function summarizeCellFairness(
  cells: readonly { readonly stop: CellStopAccounting; readonly connRefused: number }[],
): CellFairnessSummary {
  const stops = cells.map(c => c.stop)
  const connRefused = cells.reduce((n, c) => n + c.connRefused, 0)
  return { stops, prematureStops: stops.filter(isPrematureNonBudgetStop), connRefused }
}

/** True when `err` (or any `cause` in its chain) carries the `ECONNREFUSED` errno code. */
export function isConnRefusedError(err: unknown): boolean {
  const seen = new Set<unknown>()
  let cur: unknown = err
  while (cur !== null && typeof cur === 'object' && !seen.has(cur)) {
    seen.add(cur)
    const rec = cur as { code?: unknown; cause?: unknown; errors?: unknown }
    if (rec.code === 'ECONNREFUSED') return true
    if (Array.isArray(rec.errors) && rec.errors.some(isConnRefusedError)) return true
    cur = rec.cause
  }
  return false
}

/** Wrap a runtime broker so every transport `ECONNREFUSED` it throws is counted (the error still propagates). */
export function countConnRefused(broker: KovoScanRuntime['broker']): {
  readonly broker: KovoScanRuntime['broker']
  readonly count: () => number
} {
  let refused = 0
  return {
    broker: {
      factLogCount: () => broker.factLogCount(),
      async send(persona, req) {
        try {
          return await broker.send(persona, req)
        } catch (err) {
          if (isConnRefusedError(err)) refused += 1
          throw err
        }
      },
    },
    count: () => refused,
  }
}

/** Result of one HTTP liveness probe. */
export interface LivenessProbe {
  readonly ok: boolean
  readonly status: number | null
  readonly connRefused: boolean
  readonly error: string | null
}

/** Wall-clock bound of one liveness probe request (target and persona-auth probes alike). */
export const LIVENESS_PROBE_TIMEOUT_MS = 5_000

/** Fairness violation: a credentialed persona's session was dead on the live target before the cell started. */
export const PERSONA_AUTH_DEAD = 'PERSONA_AUTH_DEAD'

/** Host-attested stop reason of a cell the persona-auth gate failed before any engine (or LLM) call. */
export const PERSONA_AUTH_DEAD_STOP_REASON = 'persona_auth_dead'

/** Why a persona's credentials were judged dead: refused outright, or redirected exactly like an anonymous caller. */
export type PersonaAuthDeadReason = 'auth_status' | 'anonymous_redirect'

/** Secret-free one-line `PERSONA_AUTH_DEAD` report: persona handle + HTTP status only (never cookies / tokens). */
export function formatPersonaAuthDead(o: {
  readonly target: string
  readonly persona: string
  readonly status: number
  readonly reason: PersonaAuthDeadReason
}): string {
  return `${PERSONA_AUTH_DEAD} ${JSON.stringify(o)}`
}

export type LivenessFetch = (url: string, init: RequestInit) => Promise<{ status: number }>

/** Innermost transport `code` on an error's `cause` chain (undici wraps socket faults in `TypeError: fetch failed`). */
function transportCauseCode(err: unknown): string | null {
  const seen = new Set<unknown>()
  let code: string | null = null
  let cur: unknown = err
  while (cur !== null && typeof cur === 'object' && !seen.has(cur)) {
    seen.add(cur)
    const rec = cur as { code?: unknown; cause?: unknown }
    if (typeof rec.code === 'string') code = rec.code
    cur = rec.cause
  }
  return code
}

/**
 * Probe `baseUrl`: any non-5xx HTTP answer proves liveness (auth-gated roots answer 401/403 while alive).
 * Transport errors and 5xx are never alive. A transport fault that is neither a refusal nor the probe timeout (e.g. a
 * pooled keep-alive socket the target closed as it was reused) gets exactly one retry on a fresh connection, so a
 * single stale-socket reset never reads as `TARGET_LIVENESS_LOST`; a dead target fails both attempts.
 */
export async function probeTargetLiveness(
  baseUrl: string,
  opts: { readonly fetchImpl?: LivenessFetch } = {},
): Promise<LivenessProbe> {
  const fetchImpl = opts.fetchImpl ?? ((u, init) => fetch(u, init))
  const attempt = async (): Promise<{
    readonly probe: LivenessProbe
    readonly retryable: boolean
  }> => {
    try {
      const res = await fetchImpl(baseUrl, {
        method: 'GET',
        redirect: 'manual',
        signal: AbortSignal.timeout(LIVENESS_PROBE_TIMEOUT_MS),
      })
      const ok = res.status >= 200 && res.status < 500
      const error = ok ? null : `HTTP ${res.status}`
      return { probe: { ok, status: res.status, connRefused: false, error }, retryable: false }
    } catch (err) {
      if (isConnRefusedError(err)) {
        const probe = { ok: false, status: null, connRefused: true, error: 'ECONNREFUSED' }
        return { probe, retryable: false }
      }
      const name = err instanceof Error ? err.name : 'Error'
      const cause = transportCauseCode(err)
      const error = cause === null ? name : `${name}:${cause}`
      return {
        probe: { ok: false, status: null, connRefused: false, error },
        retryable: name === 'TypeError',
      }
    }
  }
  const first = await attempt()
  return (first.retryable ? await attempt() : first).probe
}

/** Liveness of one cell: pre/post probes (null = target has no probe-able URL) and transport refusals observed. */
export interface CellLiveness {
  readonly pre: LivenessProbe | null
  readonly post: LivenessProbe | null
  readonly connRefused: number
}

/** `target_died`: unreachable before the cell, or alive before it but unreachable after it. */
export function targetDied(l: CellLiveness): boolean {
  if (l.pre !== null && !l.pre.ok) return true
  if (l.pre?.ok === true && l.post !== null && !l.post.ok) return true
  return false
}

/** Outcome of one liveness-guarded cell: its value or its thrown error. */
export type GuardedCellOutcome<T> = { readonly value: T } | { readonly error: unknown }

export interface GuardedCell<T> {
  readonly outcome: GuardedCellOutcome<T>
  readonly liveness: CellLiveness
  /** `target_died` on the final attempt: the cell must be excluded from scoring, never read as 0 confirmed. */
  readonly died: boolean
  /** Secret-free liveness notes for the race error log. */
  readonly notes: readonly string[]
}

const probeNote = (p: LivenessProbe | null): string =>
  p === null ? 'unprobed' : p.ok ? `ok(${p.status})` : `down(${p.error ?? 'unknown'})`

/**
 * Run one arena cell between a pre-cell and a post-cell liveness probe. A target that is down before the cell, or
 * that dies during it, is `target_died`. A cell whose target is down still runs, so its failure mode is recorded
 * under the same settlement guarantees, but it is `target_died` (excluded from scoring). A thrown cell error is
 * captured, never re-thrown, so the post-cell probe always runs (a dead-target crash is not an engine failure).
 */
export async function runLivenessGuarded<T>(o: {
  readonly url: string | null
  readonly run: () => Promise<T>
  readonly connRefusedOf: (value: T) => number
  readonly probe?: (url: string) => Promise<LivenessProbe>
}): Promise<GuardedCell<T>> {
  const probe = async (): Promise<LivenessProbe | null> =>
    o.url === null ? null : (o.probe ?? (u => probeTargetLiveness(u)))(o.url)
  const pre = await probe()
  let outcome: GuardedCellOutcome<T>
  try {
    outcome = { value: await o.run() }
  } catch (error) {
    outcome = { error }
  }
  const post = await probe()
  const connRefused =
    'value' in outcome ? o.connRefusedOf(outcome.value) : isConnRefusedError(outcome.error) ? 1 : 0
  const liveness = { pre, post, connRefused }
  const died = targetDied(liveness)
  const notes = died ? [`TARGET_LIVENESS_LOST pre=${probeNote(pre)} post=${probeNote(post)}`] : []
  return { outcome, liveness, died, notes }
}

/** Cell fields settlement reads: a `twin` cell's confirmations are clean-twin vetoes `target_died` never erases. */
export interface TwinVetoCell {
  readonly role: 'app' | 'twin'
  readonly confirmedCount: number
}

/**
 * Settle a liveness-guarded cell into its scored result. On a clean twin any confirmation is a veto: a confirming
 * twin cell is never re-marked `target_died` (which would exclude it from the twin column), so a dying target can
 * never erase a twin false positive.
 */
export function settleGuardedCell<T, C extends TwinVetoCell>(o: {
  readonly guarded: GuardedCell<T>
  readonly toCell: (outcome: GuardedCellOutcome<T>) => C
  readonly markDied: (cell: C) => C
}): C {
  const cell = o.toCell(o.guarded.outcome)
  const twinVeto = cell.role === 'twin' && cell.confirmedCount > 0
  return o.guarded.died && !twinVeto ? o.markDied(cell) : cell
}
