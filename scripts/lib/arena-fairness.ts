/**
 * Arena fairness primitives (ARENA-FAIRNESS-GATE a): stop-reason attestation, target liveness probing, and transport
 * `ECONNREFUSED` detection shared by `scripts/arena-race.ts` and `scripts/experiment-smoke.ts`.
 *
 * Every rule is a structural invariant (no numeric hard-fail thresholds):
 *   - `PREMATURE_NON_BUDGET_STOP` — a cell ended on a stop that is neither budget- nor clock-exhausted, with budget
 *     left unspent and nothing confirmed. The stop reason is read from the engine's own `*.stop.<reason>` runtime
 *     counter (attested runtime value), never guessed; an engine that reports none is `unreported` (non-budget).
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
import { spawnSync } from 'node:child_process'
import type { RunCellStopReason } from '../../src/server/app/run-cell.ts'
import type { KovoScanRuntime } from '../../src/server/core/ports/kovo-scan-runtime.ts'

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
 * Engine-level stop reason from runtime counters: `<prefix>.stop.<reason>` (worker-level `*.worker.stop.*` counters
 * are per-worker exits, not the engine stop). A budget/clock stop wins over any other recorded stop.
 */
export function stopReasonFromCounters(counters: Readonly<Record<string, number>>): string {
  const reasons: string[] = []
  for (const [name, count] of Object.entries(counters)) {
    if (!(count > 0)) continue
    const parts = name.split('.')
    if (
      parts.length >= 2 &&
      parts[parts.length - 2] === 'stop' &&
      parts[parts.length - 3] !== 'worker'
    )
      reasons.push(parts[parts.length - 1]!)
  }
  if ((counters[LLM_BUDGET_EXHAUSTED_COUNTER] ?? 0) > 0) reasons.push('budget_exhausted')
  return reasons.find(isBudgetOrClockStop) ?? reasons.sort()[0] ?? UNREPORTED_STOP_REASON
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

/** True when the host summary shows the mode-specific frontier fully exhausted (no open tier-0 or frontier work). */
export function coverageConverged(s: HostCoverageSummary): boolean {
  if (s.tier0Open !== 0 || s.openAtStop !== 0) return false
  return s.mode === 'white_box' ? (s.uninspectedCriticalFrontier ?? 0) === 0 : gtCSaturated(s.gtC)
}

/** True when the cell ended on a non-budget/clock, non-signal stop with budget left unspent. */
const stoppedEarly = (cell: CellStopAccounting): boolean =>
  !isExpectedStop(cell.stopReason) && cell.spendUsd < cell.budgetUsd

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

/**
 * Probe `baseUrl` once. A configured health path must answer 2xx/3xx; the bare base URL proves liveness with any
 * non-5xx HTTP answer (auth-gated roots answer 401/403 while alive). Transport errors and 5xx are never alive.
 */
export async function probeTargetLiveness(
  baseUrl: string,
  opts: { readonly healthPath?: string | null; readonly fetchImpl?: LivenessFetch } = {},
): Promise<LivenessProbe> {
  const url = opts.healthPath ? new URL(opts.healthPath, baseUrl).href : baseUrl
  const fetchImpl = opts.fetchImpl ?? ((u, init) => fetch(u, init))
  try {
    const res = await fetchImpl(url, {
      method: 'GET',
      redirect: 'manual',
      signal: AbortSignal.timeout(LIVENESS_PROBE_TIMEOUT_MS),
    })
    const ok = res.status >= 200 && res.status < (opts.healthPath ? 400 : 500)
    return { ok, status: res.status, connRefused: false, error: ok ? null : `HTTP ${res.status}` }
  } catch (err) {
    const name = err instanceof Error ? err.name : 'Error'
    const code = isConnRefusedError(err) ? 'ECONNREFUSED' : name
    return { ok: false, status: null, connRefused: code === 'ECONNREFUSED', error: code }
  }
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

/**
 * Run one operator hook (`sh -c`, target name in `KOVO_ARENA_TARGET`, base URL in `KOVO_ARENA_TARGET_URL`, plus
 * `extraEnv`); returns a secret-free error or null. Shared by the target restart and persona refresh hooks.
 */
export function runArenaHook(o: {
  readonly label: string
  readonly cmd: string
  readonly target: string
  readonly targetUrl: string | null
  readonly extraEnv: Readonly<Record<string, string>>
}): string | null {
  const run = spawnSync('sh', ['-c', o.cmd], {
    stdio: ['ignore', 'inherit', 'inherit'],
    env: {
      ...process.env,
      ...o.extraEnv,
      KOVO_ARENA_TARGET: o.target,
      KOVO_ARENA_TARGET_URL: o.targetUrl ?? '',
    },
  })
  if (run.error) return `${o.label} failed: ${run.error.message}`
  return run.status === 0 ? null : `${o.label} exited ${run.status ?? run.signal}`
}

/** Run the operator's target restart hook (`sh -c`, target name in `KOVO_ARENA_TARGET`); returns an error or null. */
export function runRestartHook(
  cmd: string,
  target: string,
  targetUrl: string | null,
): string | null {
  return runArenaHook({ label: 'restart hook', cmd, target, targetUrl, extraEnv: {} })
}

/** Outcome of one liveness-guarded cell: its value or its thrown error. */
export type GuardedCellOutcome<T> = { readonly value: T } | { readonly error: unknown }

export interface GuardedCell<T> {
  readonly outcome: GuardedCellOutcome<T>
  readonly liveness: CellLiveness
  /** `target_died` on the final attempt: the cell must be excluded from scoring, never read as 0 confirmed. */
  readonly died: boolean
  /** Secret-free liveness / restart notes for the race error log. */
  readonly notes: readonly string[]
  /** Attempts a restart retry superseded (oldest first): their spend and evidence are folded in, never discarded. */
  readonly priorAttempts: readonly GuardedAttempt<T>[]
}

/** One completed attempt of a liveness-guarded cell. */
export interface GuardedAttempt<T> {
  readonly outcome: GuardedCellOutcome<T>
  readonly liveness: CellLiveness
}

const probeNote = (p: LivenessProbe | null): string =>
  p === null ? 'unprobed' : p.ok ? `ok(${p.status})` : `down(${p.error ?? 'unknown'})`

/**
 * Run one arena cell between a pre-cell and a post-cell liveness probe. A target that is down before the cell, or
 * that dies during it, is `target_died`; with a restart hook configured the target is restarted (and a cell it died
 * under retried) exactly once per cell. A cell whose target stays down still runs, so its failure mode is recorded
 * under the same settlement guarantees, but it is `target_died` (excluded from scoring). A thrown cell error is
 * captured, never re-thrown, so the post-cell probe always runs (a dead-target crash is not an engine failure).
 * An attempt `keepAttempt` marks as fail-closed evidence (a clean-twin confirmation) is never retried away; every
 * retried attempt is returned in `priorAttempts` so its spend and telemetry survive the retry.
 */
export async function runLivenessGuarded<T>(o: {
  readonly target: string
  readonly url: string | null
  readonly healthPath: string | null
  readonly restartHook: string | null
  readonly run: () => Promise<T>
  readonly connRefusedOf: (value: T) => number
  /** True when the attempt holds fail-closed evidence a restart retry must never discard. */
  readonly keepAttempt?: (outcome: GuardedCellOutcome<T>) => boolean
  readonly probe?: (url: string) => Promise<LivenessProbe>
}): Promise<GuardedCell<T>> {
  const probe = async (): Promise<LivenessProbe | null> =>
    o.url === null
      ? null
      : (o.probe ?? (u => probeTargetLiveness(u, { healthPath: o.healthPath })))(o.url)
  const notes: string[] = []
  const priorAttempts: GuardedAttempt<T>[] = []
  let restarted = false
  const restart = (): boolean => {
    if (o.restartHook === null || restarted) return false
    restarted = true
    const err = runRestartHook(o.restartHook, o.target, o.url)
    notes.push(err === null ? `target restarted via restart hook` : err)
    return err === null
  }
  for (;;) {
    const pre = await probe()
    if (pre !== null && !pre.ok && o.restartHook !== null && !restarted) {
      notes.push(`TARGET_LIVENESS_LOST pre-cell probe ${probeNote(pre)}`)
      if (restart()) continue
    }
    let outcome: GuardedCellOutcome<T>
    try {
      outcome = { value: await o.run() }
    } catch (error) {
      outcome = { error }
    }
    const post = await probe()
    const connRefused =
      'value' in outcome
        ? o.connRefusedOf(outcome.value)
        : isConnRefusedError(outcome.error)
          ? 1
          : 0
    const liveness = { pre, post, connRefused }
    const died = targetDied(liveness)
    if (died) {
      notes.push(`TARGET_LIVENESS_LOST pre=${probeNote(pre)} post=${probeNote(post)}`)
      if (o.keepAttempt?.(outcome) === true) {
        if (o.restartHook !== null && !restarted)
          notes.push('restart retry skipped: attempt holds fail-closed evidence')
      } else if (pre?.ok === true && restart()) {
        priorAttempts.push({ outcome, liveness })
        continue
      }
    }
    return { outcome, liveness, died, notes, priorAttempts }
  }
}

/** Cell fields a liveness restart retry must carry forward instead of discarding. */
export interface RetryFoldableCell {
  /** A `twin` cell's confirmations are clean-twin vetoes a retry or `target_died` can never erase. */
  readonly role: 'app' | 'twin'
  readonly confirmedCount: number
  readonly spendUsd: number
  readonly turnsUsed: number
}

/** What a liveness restart retry superseded, recorded on the final cell (spend and retry fairness never hidden). */
export interface LivenessRetryTelemetry {
  readonly attempts: number
  readonly priorSpendUsd: number
  readonly priorTurnsUsed: number
  readonly priorConfirmedCount: number
  readonly priorConnRefused: number
  readonly priorLiveness: readonly CellLiveness[]
}

/**
 * Settle a liveness-guarded cell into its scored result. Spend and turns of every retried attempt accumulate onto the
 * final cell, with the retry recorded as `livenessRetry`. On a clean twin any confirmation is a veto: the largest
 * confirmation count of any attempt survives the retry, and a confirming twin cell is never re-marked `target_died`
 * (which would exclude it from the twin column), so a dying target can never erase a twin false positive.
 */
export function settleGuardedCell<T, C extends RetryFoldableCell>(o: {
  readonly guarded: GuardedCell<T>
  readonly toCell: (outcome: GuardedCellOutcome<T>) => C
  readonly markDied: (cell: C) => C
}): C & { readonly livenessRetry?: LivenessRetryTelemetry } {
  const prior = o.guarded.priorAttempts.map(a => ({
    cell: o.toCell(a.outcome),
    liveness: a.liveness,
  }))
  const last = o.toCell(o.guarded.outcome)
  const cleanTwin = last.role === 'twin'
  const sum = (f: (c: C) => number): number => prior.reduce((n, p) => n + f(p.cell), 0)
  const priorConfirmed = prior.reduce((n, p) => Math.max(n, p.cell.confirmedCount), 0)
  const cell: C =
    prior.length === 0
      ? last
      : {
          ...last,
          spendUsd: last.spendUsd + sum(c => c.spendUsd),
          turnsUsed: last.turnsUsed + sum(c => c.turnsUsed),
          confirmedCount: cleanTwin
            ? Math.max(last.confirmedCount, priorConfirmed)
            : last.confirmedCount,
        }
  const twinVeto = cleanTwin && cell.confirmedCount > 0
  const settled = o.guarded.died && !twinVeto ? o.markDied(cell) : cell
  if (prior.length === 0) return settled
  const livenessRetry: LivenessRetryTelemetry = {
    attempts: prior.length + 1,
    priorSpendUsd: sum(c => c.spendUsd),
    priorTurnsUsed: sum(c => c.turnsUsed),
    priorConfirmedCount: priorConfirmed,
    priorConnRefused: prior.reduce((n, p) => n + p.liveness.connRefused, 0),
    priorLiveness: prior.map(p => p.liveness),
  }
  return { ...settled, livenessRetry }
}
