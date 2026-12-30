/**
 * The ONE LLM turn-admission primitive shared by the coding swarm (Coordinator + Solo-Lead / workers):
 *   - `reserveTurn` / `createTurnGate` reserve a turn synchronously BEFORE `complete()` is awaited, so concurrent
 *     workers can never overshoot the operator's `maxTurns` between a check and the post-response increment;
 *   - `isRunRefusal` is the single classifier for "the run itself refused this turn" (USD / turn budget, deadline,
 *     abort): every engine stops the worker gracefully on it instead of failing the run as `worker_failed`;
 *   - `createTurnProgress` renders the tiny host-attested progress line a worker appends before each turn and emits
 *     the explore-before-prove counters (append-only: it never rewrites or compacts any prior message).
 *
 * Run counters are ADDITIVE across workers (one run-wide map), so a per-worker quantity is never emitted under one
 * bare name (N workers' first-prove turns would sum into a meaningless total). First-prove turns are emitted as
 * `_sum` + `_workers` plus one per-worker histogram bucket (`turns_to_first_prove_at.<turn>`), from which readers
 * (`scripts/lib/sqlite-funnel-reader.mjs`) derive the exact per-worker min / max.
 */

/**
 * The serving port refused the turn because the run itself stopped (USD / turn budget, wall-clock deadline, abort):
 * the worker stops with `budget`, never failing the run.
 */
export class SwarmTurnRefusedError extends Error {
  override readonly name = 'SwarmTurnRefusedError'
}

/** The refusal of a turn whose most no longer fits the run's budget (its cause is the ledger's own error). */
export class TurnOverBudgetError extends SwarmTurnRefusedError {}

/** `true` when `err` is a run-level turn refusal (a graceful stop), never a worker failure; typed, never by name. */
export function isRunRefusal(err: unknown): boolean {
  return err instanceof SwarmTurnRefusedError
}

/** Mutable admitted-turn count a gate reserves against (an engine-owned ledger or context). */
export interface TurnReservations {
  turns: number
}

/** Reserve one turn against `maxTurns` (absent = unbounded); `false` = the turn budget is exhausted. */
export function reserveTurn(state: TurnReservations, maxTurns: number | undefined): boolean {
  if (maxTurns !== undefined && state.turns >= maxTurns) return false
  state.turns += 1
  return true
}

export interface TurnGateInput {
  readonly maxTurns?: number
  /** Operator gate checked first (abort + USD budget); `false` refuses without reserving. */
  readonly withinBudget: () => boolean
  /** Called once per refusal when the turn budget (not the USD budget) refused the turn. */
  readonly onTurnBudget: () => void
}

/** Synchronous admission: budget check, then an atomic reservation (no `await` between check and increment). */
export function createTurnGate(input: TurnGateInput): () => boolean {
  const state: TurnReservations = { turns: 0 }
  return () => {
    if (!input.withinBudget()) return false
    if (reserveTurn(state, input.maxTurns)) return true
    input.onTurnBudget()
    return false
  }
}

// ---- Host-attested progress (one appended line per turn; never a rewrite of prior history) ----

export interface TurnProgressInput {
  readonly spendUsd: () => number
  readonly elapsedSec: () => number
  /** Operator USD budget (`Infinity` / absent = unbounded). */
  readonly budgetUsd?: number
  /** Live run deadline (epoch ms), re-read per line: credited provider stalls move it. Absent / `null` = none. */
  readonly deadlineMs?: () => number | null
  readonly now: () => number
  readonly counter: (name: string, delta?: number) => void
}

export interface TurnProgress {
  /**
   * One executed non-prove exploration action (a `kovo-run` explore round or a workspace shell command such as a
   * source read): raw telemetry only, so a worker reading source for many turns sees the count grow.
   */
  noteExplore(): void
  /** A `--prove` attempt at worker turn `turns`: emits `explore_since_prove` (+ the first-prove counters once). */
  noteProve(turns: number): void
  /** The 1-line host-attested status for the next turn. */
  line(turns: number): string
}

const usd = (n: number): string => `$${n.toFixed(2)}`

/** Additive run counters for per-worker first-prove turns (see module doc). */
const TURNS_TO_FIRST_PROVE_SUM_COUNTER = 'turns_to_first_prove_sum'
const TURNS_TO_FIRST_PROVE_WORKERS_COUNTER = 'turns_to_first_prove_workers'
/** Per-worker histogram bucket: `<prefix><turn>` += 1, once per worker. */
const TURNS_TO_FIRST_PROVE_AT_PREFIX = 'turns_to_first_prove_at.'

export function createTurnProgress(input: TurnProgressInput): TurnProgress {
  let exploresSinceProve = 0
  let proved = false
  return {
    noteExplore: () => void (exploresSinceProve += 1),
    noteProve(turns) {
      input.counter('explore_since_prove', exploresSinceProve)
      if (!proved) {
        input.counter(TURNS_TO_FIRST_PROVE_SUM_COUNTER, turns)
        input.counter(TURNS_TO_FIRST_PROVE_WORKERS_COUNTER, 1)
        input.counter(`${TURNS_TO_FIRST_PROVE_AT_PREFIX}${turns}`, 1)
      }
      proved = true
      exploresSinceProve = 0
    },
    line(turns) {
      const budget = input.budgetUsd
      const spent = usd(input.spendUsd())
      const money =
        budget !== undefined && Number.isFinite(budget)
          ? `spent ${spent} of budget ${usd(budget)}`
          : `spend ${spent}/unbounded`
      const elapsed = Math.round(input.elapsedSec())
      const deadlineMs = input.deadlineMs?.() ?? null
      const deadline =
        deadlineMs === null
          ? 'none'
          : `${elapsed + Math.max(0, Math.round((deadlineMs - input.now()) / 1000))}s`
      return [
        `[host progress] ${money}`,
        `elapsed ${elapsed}s/${deadline}`,
        `turns ${turns}`,
        `explores_since_prove ${exploresSinceProve}`,
      ].join(' · ')
    },
  }
}
