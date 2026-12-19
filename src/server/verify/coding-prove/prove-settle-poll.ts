/**
 * Sleep-free host settle polling for one proof round (`layer: verify`, C55 M3/M4).
 *
 * A script that must wait for an asynchronous effect (a queued job, an eventually consistent read model) does not
 * sleep: the host re-issues the script's read every registered {@link PROVE_SETTLE_POLL_INTERVAL_MS} until the target
 * converges, i.e. two CONSECUTIVE reads carry the same normalized response digest, or the settle budget ends.
 *
 * - Oracle-blind: convergence compares the whole normalized response (status + key-order-canonical JSON body, else
 *   the raw body text), never a field the oracle reads, and the result is the FULL recorded read series in order:
 *   the host never picks a single "winning" read.
 * - Bounded: the budget is the requested window (default {@link OOB_CUSTODY_GRACE_DEFAULT_MS}, clamped to
 *   {@link OOB_CUSTODY_GRACE_MAX_MS}) further clamped to the round clock's remaining time, and the read count is
 *   derived from it (`floor(budget / interval) + 1`); no backoff schedule, no extra ceiling.
 * - Lease yielding: a round whose kernel verdict reads the origin quiesce window keeps its exclusive origin lease
 *   through every wait (window isolation); any other round releases it before each wait so sibling workers progress,
 *   and its next read hop re-acquires a fresh lease.
 */
import { createHash } from 'node:crypto'
import {
  OOB_CUSTODY_GRACE_DEFAULT_MS,
  OOB_CUSTODY_GRACE_MAX_MS,
  PROVE_SETTLE_POLL_INTERVAL_MS,
} from '../../run-safety-budgets.ts'

/** The structural projection of one read the digest is computed over. */
export interface SettleSample {
  readonly status: number
  readonly body: string
}

/** One recorded read: offset from poll start, its normalized digest, and the read value itself. */
export interface SettleRead<T> {
  readonly atMs: number
  readonly digest: string
  readonly value: T
}

/** Why the poll stopped: two identical consecutive digests, budget (time or derived read count) spent, or abort. */
export type SettleOutcome = 'converged' | 'budget_exhausted' | 'aborted'

export interface SettlePollResult<T> {
  readonly outcome: SettleOutcome
  /** Every read in issue order, including all pre-convergence reads. */
  readonly reads: readonly SettleRead<T>[]
  readonly budgetMs: number
}

/** Host clock and abortable waiter (tests inject fakes; production uses wall time). */
export interface SettlePollTimer {
  readonly now: () => number
  /** Resolves after `ms` or as soon as `signal` aborts; never rejects. */
  readonly wait: (ms: number, signal: AbortSignal) => Promise<void>
}

/**
 * Settle budget: the requested window (default {@link OOB_CUSTODY_GRACE_DEFAULT_MS}) clamped to
 * {@link OOB_CUSTODY_GRACE_MAX_MS}, then to the round's remaining time (`undefined`: no armed round => `0`).
 * A non-finite or negative window is API misuse and throws.
 */
export function settleBudgetMs(
  requestedMs: number | undefined,
  roundRemainingMs: number | undefined,
): number {
  const window = requestedMs ?? OOB_CUSTODY_GRACE_DEFAULT_MS
  if (!Number.isFinite(window) || window < 0) {
    throw new RangeError(
      `settle window must be a finite, non-negative ms value, got ${String(requestedMs)}`,
    )
  }
  return Math.max(0, Math.floor(Math.min(window, OOB_CUSTODY_GRACE_MAX_MS, roundRemainingMs ?? 0)))
}

/** Key-order canonical JSON (plain objects re-keyed in sorted order); arrays keep their order. */
function canonicalJson(value: unknown): string {
  return JSON.stringify(value, (_key, v: unknown) =>
    v !== null && typeof v === 'object' && !Array.isArray(v)
      ? Object.fromEntries(Object.entries(v).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)))
      : v,
  )
}

/** Body normalization: a JSON body compares structurally (key order ignored); any other body compares as text. */
function normalizedBody(body: string): string {
  let parsed: unknown
  try {
    parsed = JSON.parse(body)
  } catch {
    // Not JSON: the raw text IS the normalized form (no structure to canonicalize).
    return `text:${body}`
  }
  return `json:${canonicalJson(parsed)}`
}

/** Oracle-blind digest of one read: sha256 over status + normalized body. */
export function settleReadDigest(sample: SettleSample): string {
  return createHash('sha256')
    .update(`${sample.status}\n${normalizedBody(sample.body)}`)
    .digest('hex')
}

/**
 * Poll `read` until two consecutive reads share a normalized digest, the budget (time, or the derived read count)
 * is spent, or `signal` aborts. A read that throws propagates (fail closed); the caller's script sees the error.
 */
export async function runSettlePoll<T>(opts: {
  readonly read: (signal: AbortSignal) => Promise<T>
  readonly project: (value: T) => SettleSample
  readonly budgetMs: number
  readonly signal: AbortSignal
  readonly timer: SettlePollTimer
  /** `true`: the round holds its exclusive origin lease through every wait; `false`: `releaseLease` before each. */
  readonly readsOriginQuiesceWindow: boolean
  readonly releaseLease: () => void
  readonly onCounter: ((name: string, delta?: number) => void) | undefined
}): Promise<SettlePollResult<T>> {
  const { timer, signal, budgetMs } = opts
  const interval = PROVE_SETTLE_POLL_INTERVAL_MS
  const maxReads = Math.floor(budgetMs / interval) + 1
  const started = timer.now()
  const deadline = started + budgetMs
  const reads: SettleRead<T>[] = []
  const done = (outcome: SettleOutcome): SettlePollResult<T> => {
    opts.onCounter?.(`coding_prove.settle.${outcome}`)
    return { outcome, reads, budgetMs }
  }
  for (;;) {
    if (signal.aborted) return done('aborted')
    const value = await opts.read(signal)
    const digest = settleReadDigest(opts.project(value))
    reads.push({ atMs: timer.now() - started, digest, value })
    if (reads.length >= 2 && reads[reads.length - 2]!.digest === digest) return done('converged')
    if (reads.length >= maxReads || deadline - timer.now() < interval)
      return done('budget_exhausted')
    if (!opts.readsOriginQuiesceWindow) {
      opts.releaseLease()
      opts.onCounter?.('coding_prove.settle.lease_yielded')
    }
    await timer.wait(interval, signal)
  }
}
