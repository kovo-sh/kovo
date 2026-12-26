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
 * - `until` stop-hint: a script predicate over each read's value replaces digest convergence as the stop rule (a queued
 *   job reads `queued` twice before it lands). It is host SCHEDULING only: the budget still bounds the series, every
 *   read is still recorded and digested, and no kernel ever reads the predicate or its result.
 */
import { createHash } from 'node:crypto'
import { assertNever } from '../../../shared/run-status.ts'
import { parseWireJsonText, spelledJsonReading } from '../../core/json/wire-json.ts'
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

/**
 * Why the poll stopped: two identical consecutive digests, the script's `until` stop-hint held on the last read, the
 * budget (time or derived read count) was spent, or abort.
 */
export type SettleOutcome = 'converged' | 'until_met' | 'budget_exhausted' | 'aborted'

/**
 * The poll's stop rule: digest convergence (two consecutive identical normalized digests), or the script's `until`
 * stop-hint over each read's value (digests are still recorded; convergence alone never stops an `until` poll).
 */
export type SettleStopRule<T> =
  | { readonly kind: 'digest_convergence' }
  | { readonly kind: 'until'; readonly test: (value: T) => Promise<boolean> }

/**
 * One sealed `kovo.settle` series of a round (`RoundState.settleSeries`): the host-minted series id, the recorded
 * exchange each read was digested from (issue order, aligned with `digests`), why it stopped, and its clamped budget.
 * Host facts only: the `until` predicate and every script value stay out.
 */
export interface SettleSeriesRecord {
  readonly seriesId: string
  readonly exchangeIds: readonly string[]
  readonly digests: readonly string[]
  readonly outcome: SettleOutcome
  readonly budgetMs: number
}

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

declare const settleBody: unique symbol
/** A body in its one comparable form: two reads share it only when no wire value differs. */
type NormalizedSettleBody = string & { readonly [settleBody]: true }

/**
 * Body normalization: a JSON body compares structurally (key order ignored) with every leaf as spelled on the wire, so
 * ids past 2^53 stay distinct. A body with a repeated key, or that is not one JSON document, compares as text.
 */
function normalizedBody(body: string): NormalizedSettleBody {
  const wire = parseWireJsonText(body)
  switch (wire.kind) {
    case 'unique':
      return `json:${canonicalJson(spelledJsonReading(wire))}` as NormalizedSettleBody
    case 'duplicate_key':
    case 'invalid_or_truncated':
      return `text:${body}` as NormalizedSettleBody
    default:
      return assertNever(wire, 'WireJson')
  }
}

/** Oracle-blind digest of one read: sha256 over status + normalized body. */
export function settleReadDigest(sample: SettleSample): string {
  return createHash('sha256')
    .update(`${sample.status}\n${normalizedBody(sample.body)}`)
    .digest('hex')
}

/** One host settle poll: the read, its digest projection, the stop rule, the budget and the round's lease policy. */
export interface SettlePollOptions<T> {
  readonly read: (signal: AbortSignal) => Promise<T>
  readonly project: (value: T) => SettleSample
  /** The stop rule (`until`: the script's stop-hint, else digest convergence); the budget bounds both. */
  readonly until: SettleStopRule<T>
  readonly budgetMs: number
  readonly signal: AbortSignal
  readonly timer: SettlePollTimer
  /** `true`: the round holds its exclusive origin lease through every wait; `false`: `releaseLease` before each. */
  readonly readsOriginQuiesceWindow: boolean
  readonly releaseLease: () => void
  readonly onCounter: ((name: string, delta?: number) => void) | undefined
}

/**
 * Poll `read` until its stop rule holds (two consecutive reads share a normalized digest, or the `until` stop-hint
 * holds on the latest read), the budget (time, or the derived read count) is spent, or `signal` aborts. A read or an
 * `until` test that throws propagates (fail closed); the caller's script sees the error.
 */
export async function runSettlePoll<T>(opts: SettlePollOptions<T>): Promise<SettlePollResult<T>> {
  const { timer, signal, budgetMs, until } = opts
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
    switch (until.kind) {
      case 'digest_convergence':
        if (reads.length >= 2 && reads[reads.length - 2]!.digest === digest)
          return done('converged')
        break
      case 'until':
        if (await until.test(value)) return done('until_met')
        break
      default:
        return assertNever(until, 'SettleStopRule')
    }
    if (reads.length >= maxReads || deadline - timer.now() < interval)
      return done('budget_exhausted')
    if (!opts.readsOriginQuiesceWindow) {
      opts.releaseLease()
      opts.onCounter?.('coding_prove.settle.lease_yielded')
    }
    await timer.wait(interval, signal)
  }
}
