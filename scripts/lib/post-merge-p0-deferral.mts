/**
 * Post-merge P0 deferral bookkeeping for `dispatchOpenP0s` (post-merge-p0-dispatch.mts; rules:
 * post-merge-p0-defer-rules.mts). A deferred P0 is ledgered `p0_deferred` once per id + ticket and printed every pass;
 * once no live rule covers it, `p0_deferral_lifted` is ledgered and ONE `POST_MERGE_P0_DEFERRAL_EXPIRED` line goes to
 * the P0 log, so a lapsed deferral that hands the P0 back to auto-own is never silent (2026-12-16: a lapsed rule
 * restarted a re-dispatch loop with no alert).
 */
import { type P0DeferRule } from './post-merge-p0-defer-rules.mts'
import { type P0DispatchOutcome } from './post-merge-p0-outcome.mts'
import { p0Stream } from './post-merge-p0-superseded.mts'
import { type FoldedDeferral, appendLedger } from './post-merge-review-ledger.mts'

interface DeferralSinks {
  /** The gate ledger file (`ledgerPath(stateDir)`). */
  ledger: string
  /** Appends one line to the P0 log (`appendP0Log`). */
  log: (line: string) => void
  say: (line: string) => void
}
type DeferredFinding = { id: string; file: string }

const nowIso = (): string => new Date().toISOString()

/** Withhold auto-own for a P0 under a structural ticket: ledger once per id + ticket, print every pass. */
export function deferP0(
  f: DeferredFinding,
  rule: P0DeferRule,
  prior: FoldedDeferral | undefined,
  { ledger, log, say }: DeferralSinks,
): P0DispatchOutcome {
  if (prior?.ticket !== rule.ticket)
    appendLedger(ledger, [
      { kind: 'p0_deferred', id: f.id, ticket: rule.ticket, reason: rule.reason, ts: nowIso() },
    ])
  const line = `POST_MERGE_P0_DEFERRED id=${f.id} ticket=${rule.ticket} file=${f.file}`
  log(line)
  say(line)
  return {
    id: f.id,
    stream: p0Stream(f.id),
    status: 'deferred',
    reason: `${rule.ticket}: ${rule.reason}`,
  }
}

/** A deferred P0 no live rule covers any more: end the deferral in the ledger before ownership is evaluated. */
export function liftP0Deferral(
  f: DeferredFinding,
  prior: FoldedDeferral,
  { ledger, log, say }: DeferralSinks,
): void {
  appendLedger(ledger, [
    { kind: 'p0_deferral_lifted', id: f.id, ticket: prior.ticket, ts: nowIso() },
  ])
  const line = `POST_MERGE_P0_DEFERRAL_EXPIRED id=${f.id} ticket=${prior.ticket} file=${f.file}`
  log(line)
  say(line)
}
