/**
 * Post-merge P0 dispatch outcome (post-merge-p0-dispatch.mts `dispatchOpenP0s`): a discriminated union on `status`
 * (AGENTS.md rule 8) plus its one rendering for `check-post-merge-review.mts --dispatch-open`.
 */
import { assertNever } from './merge-infra-verdict.mts'
import { type P0TrainPresence, presenceText } from './post-merge-p0-stall.mts'
import { type P0HolderKind } from './post-merge-review-ledger.mts'

type OutcomeOf<S extends string, F> = { id: string; stream: string; status: S } & F
/** One P0's dispatch outcome (AGENTS.md rule 8: every status carries exactly its own required fields). */
export type P0DispatchOutcome =
  /** `stalled`: the dead claimant's dispatcher verdict this continuation resumes from, else null. */
  | OutcomeOf<'dispatched', { pid: number; argv: string[]; stalled: string | null }>
  | OutcomeOf<'owned', { pid: number }>
  /** Dead claimant, progressed branch live in the merge train. */
  | OutcomeOf<'progressed', { train: P0TrainPresence }>
  | OutcomeOf<'error', { reason: string }>
  | OutcomeOf<'disabled', Record<never, never>>
  | OutcomeOf<'deferred', { reason: string }>
  /** `lead`: the lead P0 whose stream owns this one. */
  | OutcomeOf<'grouped', { lead: string }>
  /** Not dispatched: `holder` (post-merge-p0-coalesce.mts) holds the P0's file; the next pass re-evaluates. */
  | OutcomeOf<'coalesced', { holder: string; holderKind: P0HolderKind }>

/** One `--dispatch-open` output line per outcome. */
export function p0OutcomeLine(o: P0DispatchOutcome): string {
  const head = `${o.status.toUpperCase()} ${o.id} ${o.stream}`
  switch (o.status) {
    case 'dispatched':
      return `${head} pid=${o.pid}${o.stalled === null ? '' : ` resumed_from=${o.stalled}`}`
    case 'owned':
      return `${head} pid=${o.pid}`
    case 'progressed':
      return `${head} ${presenceText(o.train)}`
    case 'error':
    case 'deferred':
      return `${head} reason=${o.reason}`
    case 'grouped':
      return `${head} lead=${o.lead}`
    case 'coalesced':
      return `${head} holder=${o.holder} kind=${o.holderKind}`
    case 'disabled':
      return head
    default:
      return assertNever(o)
  }
}
