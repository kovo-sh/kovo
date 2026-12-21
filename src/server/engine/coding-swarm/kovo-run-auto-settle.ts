/**
 * Worker-side promotion of an explore round's `kovo.diff` auto-settlement reading (`prove-auto-settle.ts`). A `promote`
 * reading runs the round's own script through the worker's untouched `kovo-run --prove` path (two rounds, kernel
 * verdict, FindingSink) exactly once per `(oracle, mode, op)` per worker, and never after the run was aborted. Every
 * other reading runs nothing: `bail_denied` ends in the explore round, `ambiguous` fails closed with its candidate
 * override list, `held_destructive` cites its one fit without replaying a round that already mutated state. An explicit `kovo-run --prove` is never consulted against (or recorded in) this ledger.
 */
import type {
  CrossPrincipalMatch,
  ExploreAutoSettle,
} from '../../core/ports/explore-auto-settle.ts'
import { assertNever } from '../../run-status.ts'
import type { KovoRunArgs } from './kovo-run-render.ts'
import type { CodingSwarmToolOutput } from './tool-surface.ts'

type Settle<K extends ExploreAutoSettle['kind']> = Extract<ExploreAutoSettle, { readonly kind: K }>

/** What the worker does with one round's reading. */
export type AutoSettlePlan =
  | { readonly kind: 'none' }
  | { readonly kind: 'bail_denied'; readonly settle: Settle<'bail_denied'> }
  /** Run `kovo-run --prove <oracle> --mode <mode> --op <op> --from r<N>` now. */
  | { readonly kind: 'promote'; readonly settle: Settle<'promote'> }
  /** The worker already promoted this `(oracle, mode, op)`: an explicit `--prove` replays it. */
  | { readonly kind: 'already_promoted'; readonly settle: Settle<'promote'> }
  /** The run was aborted before the promotion: nothing runs. */
  | { readonly kind: 'aborted'; readonly settle: Settle<'promote'> }
  | { readonly kind: 'ambiguous'; readonly settle: Settle<'ambiguous'> }
  /** The lone fit is held: a replay would re-run the explore round's state mutation (explicit `--prove` only). */
  | { readonly kind: 'held_destructive'; readonly settle: Settle<'held_destructive'> }

/** Per-worker once-per-`(oracle, mode, op)` promotion ledger (dropped with the worker: one entry per promotion). */
export class AutoSettlePromotions {
  private readonly promoted = new Set<string>()

  /** The plan of one round's reading; a `promote` plan claims its `(oracle, mode, op)` key. */
  plan(settle: ExploreAutoSettle, aborted: boolean): AutoSettlePlan {
    switch (settle.kind) {
      case 'none':
        return { kind: 'none' }
      case 'bail_denied':
        return { kind: 'bail_denied', settle }
      case 'ambiguous':
        return { kind: 'ambiguous', settle }
      case 'held_destructive':
        return { kind: 'held_destructive', settle }
      case 'promote': {
        if (aborted) return { kind: 'aborted', settle }
        const key = `${settle.oracle}\u0000${settle.mode}\u0000${settle.op}`
        if (this.promoted.has(key)) return { kind: 'already_promoted', settle }
        this.promoted.add(key)
        return { kind: 'promote', settle }
      }
      default:
        return assertNever(settle, 'ExploreAutoSettle')
    }
  }
}

/**
 * The cross-principal `2xx` matches a plan leaves unproved (`unproved_signals`): an ambiguous reading's matches, and the
 * one match of a promotion, a repeat of an already-promoted operation or a held fit. A settled verdict on the operation
 * retires it (`settledOps`), so a promotion that never reaches one (host error, unsettled reject) still surfaces its
 * signal; an aborted run surfaces nothing.
 */
export function unpromotedMatchesOf(plan: AutoSettlePlan): readonly CrossPrincipalMatch[] {
  switch (plan.kind) {
    case 'ambiguous':
      return plan.settle.matches
    case 'promote':
    case 'already_promoted':
    case 'held_destructive':
      return [plan.settle.match]
    case 'none':
    case 'bail_denied':
    case 'aborted':
      return []
    default:
      return assertNever(plan, 'AutoSettlePlan')
  }
}

/** The `kovo-run --prove ... --from <id>` arguments of a promotion (the round's own `--args` ride along). */
export function autoSettleProveArgs(
  id: string,
  settle: Settle<'promote'>,
  explore: Pick<KovoRunArgs, 'args' | 'json'>,
): KovoRunArgs {
  return {
    prove: settle.oracle,
    mode: settle.mode,
    op: settle.op,
    from: id,
    dryRun: false,
    json: explore.json,
    parentReceiptIds: [],
    ...(explore.args ? { args: explore.args } : {}),
  }
}

/**
 * The tool result of a promoted round: the explore round's text, then the proof run's. It exits with the PROOF run's
 * code (`0` confirmed, else its reject / preflight / host-error code), never the explore round's own `0`.
 */
export function promotedRoundOutput(
  exploreText: string,
  proved: CodingSwarmToolOutput,
): CodingSwarmToolOutput {
  return { exitCode: proved.exitCode, text: `${exploreText}\n${proved.text}` }
}
