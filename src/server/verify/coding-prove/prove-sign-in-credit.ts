/**
 * Whose write a sign-in of the host is in one proof window (`layer: verify`). Nobody records what a sign-in did to the app,
 * so a window counts it as foreign unless one of these credits says otherwise.
 */
import { CANONICAL_UNIVERSE } from '../../core/ids/exchange-universe.ts'
import { assertNever } from '../../run-status.ts'
import type {
  OriginDispatchLedger,
  ReadWindow,
  UnrecordedDispatch,
} from './prove-origin-dispatch-ledger.ts'

/**
 * `own`: each finished sign-in that the script of round `session` asked for counts as the round's own write.
 *
 * `before_baseline` (a write proof on lab forks): only one that ended before the read `reads.first` was sent. That read
 * and `reads.last` are the same request around every write the proof blames, so the sign-in explains no difference
 * between them. One that ran later may explain it and stays foreign, whoever asked. A hop of the round may also make the
 * host sign in on the round's fork; `forks` names the forks whose lane the round holds, where that sign-in is the round's.
 *
 * `none`: every sign-in is foreign.
 */
export type RoundSignInCredit =
  | { readonly kind: 'own'; readonly session: string }
  | {
      readonly kind: 'before_baseline'
      readonly session: string
      readonly forks: ReadonlySet<string>
      readonly reads: ReadWindow
    }
  | { readonly kind: 'none' }

/** One still under way is credited to nobody: like an unanswered request, it may write after the readback. */
export function isCreditedSignIn(
  d: UnrecordedDispatch,
  credit: RoundSignInCredit,
  dispatches: Pick<OriginDispatchLedger, 'placeOf'>,
): boolean {
  if (d.sentBy.kind !== 'sign_in' || d.settledAfterSeq === null) return false
  const { owner } = d.sentBy
  switch (credit.kind) {
    case 'own':
      return owner.kind === 'round' && owner.session === credit.session
    case 'before_baseline': {
      const isAsked = owner.kind === 'round' && owner.session === credit.session
      const isOnFork = d.universe !== CANONICAL_UNIVERSE
      const isOurs = isOnFork && (isAsked || credit.forks.has(d.universe))
      return isOurs && dispatches.placeOf(d, credit.reads) === 'before'
    }
    case 'none':
      return false
    default:
      return assertNever(credit, 'RoundSignInCredit')
  }
}
