/**
 * The end of the host's tactic loop as a rejected round carries it (`layer: verify`): closed codes only, never thrown error text.
 */
import { assertNever } from '../../../shared/run-status.ts'
import type {
  DischargerTactic,
  Refutation,
  TacticLoopEnd,
  TacticLoopOutcome,
  TacticRefusalCode,
  SettlementPass,
} from './choreography/spine.ts'

/** The closed code of a broker refusal: a `<code>: <message>` refusal keeps its code only. */
type RefusalCodeOf<R extends string> = R extends `${infer Code}: ${string}` ? Code : R
type ClosedRefusalCode = RefusalCodeOf<TacticRefusalCode>

/** `reason` without the thrown error text a `<code>: <message>` refusal carries (the code alone names the stop). */
function closedRefusalCodeOf(reason: TacticRefusalCode): ClosedRefusalCode {
  const at = reason.indexOf(': ')
  // Sound: every detail-carrying member of `TacticRefusalCode` is `<code>: <message>`, exactly what the type strips.
  return (at < 0 ? reason : reason.slice(0, at)) as ClosedRefusalCode
}

/** A refutation as a reject carries it: the kernel's next move stays on the reject's own typed witness. */
type RejectedRefutation =
  | Exclude<Refutation, { readonly kind: 'llm_owned_move' }>
  | Omit<Extract<Refutation, { readonly kind: 'llm_owned_move' }>, 'nextMove'>

/** Why the host's tactic loop stopped on a rejected round: `TacticLoopEnd` without `qed` and without error text. */
export type RejectedTacticEnd =
  | { readonly kind: 'refuted'; readonly refutation: RejectedRefutation }
  | Extract<TacticLoopEnd, { readonly kind: 'declined' | 'no_progress' }>
  | {
      readonly kind: 'unavailable'
      readonly tactic: DischargerTactic
      readonly reason: ClosedRefusalCode
    }

/** The tactic loop of a rejected round: how it ended, and the tactics whose arms the host did send (in order). */
export interface RejectedTacticLoop {
  readonly end: RejectedTacticEnd
  readonly discharged: readonly DischargerTactic[]
}

function rejectedRefutationOf(r: Refutation): RejectedRefutation {
  switch (r.kind) {
    case 'llm_owned_move':
      return { kind: r.kind, code: r.code }
    case 'control_contradicts_claim':
    case 'kernel_reject':
      return r
    default:
      return assertNever(r, 'tactic loop refutation')
  }
}

function rejectedTacticEndOf(end: TacticLoopEnd): RejectedTacticEnd | null {
  switch (end.kind) {
    case 'qed':
      return null
    case 'refuted':
      return { kind: end.kind, refutation: rejectedRefutationOf(end.refutation) }
    case 'unavailable':
      return { kind: end.kind, tactic: end.tactic, reason: closedRefusalCodeOf(end.reason) }
    case 'declined':
    case 'no_progress':
      return end
    default:
      return assertNever(end, 'TacticLoopEnd')
  }
}

/** `result` with the scrubbed end of its tactic loop beside it; a confirmation is returned unchanged. */
export function withTacticLoopEnd<R extends { readonly confirmed: boolean }>(
  result: R,
  loop: Pick<TacticLoopOutcome<SettlementPass>, 'end' | 'discharged'>,
): R | (R & { readonly tacticLoop: RejectedTacticLoop }) {
  const end = result.confirmed ? null : rejectedTacticEndOf(loop.end)
  return end === null ? result : { ...result, tacticLoop: { end, discharged: loop.discharged } }
}
