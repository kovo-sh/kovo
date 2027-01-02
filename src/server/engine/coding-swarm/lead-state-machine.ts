/**
 * The one transition table of a board lead (`BoardLeadLifecycle` applies it, and decides which lead an event is about). Pure:
 * an event that does not apply to a state returns that same state object, so a caller sees by identity that nothing moved.
 *
 *   open | claimed -> settled_policy_sealed    a proof sealed the lead's effect for the Tier 2 policy review: its prover's
 *                                              stop never opens it again, since another proof would only seal it twice
 *   settled_policy_sealed -> open              the review dropped that very proof: other writes had changed its copy
 *   claimed -> reproduced_unadmitted           the round cited to rule the lead out served what the lead claims: nobody
 *                                              acquits it again, and only a confirmation still moves it
 *   acquitted -> claimed                       only by a worker that claims it again: a foothold may open what was refused
 *   any but routed -> settled_confirmed        a kernel confirmation outranks an acquittal and a sealed effect
 */
import { inertText } from './inert-line-text.ts'
import { assertNever } from './seam-contracts.ts'

export type BoardLeadState =
  | {
      readonly kind: 'open'
      /** The board event that opened it: its own post, or the one that gave its claim back. */
      readonly openRevision: number
    }
  | {
      readonly kind: 'claimed'
      readonly workerId: string
      /** The host's wire record at the claim: only later exchanges can falsify the lead. */
      readonly wireCursor: number
    }
  | {
      readonly kind: 'acquitted'
      readonly workerId: string
      readonly basis: 'wire'
      /** What its holder wrote, verbatim: escaped where it is rendered. */
      readonly reason: string
    }
  | {
      readonly kind: 'reproduced_unadmitted'
      /** `<worker>:r<N>`: the round that served another persona's planted data. */
      readonly roundId: string
    }
  | {
      readonly kind: 'routed'
      /** The lead that names this one's route and stands in its place. */
      readonly routedSeq: number
    }
  | {
      readonly kind: 'settled_confirmed'
      readonly receiptId: string
      readonly oracle: string
    }
  | {
      readonly kind: 'settled_policy_sealed'
      /** `<worker>:p<N>`: the proof that sealed the effect. */
      readonly roundId: string
      readonly oracle: string | null
    }

/** An acquittal in one phrase, with its holder's reason as inert text. */
export function formatAcquittedLeadLabel(workerId: string, kind: string, reason: string | null) {
  return `acquitted by ${workerId} (${kind})${reason === null ? '' : `: ${inertText(reason, ' ')}`}`
}

/** A lead's state in one phrase (`kovo-board leads` rows and refusals). */
export function leadStateLabel(s: BoardLeadState): string {
  switch (s.kind) {
    case 'open':
      return 'open'
    case 'claimed':
      return `claimed by ${s.workerId}`
    case 'acquitted':
      return formatAcquittedLeadLabel(s.workerId, s.basis, s.reason)
    case 'reproduced_unadmitted':
      return `reproduced_unadmitted: round ${s.roundId} served planted data of another persona, and no proof of it is admitted yet`
    case 'routed':
      return `routed as #${s.routedSeq}`
    case 'settled_confirmed':
      return `confirmed ${s.oracle} (receipt ${s.receiptId})`
    case 'settled_policy_sealed':
      return `sealed for policy review by proof ${s.roundId}${s.oracle === null ? '' : ` (${s.oracle})`}`
    default:
      return assertNever(s, 'BoardLeadState')
  }
}

export type LeadLifecycleEvent =
  | { readonly kind: 'claimed'; readonly workerId: string; readonly wireCursor: number }
  /** Its holder gave the claim back. */
  | { readonly kind: 'released'; readonly workerId: string; readonly revision: number }
  | { readonly kind: 'proof_confirmed'; readonly receiptId: string; readonly oracle: string }
  | {
      readonly kind: 'proof_policy_sealed'
      readonly roundId: string
      readonly oracle: string | null
    }
  /** The policy review dropped the case that proof `roundId` sealed. */
  | { readonly kind: 'review_dropped'; readonly roundId: string; readonly revision: number }
  | {
      readonly kind: 'acquitted'
      readonly workerId: string
      readonly basis: 'wire'
      readonly reason: string
    }
  | { readonly kind: 'reproduced'; readonly workerId: string; readonly roundId: string }
  | { readonly kind: 'routed'; readonly routedSeq: number }
  | { readonly kind: 'worker_stopped'; readonly workerId: string; readonly revision: number }

type StateOf<K extends BoardLeadState['kind']> = Extract<BoardLeadState, { readonly kind: K }>
type EventOf<K extends LeadLifecycleEvent['kind']> = Extract<
  LeadLifecycleEvent,
  { readonly kind: K }
>

const claimedBy = ({ workerId, wireCursor }: EventOf<'claimed'>): StateOf<'claimed'> => ({
  kind: 'claimed',
  workerId,
  wireCursor,
})

const confirmedBy = ({
  receiptId,
  oracle,
}: EventOf<'proof_confirmed'>): StateOf<'settled_confirmed'> => ({
  kind: 'settled_confirmed',
  receiptId,
  oracle,
})

const sealedBy = ({
  roundId,
  oracle,
}: EventOf<'proof_policy_sealed'>): StateOf<'settled_policy_sealed'> => ({
  kind: 'settled_policy_sealed',
  roundId,
  oracle,
})

function fromOpen(state: StateOf<'open'>, event: LeadLifecycleEvent): BoardLeadState {
  switch (event.kind) {
    case 'claimed':
      return claimedBy(event)
    case 'proof_confirmed':
      return confirmedBy(event)
    case 'proof_policy_sealed':
      return sealedBy(event)
    case 'routed':
      return { kind: 'routed', routedSeq: event.routedSeq }
    case 'released':
    case 'review_dropped':
    case 'acquitted':
    case 'reproduced':
    case 'worker_stopped':
      return state
    default:
      return assertNever(event, 'LeadLifecycleEvent')
  }
}

/** Only its holder gives up or rules out a claimed lead, and nobody claims it again. */
function fromClaimed(state: StateOf<'claimed'>, event: LeadLifecycleEvent): BoardLeadState {
  switch (event.kind) {
    case 'claimed':
    case 'review_dropped':
      return state
    case 'released':
    case 'worker_stopped':
      return event.workerId === state.workerId
        ? { kind: 'open', openRevision: event.revision }
        : state
    case 'acquitted':
      return event.workerId === state.workerId
        ? {
            kind: 'acquitted',
            workerId: event.workerId,
            basis: event.basis,
            reason: event.reason,
          }
        : state
    case 'reproduced':
      return event.workerId === state.workerId
        ? { kind: 'reproduced_unadmitted', roundId: event.roundId }
        : state
    case 'proof_confirmed':
      return confirmedBy(event)
    case 'proof_policy_sealed':
      return sealedBy(event)
    case 'routed':
      return { kind: 'routed', routedSeq: event.routedSeq }
    default:
      return assertNever(event, 'LeadLifecycleEvent')
  }
}

/** A lead settled without a confirmation: a confirmation moves it, the end of its review, or a new claim on an acquitted one. */
function fromUnconfirmed(
  state: StateOf<'acquitted' | 'reproduced_unadmitted' | 'settled_policy_sealed'>,
  event: LeadLifecycleEvent,
): BoardLeadState {
  switch (event.kind) {
    case 'proof_confirmed':
      return confirmedBy(event)
    case 'review_dropped':
      return state.kind === 'settled_policy_sealed' && state.roundId === event.roundId
        ? { kind: 'open', openRevision: event.revision }
        : state
    case 'claimed':
      return state.kind === 'acquitted' ? claimedBy(event) : state
    case 'released':
    case 'proof_policy_sealed':
    case 'acquitted':
    case 'reproduced':
    case 'routed':
    case 'worker_stopped':
      return state
    default:
      return assertNever(event, 'LeadLifecycleEvent')
  }
}

export function transitionLead(state: BoardLeadState, event: LeadLifecycleEvent): BoardLeadState {
  switch (state.kind) {
    case 'open':
      return fromOpen(state, event)
    case 'claimed':
      return fromClaimed(state, event)
    case 'acquitted':
    case 'reproduced_unadmitted':
    case 'settled_policy_sealed':
      return fromUnconfirmed(state, event)
    case 'routed':
    case 'settled_confirmed':
      return state
    default:
      return assertNever(state, 'BoardLeadState')
  }
}
