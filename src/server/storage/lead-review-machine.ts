/**
 * What the review of a stored lead can be, what can happen to it, and what follows. `VerificationLeadsRepository` owns the
 * stored state (`interlock/owner.ts`).
 */
import {
  type AnyOf,
  events,
  type Field,
  ignore,
  machine,
  oneOf,
  states,
  words,
} from '../interlock/machine.ts'

/** What the operator can decide. */
export const Decision = words({
  dismissed: 'Dismissed',
  reverify_requested: 'To be reviewed again',
})
export type Decision = Parameters<typeof Decision.say>[0]
/** What the operator had said of a lead when a finding replaced it. */
const Said = words({
  open: 'Open',
  dismissed: Decision.say('dismissed'),
  reverify_requested: Decision.say('reverify_requested'),
})
export type Said = Parameters<typeof Said.say>[0]
const decision = oneOf(Decision)
const said = oneOf(Said)
const findingId: Field<string> = {
  read: raw => {
    if (typeof raw === 'string' && raw.trim() !== '') return raw
    throw new Error(`Not the id of a finding: ${JSON.stringify(raw)}`)
  },
}

export const Review = states('storage.lead-review.Review', {
  Open: {},
  Decided: { decision },
  /** A confirmed finding covers the same operation. */
  Replaced: { findingId, said },
})
export type Review = AnyOf<typeof Review>

export const OnReview = events('storage.lead-review.OnReview', {
  Decide: { decision },
  Replace: { findingId },
  /** Evidence that the finding does not cover opens the lead again. */
  Reopen: {},
})
export type OnReview = AnyOf<typeof OnReview>

export const NoReview = {
  Replaced: 'This lead was already confirmed as a finding; there is nothing left to decide.',
} as const
type NoReview = (typeof NoReview)[keyof typeof NoReview]

const saidIn = (s: Review): Said =>
  s.kind === 'Open' ? Said.open : s.kind === 'Decided' ? s.decision : s.said
const on = {
  Decide: (_: Review, e: { readonly decision: Decision }) => Review.Decided(e),
  Replace: (s: Review, e: { readonly findingId: string }) =>
    Review.Replaced({ findingId: e.findingId, said: saidIn(s) }),
  Reopen: ignore,
} as const
/** Back to what the operator had said of the lead. */
const saidBefore = ({ said }: { readonly said: Said }): Review =>
  said === 'open' ? Review.Open() : Review.Decided({ decision: said })

export const review = machine<typeof Review, typeof OnReview, NoReview>(Review, OnReview, {
  Open: { restarted: ignore, on },
  Decided: { restarted: ignore, on },
  Replaced: {
    restarted: ignore,
    on: { Decide: NoReview.Replaced, Replace: ignore, Reopen: saidBefore },
  },
})

// The columns of the lead's row
export const saveReview = (s: Review) =>
  [saidIn(s), s.kind === 'Replaced' ? s.findingId : null] as const
export const loadReview = (row: Readonly<Record<string, unknown>>): unknown => {
  const [words, by] = [row['operator_disposition'], row['superseded_by_finding_id']]
  if (by !== null) return { kind: 'Replaced', findingId: by, said: words }
  return words === 'open' ? { kind: 'Open' } : { kind: 'Decided', decision: words }
}
