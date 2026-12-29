/**
 * What a review argues of its leads (`reviewChoicesOf`), settled one operation at a time so the event loop turns in between:
 * the streaming review over its waiting leads, the close (`tier2-judged-plan.ts`) over every open one. Leads fold only within one normalized origin and operation (`oneReviewPerProbeExchange`), so the
 * leads kept and folded, their order and what each is argued on are those of one call over all of them.
 */
import { normalizeOrigin } from '../core/dedup/finding-fingerprint.ts'
import type { StoredVerificationLead } from '../storage/repos/verification-leads.ts'
import type {
  DuplicateReview,
  SettledChoice,
} from '../verify/policy-corroboration/unified-intake.ts'
import { acquittedKeysOf, reviewChoicesOf } from './run-session-judged.ts'

type ReviewChoiceArgs = Parameters<typeof reviewChoicesOf>

/** Yields after each operation; returns the kept and the folded leads in the order of `open`, each kept one with its choice. */
export function* reviewChoicesByOperation(
  session: ReviewChoiceArgs[0],
  facts: ReviewChoiceArgs[1],
  open: readonly StoredVerificationLead[],
  intakeHeadSha: string,
): Generator<void, ReturnType<typeof reviewChoicesOf>> {
  const groups = Map.groupBy(open, ({ origin, operationKey }) =>
    JSON.stringify([normalizeOrigin(origin), operationKey]),
  )
  const acquitted = acquittedKeysOf(session)
  const settledChoices = new Map<StoredVerificationLead, SettledChoice>()
  const folded = new Map<StoredVerificationLead, DuplicateReview>()
  for (const group of groups.values()) {
    const settled = reviewChoicesOf(session, facts, group, intakeHeadSha, acquitted)
    for (const [lead, choice] of settled.settledChoices) settledChoices.set(lead, choice)
    for (const duplicate of settled.duplicates) folded.set(duplicate.lead, duplicate)
    yield
  }
  return {
    leads: open.filter(lead => settledChoices.has(lead)),
    duplicates: open.flatMap(lead => folded.get(lead) ?? []),
    settledChoices,
  }
}
