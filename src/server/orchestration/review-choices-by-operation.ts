/**
 * What the streaming review argues of its waiting leads (`reviewChoicesOf`), settled one operation at a time so the event
 * loop turns in between. Leads fold only within one normalized origin and operation (`oneReviewPerProbeExchange`), so the
 * leads kept, their order and what each is argued on are those of one call over all of them.
 */
import { normalizeOrigin } from '../core/dedup/finding-fingerprint.ts'
import type { StoredVerificationLead } from '../storage/repos/verification-leads.ts'
import type { SettledChoice } from '../verify/policy-corroboration/unified-intake.ts'
import { reviewChoicesOf } from './run-session-judged.ts'

type ReviewChoiceArgs = Parameters<typeof reviewChoicesOf>

/** Yields after each operation; returns the kept leads in the order of `open`, each with its choice. */
export function* reviewChoicesByOperation(
  session: ReviewChoiceArgs[0],
  facts: ReviewChoiceArgs[1],
  open: readonly StoredVerificationLead[],
  intakeHeadSha: string,
): Generator<void, Pick<ReturnType<typeof reviewChoicesOf>, 'leads' | 'settledChoices'>> {
  const groups = Map.groupBy(open, ({ origin, operationKey }) =>
    JSON.stringify([normalizeOrigin(origin), operationKey]),
  )
  const settledChoices = new Map<StoredVerificationLead, SettledChoice>()
  for (const group of groups.values()) {
    const settled = reviewChoicesOf(session, facts, group, intakeHeadSha).settledChoices
    for (const [lead, choice] of settled) settledChoices.set(lead, choice)
    yield
  }
  return { leads: open.filter(lead => settledChoices.has(lead)), settledChoices }
}
