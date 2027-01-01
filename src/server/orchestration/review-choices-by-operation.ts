/**
 * What a review argues of its leads (`reviewChoicesOf`), settled one operation at a time so the event loop turns in between:
 * the streaming review over its waiting leads, the close (`tier2-judged-plan.ts`) over every open one. Leads fold only within one `reviewGroupOf` (an origin and operation, or every
 * browser execution of an origin), so the leads kept and folded, their order and what each is argued on are those of one call over all of them.
 */
import { normalizeOrigin } from '../core/dedup/finding-fingerprint.ts'
import type { StoredVerificationLead } from '../storage/repos/verification-leads.ts'
import { effectOperationOf } from '../verify/policy-corroboration/sealed-effect-claims.ts'
import type {
  DuplicateReview,
  SettledChoice,
} from '../verify/policy-corroboration/unified-intake.ts'
import type { OnLeadFault } from './tier2-lead-faults.ts'
import { acquittedKeysOf, convictedLeadIdsOf, reviewChoicesOf } from './run-session-judged.ts'

/**
 * The leads settled together. One stored script may show on many URLs, each an operation of its own, so every browser
 * execution of one origin is settled at once; `canonicalSealedEffectKeyOf` then tells them apart.
 */
const reviewGroupOf = (lead: StoredVerificationLead): string =>
  lead.oracle === 'browser_exec'
    ? JSON.stringify([normalizeOrigin(lead.origin), lead.oracle])
    : effectOperationOf(lead)

type ReviewChoiceArgs = Parameters<typeof reviewChoicesOf>

/**
 * Yields after each operation; returns the kept and the folded leads in the order of `open`, each kept one with its choice.
 * A lead whose settlement throws goes to `onLeadFault` and is in neither: it stands for no sibling, and folds into none.
 */
export function* reviewChoicesByOperation(
  session: ReviewChoiceArgs[0],
  facts: ReviewChoiceArgs[1],
  open: readonly StoredVerificationLead[],
  intakeHeadSha: string,
  onLeadFault: OnLeadFault,
): Generator<void, ReturnType<typeof reviewChoicesOf>> {
  const groups = Map.groupBy(open, reviewGroupOf)
  const acquitted = acquittedKeysOf(session)
  const convicted = convictedLeadIdsOf(session)
  const settledChoices = new Map<StoredVerificationLead, SettledChoice>()
  const folded = new Map<StoredVerificationLead, DuplicateReview>()
  const settle = (group: readonly StoredVerificationLead[]): ReturnType<typeof reviewChoicesOf> =>
    reviewChoicesOf(session, facts, group, intakeHeadSha, acquitted, convicted)
  /** Every lead of `group` that settles on its own, folded as usual. */
  const settleSound = (group: readonly StoredVerificationLead[]): ReturnType<typeof settle> => {
    try {
      return settle(group)
    } catch {
      // Each lead alone names the one that throws; what throws for none of them still throws below.
      const sound = group.filter(lead => {
        try {
          settle([lead])
          return true
        } catch (error) {
          onLeadFault(lead, error)
          return false
        }
      })
      return settle(sound)
    }
  }
  for (const group of groups.values()) {
    const settled = settleSound(group)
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
