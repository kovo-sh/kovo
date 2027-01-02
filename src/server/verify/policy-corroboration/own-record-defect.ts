/**
 * A write the host saw change the actor's own record, convicted because another write of that entity is restricted. It broke
 * no boundary between users, so the class its lead came in as (often a cross-user one) would misname it. Such a conviction
 * states the defect its cited source shows, and that class is verified like any other (`cited-defect-class.ts`) or the
 * conviction does not stand.
 */
import { isCrossUserClass } from '../judged-lead-class.ts'
import type { CasePreWriteOwner } from './case-doc.ts'
import type { RestrictionBasis } from './verdict-facts-shared.ts'

/** Whose record the write changed: `actor` only where the host settled that it named the actor before the write. */
export type WrittenRecordOwner = 'actor' | 'not_settled_as_actor'

export const writtenRecordOwnerOf = (
  preWriteOwner: Pick<CasePreWriteOwner, 'actor'> | 'none',
): WrittenRecordOwner =>
  preWriteOwner !== 'none' && preWriteOwner.actor === 'is_owner' ? 'actor' : 'not_settled_as_actor'

/** Whether a conviction on `basis` has to name its defect. */
export const owesOwnRecordDefect = (owner: WrittenRecordOwner, basis: RestrictionBasis): boolean =>
  owner === 'actor' && basis === 'same_entity_same_operation_restricted'

/** Whether `defectClass` can name a defect on the actor's own record: no class of access to another user's object does. */
export const namesOwnRecordDefect = (defectClass: string | undefined): boolean =>
  defectClass !== undefined && !isCrossUserClass(defectClass)

/** What a reviewer that left the class out, or stated a cross-user one, is told. It favors no label. */
export const OWN_RECORD_DEFECT_TEXT =
  "the host recorded that this write changed the actor's own record, so it crossed no boundary between users. An " +
  'EXPLICIT_RESTRICTION_VIOLATED that rests on a rule for this same operation must state in citedDefectClass the defect your ' +
  'cited executable lines show, even when it is the class under review (e.g. mass assignment for a request value that ' +
  "reaches a restricted field, or broken function-level authorization for an operation withheld from the owner's role), and " +
  'never a cross-user class. ' +
  'When the lines show no such defect, that label is wrong.'
