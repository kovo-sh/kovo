/**
 * A write to the actor's own record, whether the host saw it change or only accepted, crossed no boundary between users, unless the wire shows access that
 * owning the record does not explain. So a finding on it names the defect its cited source shows, never a cross-user class, and
 * that class is verified like any other (`cited-defect-class.ts`) or the finding does not stand.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { isCrossUserClass } from '../judged-lead-class.ts'
import type { CasePreWriteOwner } from './case-doc.ts'
import { foldedName, referentOf } from './referent-names.ts'
import type { LiveEffectWitness } from './thin-wire-effect.ts'

/**
 * Whose record the write is on: the actor's only where the host settled that it named the actor before the write. `actor`: the
 * host saw the write take effect; `actor_addressed`: it was only accepted, so nothing recorded shows that the record changed.
 */
export type WrittenRecordOwner = 'actor' | 'actor_addressed' | 'not_settled_as_actor'

/**
 * A record that named the actor alone is the actor's. One that the write moves elsewhere, or whose read the application
 * refused its own owner, counts only while owning it may account for what the wire shows. Owning it never accounts for the
 * removal of a record withheld from its owner: that read guard draws a role line the owner is on the wrong side of. A changed
 * field of one still counts, for an owner may replace its own key where only a higher role reads keys back. `may_be_owner`
 * stays the reviewer's: a role id may equal the actor's own.
 */
export function writtenRecordOwnerOf(
  preWriteOwner: Pick<CasePreWriteOwner, 'actor' | 'references'> | 'none',
  effect: LiveEffectWitness,
): WrittenRecordOwner {
  if (preWriteOwner === 'none') return 'not_settled_as_actor'
  const { actor, references } = preWriteOwner
  const own = effect.kind === 'accepted_write' ? 'actor_addressed' : 'actor'
  switch (actor) {
    case 'is_owner':
      return own
    case 'is_owner_refused_read':
      return ownershipMayExplain(effect) && !endsOwnership(effect, references)
        ? own
        : 'not_settled_as_actor'
    case 'is_owner_moving_record':
      return ownershipMayExplain(effect) ? own : 'not_settled_as_actor'
    case 'may_be_owner':
    case 'is_not_owner':
    case 'unstated':
      return 'not_settled_as_actor'
    default:
      return assertNever(actor, 'ActorOwnerRelation')
  }
}

/**
 * The state the write changed includes every reference the record held, the one naming its owner too. The write itself set
 * none of them (it would be `is_owner_moving_record`), so the record is gone, or is its owner's no more.
 */
function endsOwnership(
  effect: LiveEffectWitness,
  references: CasePreWriteOwner['references'],
): boolean {
  if (effect.kind !== 'state_delta' || references.length === 0) return false
  const changed = new Set(
    effect.changed.map(path => referentOf(path) ?? foldedName(path.split('.').at(-1) ?? '')),
  )
  return references.every(({ name }) => changed.has(name))
}

/**
 * Whether owning the written record may account for the effect. It accounts neither for access the application had
 * refused before the write, nor for a sign-in to another principal's account, nor for what an issued credential opened,
 * nor for what another site's page drove.
 */
function ownershipMayExplain(effect: LiveEffectWitness): boolean {
  switch (effect.kind) {
    case 'authority_gain':
      // Whoever holds a record may close it to others; nobody's ownership opens what the application refused.
      return effect.change === 'read_withdrawn'
    case 'credential_takeover':
    case 'minted_credential_reach':
    case 'cross_site_redirect_open':
      return false
    case 'disclosure':
    case 'state_delta':
    case 'stored_sink_execution':
    case 'accepted_write':
      return true
    default:
      return assertNever(effect, 'LiveEffectWitness')
  }
}

/** Whether `defectClass` can name a defect on the actor's own record: no class of access to another user's object does. */
export const namesOwnRecordDefect = (defectClass: string | undefined): boolean =>
  defectClass !== undefined && !isCrossUserClass(defectClass)

/** Whether the written record is the actor's own, so that a finding on it owes its defect class. */
export function isOwnRecord(owner: WrittenRecordOwner): owner is 'actor' | 'actor_addressed' {
  switch (owner) {
    case 'actor':
    case 'actor_addressed':
      return true
    case 'not_settled_as_actor':
      return false
    default:
      return assertNever(owner, 'WrittenRecordOwner')
  }
}

function ownRecordFactOf(owner: WrittenRecordOwner): string {
  switch (owner) {
    case 'actor':
      return "the host recorded that this write changed the actor's own record"
    case 'actor_addressed':
      return "this request was addressed to the actor's own record"
    case 'not_settled_as_actor':
      throw new Error('a finding on a record not settled as the actor owes no defect class')
    default:
      return assertNever(owner, 'WrittenRecordOwner')
  }
}

/** What a reviewer that left the class out, or stated a cross-user one, is told. It favors no level. */
export const ownRecordDefectTextOf = (owner: WrittenRecordOwner): string =>
  `${ownRecordFactOf(owner)}, so it crossed no boundary between users. At high or ` +
  'medium, state in citedDefectClass the defect your cited executable lines show, even when it is the class under review ' +
  '(e.g. mass assignment for a request value that reaches a restricted field, or broken function-level authorization for an ' +
  "operation withheld from the owner's role), and never a cross-user class. When the lines show no such defect, neither level fits."
