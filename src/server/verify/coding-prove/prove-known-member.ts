/**
 * The one reader of the run's set-up record (`account-standing.ts`) on the proving side (`layer: verify`). It can only
 * refuse a claim: a writer who has belonged to the owner's organisation since the set-up may be allowed to write there.
 */
import { isKnownMember } from '../../runtime/lab/account-standing.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { personaInfoOf } from './prove-persona-info.ts'
import { derivePersonaTenancy } from './support/prove-exchange-custody-leaves.ts'

/** Why a write claim is refused on the record. */
export type KnownMemberRefusal = 'writer_belongs_to_owner_organisation'

/** The refusal of a write by `writer`, declared in another organisation than `owner`; `null`: the record says nothing. */
export function knownMemberRefusal(
  core: Pick<ProveHostCore, 'personaMap' | 'accountStanding'>,
  writer: string,
  owner: string,
): KnownMemberRefusal | null {
  const tenancy = derivePersonaTenancy(core.personaMap, writer, owner)
  const organisation = personaInfoOf(core, owner).tenant
  if (!tenancy.ok || tenancy.tenancy !== 'cross_tenant' || organisation === null) return null
  return isKnownMember(core.accountStanding, personaInfoOf(core, writer).id, organisation)
    ? 'writer_belongs_to_owner_organisation'
    : null
}
