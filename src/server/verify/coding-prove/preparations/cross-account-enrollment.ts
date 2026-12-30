/** Host preparation: one anonymous post-read and the per-persona identity port. */
import { proberIdentityPortOf } from '../../fact-log-prober-identity.ts'
import { ANY_ANON_CONTROL } from '../choreography/control-arm-builders.ts'
import type { ArmPrepare } from '../oracle-module-contract.ts'
import { sendRoleAnonControl } from '../prove-host-dispatch.ts'
import { evidenceFactLog } from '../prove-host-ports.ts'

export type EnrollmentEvidence =
  | {
      readonly kind: 'identities'
      readonly owner: readonly string[]
      readonly peer: readonly string[]
    }
  | { readonly kind: 'identity_unbound' }

export const prepare: ArmPrepare<EnrollmentEvidence> = async ({ core, state }) => {
  const before = state.exchanges.find(e => e.roleTag === 'anonPrivateBefore')
  if (before && !state.exchanges.some(e => e.roleTag === 'anonPrivateAfter'))
    await sendRoleAnonControl(core, state, before, ANY_ANON_CONTROL, 'anonPrivateAfter')
  const port = proberIdentityPortOf(evidenceFactLog(core.evidence))
  const owner = state.exchanges.find(e => e.roleTag === 'ownerMe')?.actorPersona
  const peer = state.exchanges.find(e => e.roleTag === 'peerMe')?.actorPersona
  const ownerIds = port.kind === 'bound' && owner ? port.identitiesByPersona.get(owner) : undefined
  const peerIds = port.kind === 'bound' && peer ? port.identitiesByPersona.get(peer) : undefined
  return {
    kind: 'ready',
    evidence:
      ownerIds && peerIds && owner !== peer
        ? { kind: 'identities', owner: ownerIds, peer: peerIds }
        : { kind: 'identity_unbound' },
  }
}
