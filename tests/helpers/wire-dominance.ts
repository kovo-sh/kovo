/**
 * The two recorded reads that rank `peer` above `actor` on the wire (`dominatesOnWire`): an object-free operation that
 * serves the peer and refuses the actor. Append them to a round whose peer refusal is meant to restrict the actor.
 */
import type { KisFact } from '../../src/server/verify/replay/kernel-input-snapshot.ts'

export function rankedAbove(peer: KisFact, actor: KisFact): readonly KisFact[] {
  const asked = {
    seq: null,
    origin: actor.origin,
    method: 'GET',
    path: '/api/admin/keys',
    requestHeaders: {},
  }
  const as = (f: KisFact, exchangeId: string) => ({
    ...asked,
    exchangeId,
    actorPersona: f.actorPersona,
    actorTenant: f.actorTenant,
    actorRole: f.actorRole ?? null,
    isAnonymous: false,
  })
  return [
    { ...as(peer, 'rank-served'), status: 200, responseBody: '{"keys":3}' },
    { ...as(actor, 'rank-refused'), status: 403 },
  ]
}
