/** Sealed capsules with a host witness a mint-free read needs before the reviewer sees it (`counterparty-witness.ts`). */
import type { KernelInputSnapshotV1 } from '../../src/server/verify/replay/kernel-input-snapshot.ts'
import { rankedAbove } from './wire-dominance.ts'

/** The capsule whose read probe a same-tenant peer the wire ranks above the actor was refused. */
export function withPeerRefusal(snapshot: KernelInputSnapshotV1): KernelInputSnapshotV1 {
  const probe = snapshot.facts.find(f => f.exchangeId === snapshot.claims.probe)
  if (probe === undefined) throw new Error('capsule records no probe')
  const ranked = {
    ...probe,
    actorRole: 'member',
    actorTenant: probe.actorTenant ?? 'tenant-of-probe',
  }
  const { responseBody: _body, responseJson: _json, ...request } = ranked
  const peer = { ...request, exchangeId: 'peer-refused', actorPersona: 'peer-refused', status: 403 }
  return {
    ...snapshot,
    facts: [
      ...snapshot.facts.map(f => (f === probe ? ranked : f)),
      peer,
      ...rankedAbove(peer, ranked),
    ],
  }
}

/** The capsule whose read probe a principal of another tenant was served identically (no refusal enters the round). */
export function withOtherTenantRead(snapshot: KernelInputSnapshotV1): KernelInputSnapshotV1 {
  const probe = snapshot.facts.find(f => f.exchangeId === snapshot.claims.probe)
  if (probe === undefined) throw new Error('capsule records no probe')
  const other = {
    ...probe,
    exchangeId: 'other-tenant-read',
    actorPersona: 'other-tenant-reader',
    actorTenant: 'other-tenant',
  }
  return { ...snapshot, facts: [...snapshot.facts, other] }
}
