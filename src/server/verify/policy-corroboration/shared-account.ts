/**
 * Which persona handles are one account of the application: an owner's session beside an API token it issued. Pure over the
 * identities the host attests per persona (`runGrantCustody.personaIdentities`: vault login, JWT `sub`), never over what a
 * response states: a workspace record names its owner to every member. Any doubt is "not one account":
 *   - a persona the host attested no identity for shares none;
 *   - one persona's identities must all be the other's too: a login of its own beside a shared value names somebody else;
 *   - a purely numeric value alone names nobody for certain: two issuers or subject tables both count from 1, and the vault
 *     keeps a JWT `sub` without its issuer;
 *   - two personas of different known tenants are two principals, whatever login they share.
 */
import { isNumericSegment } from '../../core/url/id-segment-shape.ts'
import { selfIdNorm } from '../../kernel/support/response-leaves.ts'
import type { KernelInputSnapshotV1 } from '../replay/kernel-input-snapshot.ts'

/** The identities the host attests for `handle`, case-folded (empty: none, or the capsule withholds them). */
export function identitiesOf(snapshot: KernelInputSnapshotV1, handle: string): ReadonlySet<string> {
  const sealed = snapshot.runGrantCustody?.personaIdentities?.find(p => p.persona === handle)
  const identities = sealed?.kind === 'attested' ? sealed.identities : []
  return new Set(identities.map(selfIdNorm).filter(v => v !== ''))
}

const tenantsOf = (snapshot: KernelInputSnapshotV1, handle: string): ReadonlySet<string> =>
  new Set([
    ...snapshot.personas.flatMap(p => (p.handle === handle ? (p.tenantRef ?? []) : [])),
    ...snapshot.facts.flatMap(f => (f.actorPersona === handle ? (f.actorTenant ?? []) : [])),
  ])

/** The host attests that `a` and `b` are one account (a handle is one with itself). */
export function sharesAccount(snapshot: KernelInputSnapshotV1, a: string, b: string): boolean {
  if (a === b) return true
  const [fewer, more] = [identitiesOf(snapshot, a), identitiesOf(snapshot, b)].toSorted(
    (x, y) => x.size - y.size,
  ) as [ReadonlySet<string>, ReadonlySet<string>]
  if (![...fewer].every(v => more.has(v)) || [...fewer].every(isNumericSegment)) return false
  return new Set([...tenantsOf(snapshot, a), ...tenantsOf(snapshot, b)]).size <= 1
}

/** Every recorded handle of the account behind `handle`, itself included. */
export const accountHandlesOf = (
  snapshot: KernelInputSnapshotV1,
  handle: string,
): ReadonlySet<string> =>
  new Set([
    handle,
    ...(snapshot.runGrantCustody?.personaIdentities ?? []).flatMap(({ persona }) =>
      sharesAccount(snapshot, handle, persona) ? [persona] : [],
    ),
  ])
