/**
 * The object owners a probe is judged against (`layer: verify`, pure leaf: no host core, so the sealed round facts and
 * the probe-hop intent (`prove-universal-intent.ts`) read ONE owner rule and ONE equal-rank rule).
 */
import { peerTierOf } from '../../kernel/support/tenant-boundary-relation.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'

type OwnerExchange = Pick<
  RecordedProveExchange,
  'actorPersona' | 'actorTenant' | 'actorRole' | 'roleTag' | 'usedHandles'
>

/**
 * The exchanges of the round's object owners: a tenant-attributed actor other than the prober that sent the round's
 * `victimSetup` / `beforeRead`, or any request carrying one of its owner canaries (`victimHandles`).
 */
export const plantedOwnersOf = <E extends OwnerExchange>(
  exchanges: readonly E[],
  prober: string,
  victimHandles: ReadonlySet<string>,
): readonly E[] =>
  exchanges.filter(
    e =>
      e.actorPersona !== prober &&
      e.actorTenant !== null &&
      (e.roleTag === 'victimSetup' ||
        e.roleTag === 'beforeRead' ||
        e.usedHandles.some(h => victimHandles.has(h))),
  )

/** Whether two same-tenant actors hold one equal, non-elevated rank (the kernel's peer tier; an absent role never does). */
export const equalRankPeers = (
  owner: { readonly actorRole: string | null },
  prober: { readonly actorRole: string | null },
): boolean => peerTierOf(owner.actorRole, prober.actorRole) !== null
