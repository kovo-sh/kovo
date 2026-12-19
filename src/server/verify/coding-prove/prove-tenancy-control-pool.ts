/**
 * Tenancy settlement control pool (`prove-host-settlement.ts` sibling): the round exchanges handed to the tenancy
 * kernel as `controlExchanges`. Membership is decided from host-recorded actor attribution only, never a model claim:
 *   - every exchange the script tagged `control`;
 *   - every authenticated victim-tenant exchange other than the victim setup itself (owner / peer views);
 *   - every authenticated exchange of a NAMED third tenant (neither the probe's nor the victim's), tagged or not: the
 *     kernel's B10a / same-operation denied-control search independently requires exactly such a third-tenant actor,
 *     so an untagged `principal_c` denial is never lost to a missing `role: 'control'` tag.
 * The prober tenant's own other exchanges and anonymous exchanges stay out unless tagged (anon has its own pool).
 */
import { isAnonExchange, isNamedTenant, normStr } from '../../kernel/support/tenant-identity.ts'

/** The host attribution fields the pool reads off one recorded exchange. */
export interface ControlPoolExchange {
  readonly exchangeId: string
  readonly actorPersona: string
  readonly actorTenant: string | null
  readonly actorRole: string | null
  readonly roleTag?: string
}

/** The round's tenancy control exchanges (module doc), in recorded order. */
export function tenancyControlExchanges<E extends ControlPoolExchange>(
  exchanges: readonly E[],
  round: {
    readonly probeTenant: string | null
    readonly victimTenant: string | null
    readonly victimSetupExchangeId: string | undefined
  },
): E[] {
  const probeT = normStr(round.probeTenant)
  const victimT = normStr(round.victimTenant)
  const thirdTenant = (e: E): boolean => {
    const t = normStr(e.actorTenant)
    return (
      !isAnonExchange(e) &&
      isNamedTenant(t) &&
      isNamedTenant(probeT) &&
      isNamedTenant(victimT) &&
      t !== probeT &&
      t !== victimT
    )
  }
  return exchanges.filter(
    e =>
      e.roleTag === 'control' ||
      (e.actorPersona !== 'anonymous' &&
        e.actorTenant === round.victimTenant &&
        e.exchangeId !== round.victimSetupExchangeId) ||
      thirdTenant(e),
  )
}
