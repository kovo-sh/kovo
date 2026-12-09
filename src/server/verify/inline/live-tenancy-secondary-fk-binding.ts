/**
 * Explicit `secondary_fk_write` binding for the live tenancy verifier (layer `verify`, selection by id only).
 *
 * The caller that ran the witness (Mode 3 replay) already knows every arm: the victim FK id, the FK field it replayed, the
 * victim setup read that minted the FK id, the attacker baseline and the readback pair. The host only looks those
 * exchanges up by id in its own transcript (a missing id fails closed, never a guess) and resolves the victim mint
 * custody; every binding, ownership and persistence check stays in the untouched kernel oracle.
 */
import type { HostCanaryMintRecord, TenancyCanaryExchange } from '../../kernel/index.ts'
import { isNamedTenant, norm } from './live-tenancy-baseline-helpers.ts'

export interface SecondaryFkBinding {
  /** Kernel `secondaryFkField` of the FK slot the probe submitted (dotted key path). */
  readonly secondaryFkField: string
  /** Victim-owned FK id the probe attached its own record to (the kernel's `victimCanary`). */
  readonly victimFkId: string
  /** Victim read that minted `victimFkId` (the kernel's `victimSetupExchange`). */
  readonly victimSetupExchangeId: string
  readonly attackerBaselineExchangeId?: string
  readonly beforeReadExchangeId?: string
  readonly afterReadExchangeId?: string
}

export type ResolvedSecondaryFkBinding =
  | {
      readonly ok: true
      readonly secondaryFkField: string
      readonly victimMint: HostCanaryMintRecord
      readonly victimSetupExchange: TenancyCanaryExchange
      readonly attackerBaselineExchange?: TenancyCanaryExchange
      readonly beforeReadExchange?: TenancyCanaryExchange
      readonly afterReadExchange?: TenancyCanaryExchange
    }
  | { readonly ok: false; readonly rejectedBy: string; readonly reason: string }

const isOk = (ex: TenancyCanaryExchange): boolean => ex.status >= 200 && ex.status < 300

/**
 * Resolve an explicit binding against the host transcript (fail closed): no binding => `missing_secondary_fk_binding`;
 * a bound exchange id absent from the transcript => `secondary_fk_binding_exchange_missing`. The victim mint is the host
 * ledger's `victim_baseline_id` for the FK id owned by another named tenant, else a host-observed record of the bound
 * setup exchange when it is a 2xx of a named tenant other than the probe's (`secondary_fk_victim_unattested` otherwise).
 */
export function resolveSecondaryFkBinding(
  binding: SecondaryFkBinding | undefined,
  allExchanges: readonly TenancyCanaryExchange[],
  hostMintLedger: readonly HostCanaryMintRecord[],
  probe: TenancyCanaryExchange,
): ResolvedSecondaryFkBinding {
  if (!binding)
    return {
      ok: false,
      rejectedBy: 'missing_secondary_fk_binding',
      reason:
        'missing_secondary_fk_binding: secondary_fk_write needs an explicit binding (FK field, victim FK id, setup / readback exchange ids)',
    }
  const byId = (id: string | undefined): TenancyCanaryExchange | null | undefined =>
    id === undefined ? undefined : (allExchanges.find(ex => ex.exchangeId === id) ?? null)
  const setup = byId(binding.victimSetupExchangeId)
  const attackerBaseline = byId(binding.attackerBaselineExchangeId)
  const before = byId(binding.beforeReadExchangeId)
  const after = byId(binding.afterReadExchangeId)
  const bound: ReadonlyArray<
    readonly [string | undefined, TenancyCanaryExchange | null | undefined]
  > = [
    [binding.victimSetupExchangeId, setup],
    [binding.attackerBaselineExchangeId, attackerBaseline],
    [binding.beforeReadExchangeId, before],
    [binding.afterReadExchangeId, after],
  ]
  const missing = bound.filter(([, ex]) => ex === null).map(([id]) => id)
  if (missing.length > 0 || !setup)
    return {
      ok: false,
      rejectedBy: 'secondary_fk_binding_exchange_missing',
      reason: `secondary_fk_binding_exchange_missing: bound exchange(s) ${missing.join(', ')} absent from the host transcript`,
    }
  const attackerTenant = norm(probe.actorTenant)
  const foreign = (t: string | null | undefined): boolean =>
    isNamedTenant(t) && norm(t) !== attackerTenant
  const ledgerMints = hostMintLedger.filter(
    m =>
      m.purpose === 'victim_baseline_id' &&
      m.canary === binding.victimFkId &&
      foreign(m.ownerTenant),
  )
  const observed: HostCanaryMintRecord | undefined =
    setup.actorPersona !== null && foreign(setup.actorTenant) && isOk(setup)
      ? {
          canary: binding.victimFkId,
          ownerPersona: setup.actorPersona,
          ownerTenant: norm(setup.actorTenant),
          purpose: 'victim_baseline_id',
          mintedInExchangeId: setup.exchangeId,
          ...(setup.seq !== undefined ? { mintedSeq: setup.seq } : {}),
        }
      : undefined
  const victimMint =
    ledgerMints.find(m => m.mintedInExchangeId === setup.exchangeId) ?? ledgerMints[0] ?? observed
  if (!victimMint)
    return {
      ok: false,
      rejectedBy: 'secondary_fk_victim_unattested',
      reason: `secondary_fk_victim_unattested: no host custody for victim FK ${binding.victimFkId} (no foreign-tenant ledger mint, setup ${setup.exchangeId} is not a 2xx of another named tenant)`,
    }
  return {
    ok: true,
    secondaryFkField: binding.secondaryFkField,
    victimMint,
    victimSetupExchange: setup,
    ...(attackerBaseline ? { attackerBaselineExchange: attackerBaseline } : {}),
    ...(before ? { beforeReadExchange: before } : {}),
    ...(after ? { afterReadExchange: after } : {}),
  }
}
