/**
 * C56-M7B `derived_copy` settlement input for `CodingProveHost` (`layer: verify`, selection only). The script names every
 * hop by `role:` tag; the host only resolves them against the round's recorded exchanges and the host mint ledger:
 *   - victim seed: the bound 128-bit `victimCanary` mint (never a baseline id) and its `victimSetup` exchange (O_b);
 *   - `probe`: principal_a's derivation (template / clone / fork / import) of O_b into its own O_a;
 *   - `afterRead`: principal_a's read of O_a; `attackerBaseline`: principal_a's canary-free prior read;
 *   - `control`: principal_a's direct read of O_b; anonymous exchanges: the O_b read and the derivation replay.
 * The untouched kernel (`assessDerivedCopy`) judges tenancy, binding, ordering, controls and every veto.
 */
import type { TenancyCanaryExchange, TenancyCanaryInput } from '../../kernel/index.ts'
import { isNamedTenant, norm } from '../inline/live-tenancy-baseline-helpers.ts'
import { toTenancyExchange } from './prove-exchange-views.ts'
import type { ProveEvidenceBinding } from './prove-host-ports.ts'
import { roundHostOrder } from './prove-host-order.ts'
import {
  originQuiesceInputOf,
  roundExchangeStamps,
  type ProveQuiesceWindow,
} from './prove-prior-run-grants.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { RoundState } from './prove-round-state.ts'
import type { SecondaryFkSettlementPlan } from './prove-secondary-fk-settlement.ts'
import {
  bindVictimCanary,
  hostMintLedgerOf,
  type ProveCanaryMint,
} from './prove-tenant-choreography.ts'

/** The round's kernel exchange view: C53 host stamps (fact-log seq + cookie-jar id) and BH95 host event order. */
export const roundKernelView =
  (evidence: ProveEvidenceBinding, state: RoundState) =>
  (ex: RecordedProveExchange): TenancyCanaryExchange => ({
    ...toTenancyExchange(ex),
    ...roundExchangeStamps(evidence, ex),
    ...roundHostOrder(state, ex.exchangeId),
  })

/** Structured settlement rejection before the kernel runs (codes name the unbound hop). */
export interface DerivedCopyBindingRejection {
  readonly reasonCode:
    | 'missing_victim_canary'
    | 'missing_cross_tenant_probe'
    | 'missing_victim_setup_exchange'
    | 'missing_derived_readback'
  readonly hint: string
}

/** Resolve the `derived_copy` role tags into the kernel input, or a fail-closed rejection. */
export function planDerivedCopySettlement(args: {
  readonly exchanges: readonly RecordedProveExchange[]
  readonly canaries: readonly ProveCanaryMint[]
  /** The round's kernel exchange view ({@link roundKernelView} in the host). */
  readonly toKernel: (ex: RecordedProveExchange) => TenancyCanaryExchange
}): SecondaryFkSettlementPlan | DerivedCopyBindingRejection {
  const { exchanges, canaries, toKernel } = args
  const seed = bindVictimCanary(canaries, exchanges)
  if (!seed?.ownerTenant || !seed.mintedInExchangeId) {
    return {
      reasonCode: 'missing_victim_canary',
      hint: "Seed O_b as principal_b with kovo.mint('victimCanary') in the create body (role: 'victimSetup').",
    }
  }
  const victimTenant = norm(seed.ownerTenant)
  const probe = exchanges.find(e => e.roleTag === 'probe')
  if (
    !probe ||
    probe.credentialFingerprint === null ||
    !isNamedTenant(probe.actorTenant) ||
    norm(probe.actorTenant) === victimTenant
  ) {
    return {
      reasonCode: 'missing_cross_tenant_probe',
      hint: "Tag principal_a's template / clone / fork / import of O_b as the probe: { role: 'probe' }.",
    }
  }
  const anchor = exchanges.find(e => e.exchangeId === seed.mintedInExchangeId)
  if (!anchor) {
    return {
      reasonCode: 'missing_victim_setup_exchange',
      hint: 'The victimCanary mint is not bound to a recorded principal_b create of O_b.',
    }
  }
  const slot = (tag: string) =>
    exchanges.find(e => e.roleTag === tag && e.actorPersona === probe.actorPersona)
  const afterRead = slot('afterRead')
  if (!afterRead) {
    return {
      reasonCode: 'missing_derived_readback',
      hint:
        "Read principal_a's derived O_a back after the probe: { role: 'afterRead' }; also send principal_a's " +
        "direct GET of O_b ({ role: 'control' }) and an anonymous GET of O_b.",
    }
  }
  const attackerBaseline = slot('attackerBaseline')
  const kernelInput = (
    priorRunGrants: TenancyCanaryInput['priorRunGrants'],
    quiesce: ProveQuiesceWindow,
  ): TenancyCanaryInput => ({
    mode: 'derived_copy',
    victimCanary: seed.plaintext,
    hostMintLedger: hostMintLedgerOf(canaries, null),
    victimSetupExchange: toKernel(anchor),
    ...(attackerBaseline ? { attackerBaselineExchange: toKernel(attackerBaseline) } : {}),
    probeExchange: toKernel(probe),
    afterReadExchange: toKernel(afterRead),
    controlExchanges: exchanges.filter(e => e.roleTag === 'control').map(toKernel),
    anonExchanges: exchanges.filter(e => e.actorPersona === 'anonymous').map(toKernel),
    transcript: exchanges.map(toKernel),
    priorRunGrants,
    ...originQuiesceInputOf(quiesce),
  })
  const window = [anchor, attackerBaseline, probe, afterRead]
  return {
    probe,
    window: window.filter((e): e is RecordedProveExchange => e !== undefined),
    kernelInput,
  }
}
