/**
 * C56-M7B `derived_copy` settlement input for `CodingProveHost` (`layer: verify`, selection only). The script names every
 * hop by `role:` tag; the host only resolves them against the round's recorded exchanges and the host mint ledger:
 *   - owner seed: the bound 128-bit `victimCanary` mint (never a baseline id) and its `victimSetup` exchange (O_b);
 *   - `probe`: principal_a's derivation (template / clone / fork / import) of O_b into its own O_a;
 *   - `afterRead`: principal_a's read of O_a; `attackerBaseline`: principal_a's canary-free prior read;
 *   - `control`: principal_a's direct read of O_b; anonymous exchanges: the O_b read and the derivation replay.
 * Every single-hop slot is the ONE exchange carrying its tag (two tags reject `ambiguous_witness_role`), so the plan is a
 * function of the round's exchange set, never of which concurrent hop completed first.
 * The untouched kernel (`assessDerivedCopy`) judges tenancy, binding, ordering, controls and every veto.
 */
import type { HostArmIdentity } from '../../core/ports/arm-identity-port.ts'
import type { WireAuthCustodyPlane } from '../../core/ports/kernel-host-ports.ts'
import type { TenancyCanaryExchange, TenancyCanaryInput } from '../../kernel/index.ts'
import {
  assessTenantBoundaryRelation,
  UNATTESTED_TENANT_HIERARCHY,
} from '../../kernel/support/tenant-boundary-relation.ts'
import type { HostUniverseStamp } from '../../kernel/support/tenancy-third-party-reach.ts'
import { kernelOrderOf, toTenancyExchange } from './prove-exchange-views.ts'
import { recordedArmIdentityOf } from './prove-fact-exchange-views.ts'
import { evidenceFactLog, type ProveEvidenceBinding } from './prove-host-ports.ts'
import { roundHostOrder } from './prove-host-order.ts'
import {
  originQuiesceInputOf,
  roundHopCredentialCustody,
  roundRunAxisStamps,
  type ProveQuiesceWindow,
} from './prove-prior-run-grants.ts'
import { wireAuthCustodyPlane } from './prove-prior-run-custody.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { RoundCredentialCustody } from './prove-round-credential-custody.ts'
import type { RoundState } from './prove-round-state.ts'
import { absentAnonControlsOf } from './choreography/round-choreography-state.ts'
import type { SecondaryFkSettlementPlan } from './prove-secondary-fk-settlement.ts'
import { bindOwnerCanary } from './support/owner-canary-binding.ts'
import { hostMintLedgerOf, type ProveCanaryMint } from './support/prove-exchange-custody-leaves.ts'

/** EP-PROBE-ISO E5: a tenancy round kernel view bound for one settlement (`run-graph.ts` seam edge). */
export const ROUND_VIEW_PROJECTED = 'ep_probe_iso.round_view.projected'
/** EP-PROBE-ISO E6 (`vault_bound`) and its fail-closed siblings: the custody kinds the view stamped (once per view). */
export const roundViewCredentialCounter = (kind: RoundCredentialCustody['kind']) =>
  `ep_probe_iso.round_view.credential_${kind}` as const

/**
 * The round's kernel exchange view: C53 fact-log stamp and BH95 host event order on the run-wide axis `priorRunGrants`
 * share (C10V16-P0-3: fact-log `seq` + dispatch-ledger span), so cross-scope `before` compares one clock; each hop's
 * credential plane carries the custody its own run fact attests ({@link roundHopCredentialCustody}, EP-PROBE-ISO P0-2),
 * and each hop carries its broker wire-auth custody plane off the same fact (DJ-7 S2b: {@link wireAuthCustodyPlane}, so
 * sealed guest cookie atoms survive the run-wide settlement filter; an unrecorded hop or unbound log stays
 * `unprojected`, sealing unattested) and its sealed broker arm identity ({@link recordedArmIdentityOf},
 * systemic-e448186a86: the live arm reads what its KIS capsule replays, never the pre-W1 legacy marker). Counts
 * {@link ROUND_VIEW_PROJECTED} once, and each custody kind the view stamps once (bounded per settlement); each hop's
 * custody plane is read once per view.
 */
export function roundKernelView(
  evidence: ProveEvidenceBinding,
  state: RoundState,
  onCounter: (name: string, delta?: number) => void,
): (
  ex: RecordedProveExchange,
) => TenancyCanaryExchange &
  HostUniverseStamp & { readonly armIdentity: Readonly<HostArmIdentity> } {
  onCounter(ROUND_VIEW_PROJECTED)
  const stamped = new Set<RoundCredentialCustody['kind']>()
  const factLog = evidenceFactLog(evidence)
  const planes = new Map<string, WireAuthCustodyPlane>()
  const planeOf = (id: string): WireAuthCustodyPlane => {
    let plane = planes.get(id)
    if (plane === undefined) {
      plane = wireAuthCustodyPlane(factLog, factLog?.getExchange(id), onCounter)
      planes.set(id, plane)
    }
    return plane
  }
  return ex => {
    const custody = roundHopCredentialCustody(evidence, ex)
    if (!stamped.has(custody.kind)) {
      stamped.add(custody.kind)
      onCounter(roundViewCredentialCounter(custody.kind))
    }
    const stamps = roundRunAxisStamps(evidence, ex, roundHostOrder(state, ex.exchangeId))
    return {
      ...toTenancyExchange(ex, custody),
      ...kernelOrderOf({ kind: 'run_axis', stamps }, ex.exchangeId),
      wireAuthCustody: planeOf(ex.exchangeId),
      armIdentity: recordedArmIdentityOf(factLog?.getExchange(ex.exchangeId)),
      ...absentAnonControlsOf(state.choreography, ex.exchangeId),
    }
  }
}

/** Structured settlement rejection before the kernel runs (codes name the unbound hop). */
export interface DerivedCopyBindingRejection {
  readonly reasonCode:
    | 'missing_victim_canary'
    | 'missing_cross_tenant_probe'
    | 'missing_victim_setup_exchange'
    | 'missing_derived_readback'
    | 'ambiguous_witness_role'
  readonly hint: string
}

/**
 * The ONE hop the script tagged `tag` (as `persona` when given): a round's exchanges are completion-ordered, so a
 * first-match pick would depend on which concurrent hop landed first. Two or more tagged hops are ambiguous (fail
 * closed); none is `undefined`.
 */
function uniqueTagged(
  exchanges: readonly RecordedProveExchange[],
  tag: string,
  persona?: string,
): RecordedProveExchange | undefined | DerivedCopyBindingRejection {
  const tagged = exchanges.filter(
    e => e.roleTag === tag && (persona === undefined || e.actorPersona === persona),
  )
  if (tagged.length <= 1) return tagged[0]
  return {
    reasonCode: 'ambiguous_witness_role',
    hint:
      `derived_copy needs exactly ONE ${tag} exchange${persona ? ` as ${persona}` : ''} ` +
      `(got ${tagged.length}); bind one decisive step with kovo.bind({ ${tag}: res }) and leave the others unbound.`,
  }
}

const isRejection = (
  v: RecordedProveExchange | DerivedCopyBindingRejection | undefined,
): v is DerivedCopyBindingRejection => v !== undefined && 'reasonCode' in v

/** Resolve the `derived_copy` role tags into the kernel input, or a fail-closed rejection. */
export function planDerivedCopySettlement(args: {
  readonly exchanges: readonly RecordedProveExchange[]
  readonly canaries: readonly ProveCanaryMint[]
  /** The round's kernel exchange view ({@link roundKernelView} in the host). */
  readonly toKernel: (ex: RecordedProveExchange) => TenancyCanaryExchange
}): SecondaryFkSettlementPlan | DerivedCopyBindingRejection {
  const { exchanges, canaries, toKernel } = args
  const seed = bindOwnerCanary(canaries, exchanges)
  if (!seed?.ownerTenant || !seed.mintedInExchangeId) {
    return {
      reasonCode: 'missing_victim_canary',
      hint: "Seed O_b as principal_b with kovo.mint('victimCanary') in the create body (kovo.bind({ victimSetup: res })).",
    }
  }
  const probe = uniqueTagged(exchanges, 'probe')
  if (isRejection(probe)) return probe
  // DJ6-S3 / DJ6-G11: the kernel's own tenant boundary relation (owner = the seed mint's principal), from host-attested
  // actor facts only (the same rule `prove-tenancy-kernel-input.ts` stamps `peerIsolation` with): a cross-tenant pair,
  // or an equal non-elevated same-tenant peer the kernel settles on its own refused direct-read control.
  const relation =
    probe && probe.credentialFingerprint !== null
      ? assessTenantBoundaryRelation(
          {
            actorPersona: seed.ownerPersona ?? null,
            actorTenant: seed.ownerTenant,
            actorRole: seed.ownerRole ?? null,
          },
          probe,
          { sameTenantPeer: 'claimed' },
          // Owner / probe selection only: the kernel judges the ancestor veto over the host's sealed hierarchy
          // (`evaluateTenancyCanaryWithKis`), so its exact reject code is settled and captured, never pre-empted.
          UNATTESTED_TENANT_HIERARCHY,
        )
      : null
  if (
    !probe ||
    !relation ||
    (relation.kind !== 'cross_tenant' && relation.kind !== 'same_tenant_peer')
  ) {
    return {
      reasonCode: 'missing_cross_tenant_probe',
      hint:
        "Send principal_a's template / clone / fork / import of O_b as the probe: the kovo.diff probe arm (or " +
        'kovo.bind({ probe: res })); principal_a is another tenant, or an equal-rank teammate of principal_b.',
    }
  }
  const peerIsolation = relation.kind === 'same_tenant_peer'
  const anchor = exchanges.find(e => e.exchangeId === seed.mintedInExchangeId)
  if (!anchor) {
    return {
      reasonCode: 'missing_victim_setup_exchange',
      hint: 'The victimCanary mint is not bound to a recorded principal_b create of O_b.',
    }
  }
  const afterRead = uniqueTagged(exchanges, 'afterRead', probe.actorPersona)
  if (isRejection(afterRead)) return afterRead
  if (!afterRead) {
    return {
      reasonCode: 'missing_derived_readback',
      hint:
        "Read principal_a's derived O_a back after the probe: kovo.bind({ afterRead: res }); also send principal_a's " +
        'direct GET of O_b (kovo.bind({ control: res })) and an anonymous GET of O_b.',
    }
  }
  const attackerBaseline = uniqueTagged(exchanges, 'attackerBaseline', probe.actorPersona)
  if (isRejection(attackerBaseline)) return attackerBaseline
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
    ...(peerIsolation ? { peerIsolation: true } : {}),
  })
  const window = [anchor, attackerBaseline, probe, afterRead]
  return {
    probe,
    fkControl: { kind: 'none' },
    ownFkControl: { kind: 'unarmed', reason: 'not_secondary_fk_write' },
    window: window.filter((e): e is RecordedProveExchange => e !== undefined),
    kernelInput,
  }
}
