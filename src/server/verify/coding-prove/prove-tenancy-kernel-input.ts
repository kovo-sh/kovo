/**
 * Tenancy kernel input builder (`layer: verify`, a `prove-host-settlement.ts` sibling): the ONE seam that assembles a
 * settled tenancy round's bound owner / probe / readback facts into the untouched kernel's `TenancyCanaryInput`, and
 * hands every evaluation (confirmed AND rejected) to the run's KIS tap. Pure projection of recorded host facts: no
 * dispatch, no binding decisions (those stay in the settlement choreography).
 */
import {
  judgeKernelWithKis,
  type JudgedKernel,
  type JudgePort,
} from './projector/kernel-kis-judge.ts'
import type {
  HostCanaryMintRecord,
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../../kernel/index.ts'
import type { HostTenancySettlementInput } from '../../kernel/oracles/tenancy-canary.ts'
import type { HostTenantProvisioning } from '../../kernel/support/tenancy-grant-provenance.ts'
import {
  assessTenantBoundaryRelation,
  buildTenantHierarchyAttestation,
  UNATTESTED_TENANT_HIERARCHY,
  type TenantHierarchyAttestation,
} from '../../kernel/support/tenant-boundary-relation.ts'
import {
  bracketSpanClaims,
  containmentChainClaims,
  sealHostBindingLedger,
  type BindingLedgerRound,
  type BindingObservationClaim,
  type SealedHostBindingLedger,
} from './prove-binding-ledger.ts'
import { dbCreateSpanClaims } from './prove-db-create-bracket.ts'
import { carriedPlantedRowOf, custodyRowOf, plantedRowSlotOf } from './prove-db-plant-binding.ts'
import { roundKernelView } from './prove-derived-copy-plan.ts'
import { priorRunGrantsOf, type ProveHostCore } from './prove-host-core.ts'
import { originQuiesceInputOf } from './prove-prior-run-grants.ts'
import {
  noteRunGrantIsolationCustody,
  runGrantIsolationCustodyOf,
} from './prove-prior-run-custody.ts'
import { evidenceFactLog } from './prove-host-ports.ts'
import { roundQuiesceWindowOf } from './prove-quiet-window.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'
import { sealRoundEnvelope } from './prove-round-envelope.ts'
import type { RoundState } from './prove-round-state.ts'
import { tenancyControlExchanges } from './prove-tenancy-control-pool.ts'
import {
  hostMintLedgerOf,
  type ProveCanaryMint,
  type OwnerBaselineBinding,
} from './support/prove-exchange-custody-leaves.ts'

/** The settlement's bound round facts (every member required: an absent fact is an explicit `undefined` / `null`). */
export interface TenancyKernelRoundFacts {
  readonly mode: TenancyCanaryInput['mode']
  readonly probe: RecordedRoundExchange
  readonly victimCanary: string
  /** The bound seed / adopt mint, else the bound grant seed (exclusive with `baseline`). */
  readonly victimMint: ProveCanaryMint | undefined
  readonly victimTenant: string | null
  readonly victimSetup: RecordedRoundExchange | undefined
  /** The no-mint baseline id binding (exclusive with `victimMint`). */
  readonly baseline: OwnerBaselineBinding<RecordedRoundExchange> | null
  readonly grantSeed: ProveCanaryMint | null
  readonly mutationMint: ProveCanaryMint | undefined
  readonly beforeRead: RecordedRoundExchange | undefined
  readonly afterRead: RecordedRoundExchange | undefined
}

/** A live settlement's kernel input: the round's sealed host binding ledger always rides on it (OB-W1D). */
type LedgeredTenancyInput = TenancyCanaryInput & {
  readonly bindingLedger: SealedHostBindingLedger
}

/** Live counter: hops with a sealed byte body in a round whose ledger claims scan request bodies for a value. */
export const LEDGER_WIRE_BODY_SCANNED = 'coding_prove.binding_ledger.wire_body_scanned'

/** The settlement's bound owner hops a round's binding claims are taken over (the ledger re-checks each one). */
export interface TenancyBindingHops {
  readonly victimCanary: string
  /** The settlement's bound probe (DB-BINDING S2: the owner-create span the ledger claims is the one sealed for it). */
  readonly probe: { readonly exchangeId: string }
  readonly victimSetup: RecordedRoundExchange | undefined
  readonly beforeRead: RecordedRoundExchange | undefined
  readonly afterRead: RecordedRoundExchange | undefined
}

/**
 * OB-W1C live capture: seal the host binding ledger over the sealed round (exchanges, host order stamps) and personas.
 * Claims name settlement-bound hops (owner create, owner readbacks, the planted owner marker's custody), OB R4, the
 * owner create's container chain (`id_lineage` + `containment_edge`, `containmentChainClaims`) and, OB R6, its list
 * creation bracket (`bracket_span`, `bracketSpanClaims`) and, DB-BINDING S2, its sealed DB span (`db_create_span`,
 * `dbCreateSpanClaims`); every one is re-checked against host custody and an
 * unprovable claim is kept as a typed refusal, never dropped.
 */
export function tenancyBindingLedgerOf(
  core: ProveHostCore,
  state: RoundState,
  round: BindingLedgerRound,
  hops: TenancyBindingHops,
): SealedHostBindingLedger {
  const { victimCanary, probe, victimSetup, beforeRead, afterRead } = hops
  const personas = [...core.personaMap.values()]
  const claims: BindingObservationClaim[] = []
  if (victimSetup) {
    const create = victimSetup.exchangeId
    claims.push({ kind: 'owner_create', create })
    for (const r of [beforeRead, afterRead])
      if (r) claims.push({ kind: 'owner_readback', create, readback: r.exchangeId })
    // OB R4: the owner create's container chain (read by the kernel's `containment_edge` leg).
    claims.push(...containmentChainClaims(round.exchanges, victimSetup))
    // OB R6: the owner create's list creation bracket (the graph's `list_bracket_created` origin).
    claims.push(...bracketSpanClaims(round.exchanges, victimSetup, victimCanary))
    // DB-BINDING S2: the host's DB span sealed for the bound probe (after its `owner_create`, which it cites).
    claims.push(...dbCreateSpanClaims(core, state, probe))
  }
  const plantedReadback = victimSetup ?? beforeRead
  const planted = personas.some(p => (p.seedRows ?? []).some(r => r.plaintext === victimCanary))
  if (planted && victimCanary !== '' && plantedReadback)
    claims.push({
      kind: 'planted_row_custody',
      plaintext: victimCanary,
      readback: plantedReadback.exchangeId,
    })
  const sealedBodies = round.exchanges.filter(e => e.wireRequestBody !== undefined).length
  if (
    sealedBodies > 0 &&
    claims.some(c => c.kind === 'id_lineage' || c.kind === 'planted_row_custody')
  )
    core.onCounter?.(LEDGER_WIRE_BODY_SCANNED, sealedBodies)
  return sealHostBindingLedger({ kind: 'live', source: { round, personas }, claims })
}

/** Assemble the round's tenancy kernel input from host-attested facts only (the round transcript as it stands now). */
export function tenancyKernelInputOf(
  core: ProveHostCore,
  state: RoundState,
  facts: TenancyKernelRoundFacts,
): LedgeredTenancyInput {
  const {
    mode,
    probe,
    victimMint: ownerMint,
    victimTenant: ownerTenant,
    victimSetup,
    beforeRead,
    afterRead,
  } = facts
  const { mutationMint, grantSeed, baseline } = facts
  // One synchronous reading of the round for the whole input (nothing below awaits).
  const round = sealRoundEnvelope(core, state)
  const { exchanges, canaries } = round
  const attackerBaseline = exchanges.find(e => e.roleTag === 'attackerBaseline')
  const anonExchanges = exchanges.filter(e => e.actorPersona === 'anonymous')
  const controlExchanges = tenancyControlExchanges(exchanges, {
    probeTenant: probe.actorTenant,
    victimTenant: ownerTenant,
    victimSetupExchangeId: victimSetup?.exchangeId,
  })
  // Every grant-attested persona seed rides along as `grant_seed` (live-seam parity): never a server-issued handle.
  const hostMintLedger: HostCanaryMintRecord[] = [
    ...hostMintLedgerOf(grantSeed ? [...canaries, grantSeed] : canaries, baseline).map(m =>
      withPlantedRowCarrier(m, exchanges),
    ),
    ...[...core.personaMap.values()].flatMap(p =>
      p.authenticated && p.tenant
        ? (p.seedMarkers ?? []).map(canary => {
            // Its custody row too: the kernel's pk fallback refuses a pk any other marker's row also claims.
            const plantedRow = custodyRowOf(plantedRowSlotOf([p], canary))
            return {
              canary,
              ownerPersona: p.id,
              ownerTenant: p.tenant!,
              purpose: 'grant_seed' as const,
              ...(plantedRow ? { plantedRow } : {}),
            }
          })
        : [],
    ),
  ]
  // Equal-rank same-tenant peer claim (horizontal object isolation), from host-attested facts only: a 128-bit seed
  // mint and the kernel's own tenant boundary relation over the anchor / probe actors (DJ6-S3: one relation module).
  // The anchor exchange the kernel judges the claim against (read: setup; else before).
  const kernelAnchor = mode === 'read' ? victimSetup : beforeRead
  const peerIsolation =
    ownerMint !== undefined &&
    kernelAnchor !== undefined &&
    // A same-tenant claim only: the tenant hierarchy never reads a same-tenant pair.
    assessTenantBoundaryRelation(
      kernelAnchor,
      probe,
      { sameTenantPeer: 'claimed' },
      UNATTESTED_TENANT_HIERARCHY,
    ).kind === 'same_tenant_peer'
  if (peerIsolation) core.onCounter?.('coding_prove.tenancy.peer_isolation_claimed')
  // C53 host stamps + BH95 host event order. Every arm carries its sealed broker identity (`roundKernelView`): a tenant
  // selector cookie that moved between two owner readbacks never binds, and a harmless jar drift is recovered by the
  // host's replay (`prove-jar-snapshot-replay.ts`).
  const toKernel = roundKernelView(core.evidence, state, (n, d) => core.onCounter?.(n, d))
  // W0-M2b: the window opens at the judged anchor and ends at the judged readback or, when later, the LAST control the
  // verdict reads (`controlExchanges`); the anon pool and the full transcript never widen it.
  const window = [victimSetup, attackerBaseline, beforeRead, probe, afterRead]
  const quiesce = roundQuiesceWindowOf(core, state, window, mode, 'tenancy', controlExchanges)
  const bindingLedger = tenancyBindingLedgerOf(core, state, round, {
    ...facts,
    victimSetup,
    beforeRead,
    afterRead,
  })
  return {
    mode,
    victimCanary: facts.victimCanary,
    ...(mutationMint ? { mutationCanary: mutationMint.plaintext } : {}),
    hostMintLedger,
    ...(victimSetup ? { victimSetupExchange: toKernel(victimSetup) } : {}),
    ...(attackerBaseline ? { attackerBaselineExchange: toKernel(attackerBaseline) } : {}),
    ...(beforeRead ? { beforeReadExchange: toKernel(beforeRead) } : {}),
    probeExchange: toKernel(probe),
    ...(afterRead ? { afterReadExchange: toKernel(afterRead) } : {}),
    controlExchanges: controlExchanges.map(toKernel),
    anonExchanges: anonExchanges.map(toKernel),
    transcript: exchanges.map(toKernel),
    ...priorRunGrantsOf(core, exchanges),
    ...originQuiesceInputOf(quiesce),
    ...(peerIsolation ? { peerIsolation: true } : {}),
    bindingLedger,
  }
}

/**
 * DJ-WIRE-ANCHOR F3: a read `victim_seed` record's custody planted row (only a sealed `owned` `DbPlant` custody slot ever
 * stamps one) with the wire address carrier its pk rides on the record's own mint exchange ({@link carriedPlantedRowOf}),
 * so the kernel's `plantedRowSlot` reads it as `custody`; a row no unique carrier rides keeps its bare `{ table, pk }`
 * (the kernel never binds it). Every other record is returned unchanged.
 */
function withPlantedRowCarrier(
  m: HostCanaryMintRecord,
  exchanges: readonly RecordedRoundExchange[],
): HostCanaryMintRecord {
  const mint =
    m.purpose === 'victim_seed' && m.plantedRow
      ? exchanges.find(e => e.exchangeId === m.mintedInExchangeId)
      : undefined
  const row = mint && m.plantedRow ? carriedPlantedRowOf(m.plantedRow, mint) : null
  return row ? { ...m, plantedRow: row } : m
}

/** A tenancy kernel evaluation whose whole input is sealed ({@link judgeTenancyCanary} reads nothing else). */
export interface SealedTenancyCanary {
  readonly input: HostTenancySettlementInput
  readonly bindingLedger: SealedHostBindingLedger
}

/**
 * Seal a settled round's kernel input with the host's own attestations. The transcript holds each exchange once, by id:
 * a judged exchange it lacks follows it, and a slot reads the transcript's own copy. A sibling worker's prior-run grant
 * stays in `priorRunGrants` only.
 */
export function sealTenancyCanary(
  core: ProveHostCore,
  settled: LedgeredTenancyInput,
): SealedTenancyCanary {
  // PGI seam edges E1 / E2 (telemetry) and E5 (the capsule), W1.11-C1: the probe persona's run-wide `pre_run_vault`
  // custody and identity attestation, read off the run fact log once per evaluation BEFORE the verdict (secondary-FK
  // plans included), so the kernel input, its KIS capsule and the telemetry carry the exact same host-attested pair.
  const persona = settled.probeExchange.actorPersona ?? ''
  const runGrantCustody = runGrantIsolationCustodyOf(evidenceFactLog(core.evidence), persona)
  noteRunGrantIsolationCustody(runGrantCustody, (n, d) => core.onCounter?.(n, d))
  const {
    victimSetupExchange,
    attackerBaselineExchange,
    beforeReadExchange,
    probeExchange,
    afterReadExchange,
    controlExchanges = [],
    anonExchanges = [],
    priorRunGrants = [],
    transcript = [],
    victimCanary,
    mutationCanary,
    ...sealed
  } = settled
  const byId = new Map<string, TenancyCanaryExchange>()
  for (const e of [
    ...transcript,
    victimSetupExchange,
    attackerBaselineExchange,
    beforeReadExchange,
    probeExchange,
    afterReadExchange,
    ...controlExchanges,
    ...anonExchanges,
    ...priorRunGrants,
  ])
    if (e && !byId.has(e.exchangeId)) byId.set(e.exchangeId, e)
  const held = (e: TenancyCanaryExchange): TenancyCanaryExchange => byId.get(e.exchangeId) ?? e
  const priorRunIds = new Set(priorRunGrants.map(e => e.exchangeId))
  const input: HostTenancySettlementInput = {
    ...sealed,
    // The host's fresh-tenant premise, sealed tenant hierarchy and custody pair override any input key (never script-
    // or wire-borne).
    freshTenantAttestation: HOST_TENANTS_UNATTESTED,
    tenantHierarchy: tenantHierarchyOf(core),
    runGrantCustody,
    victimCanary,
    ...(mutationCanary ? { mutationCanary } : {}),
    ...(victimSetupExchange ? { victimSetupExchange: held(victimSetupExchange) } : {}),
    ...(attackerBaselineExchange
      ? { attackerBaselineExchange: held(attackerBaselineExchange) }
      : {}),
    ...(beforeReadExchange ? { beforeReadExchange: held(beforeReadExchange) } : {}),
    probeExchange: held(probeExchange),
    ...(afterReadExchange ? { afterReadExchange: held(afterReadExchange) } : {}),
    controlExchanges: controlExchanges.map(held),
    anonExchanges: anonExchanges.map(held),
    transcript: [...byId.values()].filter(e => !priorRunIds.has(e.exchangeId)),
    priorRunGrants: priorRunGrants.map(held),
  }
  return { input, bindingLedger: settled.bindingLedger }
}

type HostTenancyVerdict = ReturnType<JudgePort['kernel']['evaluateTenancyCanary']>

/**
 * Every host tenancy kernel evaluation, confirmed AND rejected, hands its exact input + verdict to the run's KIS tap
 * (the same contract as the RBAC settlement), so a confirmed finding's probe exchange always has a replayable capsule;
 * the input's own sealed binding ledger rides into the capsule beside it. A verdict the caller's `veto` refuses leaves no
 * capsule (it would read as a standing confirmation): it is accounted for by its probe.
 */
export function judgeTenancyCanary<R>(
  port: JudgePort,
  sealed: SealedTenancyCanary,
  veto: (verdict: HostTenancyVerdict) => R | null,
): JudgedKernel<HostTenancyVerdict, R> {
  const { input, bindingLedger } = sealed
  port.onCounter?.('coding_prove.projector.pure_settled.tenancy_canary')
  return judgeKernelWithKis(port, {
    family: 'tenancy_canary',
    evaluate: () => port.kernel.evaluateTenancyCanary(input),
    veto,
    capture: ({ kind, verdict }) =>
      kind === 'vetoed'
        ? { kind: 'direct', probeIds: [input.probeExchange.exchangeId] }
        : {
            kind: 'codec',
            seal: snapshots =>
              snapshots.onTenancyCanaryEvaluated(
                input,
                verdict,
                bindingLedger,
                input.runGrantCustody,
              ),
          },
  })
}

/**
 * DJ-GFT S3: the run's host-sealed tenant hierarchy, from the vault-attested `parentTenant` of every configured persona
 * (operator config only, never the wire or the script); the kernel's `prober_tenant_ancestor` veto reads it.
 */
export function tenantHierarchyOf(core: ProveHostCore): TenantHierarchyAttestation {
  const personas = [...core.personaMap.values()]
  return buildTenantHierarchyAttestation(
    personas.flatMap(p =>
      p.authenticated && p.tenant ? [{ tenant: p.tenant, parentTenant: p.parentTenant }] : [],
    ),
  )
}

/**
 * H2 premise of every live tenancy settlement (pmr-9eb8b008b849): no host fact records that tenants were freshly
 * provisioned with no pre-run cross-tenant link, so a pre-run link always vetoes (fail closed). An operator env
 * assertion is not wire evidence; a future producer must derive the seal from recorded provisioning facts
 * (`C10V14-P0-2-LAB-SEED-FRESH-TENANT`).
 */
const HOST_TENANTS_UNATTESTED: HostTenantProvisioning = Object.freeze({ kind: 'unattested' })
