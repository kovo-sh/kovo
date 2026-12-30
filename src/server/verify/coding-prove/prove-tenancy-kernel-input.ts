/**
 * Anonymous private read input builder (`layer: verify`): the ONE seam that assembles a settled round's bound owner and
 * anonymous probe into the untouched kernel's `TenancyCanaryInput`, and hands every evaluation (confirmed AND rejected)
 * to the run's KIS tap. Pure projection of recorded host facts: no dispatch, no binding decisions (those stay in the
 * settlement choreography). An authenticated round never comes here (`prove-tenancy-standing.ts`, the AuthZ core lane).
 */
import { judgeKernelWithKis, type JudgePort } from './projector/kernel-kis-judge.ts'
import type { TenancyCanaryExchange, TenancyCanaryInput } from '../../kernel/index.ts'
import type { HostTenantProvisioning } from '../../kernel/support/tenancy-grant-provenance.ts'
import {
  buildTenantHierarchyAttestation,
  type TenantHierarchyAttestation,
} from '../../kernel/support/tenant-boundary-relation.ts'
import { roundKernelView } from './prove-derived-copy-plan.ts'
import { priorRunGrantsOf, type ProveHostCore } from './prove-host-core.ts'
import { originQuiesceInputOf } from './prove-prior-run-grants.ts'
import {
  noteRunGrantIsolationCustody,
  runGrantIsolationCustodyOf,
} from './prove-prior-run-custody.ts'
import { evidenceFactLog } from './prove-host-ports.ts'
import type { ProberIdentitiesByPersona } from '../fact-log-prober-identity.ts'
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
import type {
  DeclaredProbeRoute,
  HostTenancySettlementInput,
} from '../../kernel/support/tenancy-types.ts'
import { declaredProbeRouteOf } from '../policy-corroboration/declared-route-words.ts'
import { kisFactOf } from '../replay/kernel-input-snapshot.ts'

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

/** Assemble the round's tenancy kernel input from host-attested facts only (the round transcript as it stands now). */
export function tenancyKernelInputOf(
  core: ProveHostCore,
  state: RoundState,
  facts: TenancyKernelRoundFacts,
): TenancyCanaryInput {
  const { mode, probe, victimTenant: ownerTenant, victimSetup, beforeRead, afterRead } = facts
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
  const hostMintLedger = hostMintLedgerOf(
    grantSeed ? [...canaries, grantSeed] : canaries,
    baseline,
    core.personaMap,
  )
  // C53 host stamps + BH95 host event order. Every arm carries its sealed broker identity (`roundKernelView`): a tenant
  // selector cookie that moved between two owner readbacks never binds.
  const toKernel = roundKernelView(core.evidence, state, (n, d) => core.onCounter?.(n, d))
  // W0-M2b: the window opens at the judged anchor and ends at the judged readback or, when later, the LAST control the
  // verdict reads (`controlExchanges`); the anon pool and the full transcript never widen it.
  const window = [victimSetup, attackerBaseline, beforeRead, probe, afterRead]
  const quiesce = roundQuiesceWindowOf(core, state, window, mode, 'tenancy', controlExchanges)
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
  }
}

/**
 * Seal a settled round's kernel input with the host's own attestations. The transcript holds each exchange once, by id:
 * a judged exchange it lacks follows it, and a slot reads the transcript's own copy. A sibling worker's prior-run grant
 * stays in `priorRunGrants` only.
 */
export function sealAnonymousRead(
  core: ProveHostCore,
  settled: TenancyCanaryInput,
): HostTenancySettlementInput {
  // PGI seam edges E1 / E2 (telemetry) and E5 (the capsule), W1.11-C1: the probe persona's run-wide `pre_run_vault`
  // custody and identity attestation, read off the run fact log once per evaluation BEFORE the verdict, so the kernel input, its KIS capsule and the telemetry carry the exact same host-attested pair.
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
  return {
    ...sealed,
    // The host's fresh-tenant premise, sealed tenant hierarchy, declared probe route and custody pair override any input
    // key (never script- or wire-borne).
    freshTenantAttestation: HOST_TENANTS_UNATTESTED,
    tenantHierarchy: tenantHierarchyOf(core),
    declaredProbeRoute: sealedProbeRouteOf(core, probeExchange),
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
}

/** The probe's declared route off the routes the run holds now (`unattested` when the host has none). */
function sealedProbeRouteOf(core: ProveHostCore, probe: TenancyCanaryExchange): DeclaredProbeRoute {
  const { declaredRoutes } = core
  const sealed: DeclaredProbeRoute =
    declaredRoutes.kind === 'bound'
      ? declaredProbeRouteOf(kisFactOf(probe), declaredRoutes.held())
      : { kind: 'unattested' }
  core.onCounter?.(`coding_prove.tenancy.declared_probe_route.${sealed.kind}`)
  return sealed
}

type AnonymousReadVerdict = ReturnType<JudgePort['kernel']['evaluateAnonymousPrivateRead']>

/**
 * Every anonymous read evaluation, confirmed AND rejected, hands its exact input + verdict to the run's KIS tap, so a
 * confirmed finding's probe exchange always has a replayable capsule. A verdict the caller's `veto` refuses leaves no
 * capsule (it would read as a standing confirmation): it is accounted for by its probe.
 */
export function judgeAnonymousPrivateRead<R>(
  port: JudgePort,
  input: HostTenancySettlementInput,
  veto: (verdict: AnonymousReadVerdict) => R | null,
  /** Sealed in the capsule beside the kernel's input, never part of it (`sealedPersonaIdentitiesOf`). */
  personaIdentities: ProberIdentitiesByPersona,
) {
  port.onCounter?.('coding_prove.projector.pure_settled.tenancy_canary')
  return judgeKernelWithKis(port, {
    family: 'tenancy_canary',
    evaluate: () => port.kernel.evaluateAnonymousPrivateRead(input),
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
                input.runGrantCustody,
                personaIdentities,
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
