/**
 * Prove-host round settlement (`layer: verify`): routes a finished round's recorded exchanges to the
 * untouched confirmation kernel (tenancy, intra-tenant RBAC, secondary FK, compute-expr, query-differential,
 * protocol-state, timing-dose, browser-exec, causal sensitive-disclosure, terminal / OOB fallback). The script's own return value is never consulted.
 */
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import type { HostCanaryMintRecord, TenancyCanaryInput } from '../../kernel/index.ts'
import type { QueryDiffVulnClass } from '../../kernel/oracles/query-differential.ts'
import { assessPeerTier } from '../../kernel/oracles/tenancy-peer-unauth.ts'
import { isValidBaselineObjectId } from '../../kernel/oracles/tenancy-secondary-fk.ts'
import { isAnonExchange, normStr } from '../../kernel/support/tenant-identity.ts'
import type { HostTenancySettlementInput } from '../../kernel/oracles/tenancy-canary.ts'
import type { HostTenantProvisioning } from '../../kernel/support/tenancy-grant-provenance.ts'
import { adoptedBaselineIneligibleHint } from '../inline/live-tenancy-baseline-helpers.ts'
import {
  dispatchNonAuthzCustody,
  type NonAuthzCustodyOutcome,
} from '../inline/non-authz-dispatch.ts'
import {
  rbacAutoMatrixAdoption,
  settleAuthzRound,
  settleWithAutoMatrix,
} from './prove-authz-settlement-dispatch.ts'
import {
  settleHandleSquat,
  type HandleSquatSettlementDeps,
} from './prove-handle-squat-settlement.ts'
import { settleHostBrowserExecRound } from './prove-browser-exec-settlement.ts'
import { settleFieldScopeRls } from './prove-field-scope-settlement.ts'
import { runWideGrantPrincipalOf, tenancyRejectFactsOf } from './prove-tenancy-reject-facts.ts'
import { withRejectFacts } from './prove-reject-facts-types.ts'
import { privateReadCustodyGapOf } from './prove-custody-gap-facts.ts'
import { baselineReadbackRejectFactsOf } from './prove-readback-shape-diff.ts'
import { ensureAuthBypassCausalArms } from './prove-auth-bypass-arms.ts'
import { evidenceFactLog, internalSentinelOf } from './prove-host-ports.ts'
import {
  kernelClassUnresolved,
  replayExchange,
  settleComputeExpr,
} from './prove-compute-expr-settlement.ts'
import {
  settleAuthStateMachine,
  settleEgressExfil,
  settleHeaderContract,
  settleSignedUrlUploadPolicy,
} from './prove-nonauthz-extra-settlement.ts'
import { settleFileBoundary } from './prove-file-boundary-settlement.ts'
import { settleAuthenticationRoute } from './prove-anti-abuse-settlement.ts'
import { settleProtocolState } from './prove-protocol-state-settlement.ts'
import {
  settlesTemporalSameSurface,
  settleTemporalSameSurface,
} from './prove-temporal-revocation-settlement.ts'
import { planSecondaryFkSettlement } from './prove-secondary-fk-settlement.ts'
import { secondaryFkBindingsOf } from './prove-explicit-bindings.ts'
import { planDerivedCopySettlement, roundKernelView } from './prove-derived-copy-plan.ts'
import { settleTimingDose } from './prove-timing-dose-settlement.ts'
import { settleBlindExecSentinel } from './prove-blind-exec-settlement.ts'
import {
  adoptedVictimBinding,
  adoptGetFallbackBinding,
  bindMutationCanary,
  bindVictimCanary,
  formattedVictimBinding,
  hostMintLedgerOf,
  missingProbeTagHint,
  missingVictimCanaryDiagnostic,
  selectOwnerReadbacks,
  selectSettlementProbe,
  type SettlementProbeSelection,
  strayMutationCanaryNote,
  taintedCanaryReuseNote,
  TENANCY_ANCHOR_DIAG_COUNTERS,
  tenancyAnchorFactsNote,
} from './prove-tenant-choreography.ts'
import { victimObjectBindingNote } from './prove-object-binding-facts.ts'
import { tenancyControlExchanges } from './prove-tenancy-control-pool.ts'
import {
  countGrantSeedOrigin,
  GRANT_SEED_BOUND_COUNTER,
  GRANT_SEED_TIER_REFUSED_COUNTER,
  grantSeedTierRefusalHint,
  grantSeedVictimMint,
  type GrantSeedBinding,
  unadoptableSeedFactLine,
} from './prove-grant-seed-binding.ts'
import {
  BASELINE_CUSTODY_VETO_COUNTER,
  baselineCustodyVeto,
} from './prove-read-sighted-baseline.ts'
import { custodyRowOf, plantedRowSlotOf } from './prove-db-plant-binding.ts'
import { armSmallIntFkControl } from './prove-secondary-fk-int-control.ts'
import { ambiguousProbeTagRejection } from './prove-probe-tag.ts'
import {
  withTenantPersonaHint,
  type RecordedProveExchange as RecordedRoundExchange,
} from './prove-rejection-diagnostics.ts'
import {
  machineCode,
  rejectedSettlement,
  relayCustodyOutcome,
  settleTerminalOracle,
  withObligationUnsat,
} from './prove-terminal-evidence.ts'
import {
  attestRoundOobCustody,
  isOobReceiptClass,
  mintRoundOobCanary,
  NO_OOB_ATTESTATION,
  OOB_MINT_USAGE,
} from './prove-oob-custody.ts'
import { attestOobRoundWithHostArms, type OobHostArmPort } from './prove-oob-escalation.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'
import {
  oracleModeContractsOf,
  settledKernelClass,
  settlementOracleName,
} from './prove-oracle-routing.ts'
import { dispatchArmedSettlement, type ArmedSettlementTable } from './auto-armer/engine.ts'
import { resolveAutoArmerPlan } from './auto-armer/plan.ts'
import { resolveQueryDifferentialArms } from './prove-query-diff-arms.ts'
import { replayBooleanPairBaseline } from './prove-control-replay.ts'
import { toOutcomeOracleExchange } from './prove-exchange-views.ts'
import {
  kernelVulnClassOf,
  nonAuthzKernelTap,
  priorRunGrantsOf,
  type ProveHostCore,
} from './prove-host-core.ts'
import {
  inferPathTemplate,
  tenancyVerdictResult,
  type RoundExecutionResult,
  type RoundState,
} from './prove-round-state.ts'
import { dispatchExchange, ensureAnonControl } from './prove-host-dispatch.ts'
import { completeTenancyCausalArms } from './prove-causal-arm-broker.ts'
import { settleCanarylessCausalWrite } from './prove-canaryless-write-settlement.ts'
import {
  armCausalTenancyDelta,
  evaluateCausalProofWithKis,
  type CausalDeltaClaim,
} from './prove-causal-authz-settlement.ts'
import type { FreshReanchorPolicy } from './prove-fresh-object-reanchor.ts'
import { autoArmTenancyRejection, tenancyAutoArmPorts } from './auto-armer/families/tenancy.ts'
import { originQuiesceInputOf, roundHopCredentialCustody } from './prove-prior-run-grants.ts'
import { roundHostOrder } from './prove-host-order.ts'
import { settleSensitiveDisclosureRound } from './prove-sensitive-disclosure-route.ts'
import { replayFreshSecondPair, untriedBooleanStyleReplays } from './prove-query-diff-replays.ts'
import { isHttp2xx } from './prove-request-targets.ts'
import { roundQuiesceWindowOf } from './prove-quiet-window.ts'
import { settleAggregateCountRound } from './prove-aggregate-count-route.ts'
import { AGGREGATE_COUNT_ORACLE_ID } from '../../kernel/oracles/tenancy-count-delta-witness.ts'
import { effectiveRoundSignal } from './prove-round-lifecycle.ts'
import { settlementPhaseRemainingMs } from './prove-settlement-clock.ts'
import { roundFirstSightOf, settlementAdoptedBindings } from './prove-auto-infer.ts'

/** The kernel class domain of the query-differential settlement (exhaustive over the kernel type). */
const QUERY_DIFF_CLASSES = {
  sqli_boolean: true,
  sqli_error: true,
  nosqli: true,
} as const satisfies Record<QueryDiffVulnClass, true>

export async function settleRound(
  core: ProveHostCore,
  state: RoundState,
  called: ProofScriptInput,
  usedPlaintexts: Set<string>,
): Promise<RoundExecutionResult> {
  if (state.bindings.explicit) core.onCounter?.('coding_prove.explicit_bindings.settled')
  const input = { ...called, oracle: settlementOracleName(called.oracle) }
  const onCounter = (name: string, delta?: number) => core.onCounter?.(name, delta)
  const plan = resolveAutoArmerPlan(input, onCounter)
  // Settle strictly through the untouched confirmation kernel (script return value is ignored), one arm per resolved
  // canonical route (the generated auto-armer registry; no canonical-name branch here).
  const terminal = (): Settled =>
    // The same-surface revocation mode settles through kernel `evaluateUniversalImpact`; every other v8 mode is terminal.
    settlesTemporalSameSurface(input)
      ? settleTemporalSameSurface(core, state, input)
      : settleTerminalFallback(core, state, input)
  const withTenantHint = (r: RoundExecutionResult) =>
    withTenantPersonaHint(r, state.exchanges, core.personaMap.values())
  const settlementArms: ArmedSettlementTable<Settled> = {
    tenancy: async p => {
      // PGT2-K4: a scalar count's causal step linearity (never a canary echo) settles on its own kernel witness.
      if (p.route.canonical === AGGREGATE_COUNT_ORACLE_ID)
        return settleAggregateCountRound(core, state, input)
      const settled = withTenantHint(
        await settleTenancy(core, state, input, { kind: 'enabled', usedPlaintexts }),
      )
      // Only a read round sweeps: a write / delete round's verdict is its own (no read fact before its replay).
      if ((input.mode ?? 'read') !== 'read') return settled
      const read = autoMatrixRead(core, input, usedPlaintexts)
      return settleWithAutoMatrix(core, state, settled, 'adopt_same_endpoint_read', read)
    },
    tenancy_handle_squat: async () =>
      withTenantHint(await settleHandleSquatRound(core, state, input)),
    intra_tenant_rbac: async () => {
      const settled = await settleAuthzRound(core, state, input)
      const adoption = rbacAutoMatrixAdoption(state)
      const read = autoMatrixRead(core, input, usedPlaintexts)
      return settleWithAutoMatrix(core, state, settled, adoption, read)
    },
    compute_expr: () => settleComputeExpr(core, state, input, usedPlaintexts),
    query_differential: () => settleQueryDifferential(core, state, input, usedPlaintexts),
    file_boundary: () => settleFileBoundary(core, state, input),
    auth_state_machine: async () =>
      settleAuthStateMachine(core, state, input) ?? settleTerminalFallback(core, state, input),
    header_contract: () => settleHeaderContract(core, state, input),
    missing_authentication: p =>
      settleAuthenticationRoute(core, state, input, p.route.canonical, (src, swaps) =>
        replayExchange(core, state, src, swaps),
      ),
    signed_url_upload_policy: () => settleSignedUrlUploadPolicy(core, state, input),
    egress_exfil: () => settleEgressExfil(core, state, input),
    protocol_state: () => settleProtocolState(core, state, input),
    timing_dose: () =>
      settleTimingDose(
        state,
        input,
        (src, swaps) => replayExchange(core, state, src, swaps),
        settlementPhaseRemainingMs(effectiveRoundSignal(state.signal)),
      ),
    blind_exec_sentinel: () => settleBlindExecSentinel(core, state, input),
    field_scope_rls: () => settleFieldScopeRls(core, state, input),
    // The causal authorized-read disclosure route shares the field-level authz settlement kind (PGT-E5).
    sensitive_disclosure: () => settleSensitiveDisclosureRound(core, state, input),
    // Attested browser execution only: an `xss_*` oracle never falls through to a weaker single-hop settlement.
    browser_exec: () => settleHostBrowserExecRound(core, state, input),
    terminal,
    unrouted: terminal,
  }
  return dispatchArmedSettlement(plan, settlementArms, onCounter)
}

/** One arm's settlement (some kernels settle synchronously). */
type Settled = RoundExecutionResult | Promise<RoundExecutionResult>

/** The auto-matrix representative settlement: the tenancy READ kernel path on its isolated cell transcript. */
const autoMatrixRead =
  (core: ProveHostCore, input: ProofScriptInput, usedPlaintexts: Set<string>) =>
  (sub: RoundState): Promise<RoundExecutionResult> =>
    settleTenancy(
      core,
      sub,
      { oracle: 'tenancy_canary', mode: 'read', script: input.script },
      { kind: 'enabled', usedPlaintexts },
    )

async function settleTenancy(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
  reanchor: FreshReanchorPolicy,
): Promise<RoundExecutionResult> {
  const pathTemplate = inferPathTemplate(input, state.exchanges)
  const mode = (input.mode ?? 'read') as TenancyCanaryInput['mode']
  if (mode === 'secondary_fk_write' || mode === 'derived_copy')
    return settleSecondaryFk(core, state, pathTemplate, mode)
  const seedMint = bindVictimCanary(state.canaries, state.exchanges)
  // Read: explicit adopted bindings win; with none, the host's unambiguous firstSight binding fills the same slot.
  const adopted =
    mode === 'read'
      ? settlementAdoptedBindings(state.bindings.adopted, roundFirstSightOf(core, state))
      : state.bindings.adopted
  // Read: an owner-GET `adoptRecordedValue` binds the baseline id when the seed mint's create returned no bindable id.
  const adoptGet =
    seedMint && mode === 'read' ? adoptGetFallbackBinding(state.exchanges, adopted, seedMint) : null
  // Counted only when the fed inference supplies the baseline (a bound seed mint otherwise keeps it).
  if (adopted !== state.bindings.adopted && (!seedMint || adoptGet !== null))
    core.onCounter?.('coding_prove.tenancy.first_sight_bound')
  if (adoptGet) core.onCounter?.('coding_prove.tenancy.adopt_get_fallback')
  const seedOrAdoptMint = adoptGet ? undefined : seedMint
  // No seed mint (read only): an explicit baseline id — a adopted value, else a formatted mint. Never a guess.
  const baseline =
    adoptGet ??
    (seedOrAdoptMint || mode !== 'read'
      ? null
      : (adoptedVictimBinding(state.exchanges, adopted) ??
        formattedVictimBinding(state.canaries, state.exchanges)))
  // Read, delete, or a write whose probe carries a minted mutation canary, nothing bound: an operator-seeded object via its
  // grant seed marker (anchored on the owner's readback; the write / delete kernel's `beforeRead` anchor).
  const grantSeedMode = mode !== 'write' || state.canaries.some(c => c.kind === 'mutationCanary')
  const grantSeedBinding: GrantSeedBinding =
    seedOrAdoptMint || baseline || !grantSeedMode
      ? { kind: 'none' }
      : grantSeedVictimMint(
          core.personaMap.values(),
          state.exchanges,
          evidenceFactLog(core.evidence)?.orderedExchanges() ?? [],
        )
  // C106: a marker without `DbPlant` custody is an `unattested_read_seed`, blocked (never a trusted owner seed).
  countGrantSeedOrigin(grantSeedBinding, core.onCounter)
  // A same-tenant owner readback only the probe's tier refuses: name the tier, never a missing victim canary.
  if (grantSeedBinding.kind === 'tier_refused') {
    core.onCounter?.(GRANT_SEED_TIER_REFUSED_COUNTER)
    const hint = grantSeedTierRefusalHint(grantSeedBinding)
    return rejectedSettlement(pathTemplate, 'same_tenant_not_cross_tenant', hint)
  }
  const grantSeed = grantSeedBinding.kind === 'bound' ? grantSeedBinding.mint : null
  if (grantSeed) core.onCounter?.(GRANT_SEED_BOUND_COUNTER)
  // No bound seed + a baseline id the kernel never accepts (e.g. a bare digit id): settle host-side, never a certain
  // `baseline_id_invalid`. An unbound seed mint names its binding gap (the PRG readback recipe); an adopt-only
  // baseline settles inconclusive naming the refusing rule, masked shape and anchor step.
  if (!seedMint && baseline && !isValidBaselineObjectId(baseline.canary)) {
    if (state.canaries.some(c => c.kind === 'victimCanary' && !c.format)) {
      const missing = missingVictimCanaryDiagnostic(state.canaries, state.exchanges, mode)
      return rejectedSettlement(pathTemplate, missing.reasonCode, missing.hint)
    }
    const step = `#${state.exchanges.indexOf(baseline.anchor) + 1} ${baseline.ownerPersona}`
    return rejectedSettlement(
      pathTemplate,
      'missing_victim_canary',
      adoptedBaselineIneligibleHint(baseline.canary, step),
    )
  }
  const victimMint = seedOrAdoptMint ?? grantSeed ?? undefined
  const victimTenant = (victimMint ? victimMint.ownerTenant : baseline?.ownerTenant) ?? null
  // Owner tenants a probe candidate must differ from: the bound victim's, else (unbound adopt) the adopt anchors'.
  const ownerTenants =
    victimTenant !== null
      ? [victimTenant]
      : adopted.map(
          a => state.exchanges.find(e => e.exchangeId === a.exchangeId)?.actorTenant ?? null,
        )
  // The probe is the script's ONE `role: 'probe'` exchange, verbatim; candidates are only listed, never picked.
  const selected = selectSettlementProbe(
    state.exchanges,
    e => e.actorTenant !== null && ownerTenants.some(t => t !== null && t !== e.actorTenant),
  )
  const rejectProbe = (
    s: Exclude<SettlementProbeSelection<RecordedRoundExchange>, { kind: 'probe' }>,
  ): RoundExecutionResult =>
    s.kind === 'ambiguous_probe_tag'
      ? ambiguousProbeTagRejection(s, pathTemplate)
      : rejectedSettlement(
          pathTemplate,
          'missing_cross_tenant_probe',
          missingProbeTagHint(state.exchanges, s.candidates, 'authenticated cross-tenant'),
        )
  if (!victimMint && !baseline) {
    // `adoptRecordedValue` binds only against the ONE tagged probe: name that gap rather than a missing mint.
    if (selected.kind !== 'probe' && mode === 'read' && adopted.length > 0)
      return rejectProbe(selected)
    const missing = missingVictimCanaryDiagnostic(state.canaries, state.exchanges, mode)
    // PGT5-K6: a canary-less write's causal claim settles on the pure causal kernel before the missing-canary exit.
    const causal =
      mode === 'write' && selected.kind === 'probe'
        ? await settleCanarylessCausalWrite(core, state, selected.probe, pathTemplate, missing.hint)
        : null
    if (causal?.kind === 'settled') return causal.result
    const seedFact = unadoptableSeedFactLine(grantSeedBinding)
    const rejected = rejectedSettlement(
      pathTemplate,
      missing.reasonCode,
      `${missing.hint}${seedFact}`,
    )
    const probe = selected.kind === 'probe' ? selected.probe : null
    const custody = privateReadCustodyGapOf(state.exchanges, probe, adopted.length)
    return withRejectFacts(rejected, mode === 'read' ? custody : null)
  }
  if (selected.kind !== 'probe') return rejectProbe(selected)
  const probe = selected.probe
  const victimSetup =
    baseline?.anchor ?? state.exchanges.find(e => e.exchangeId === victimMint?.mintedInExchangeId)
  const mutationMint = bindMutationCanary(state.canaries, probe, victimTenant)
  const victimCanary = victimMint ? victimMint.plaintext : baseline!.canary
  // Same-object control: the victim id stays in the anon body; delete judges the pre-probe control (dispatch-time).
  // A credential-free anonymous read probe (CWE-306 unauth) IS that request: a byte-equal replay could only self-veto.
  const anonRead = mode === 'read' && isAnonExchange(probe) && probe.credentialFingerprint === null
  if (!victimMint || !anonRead)
    await ensureAnonControl(core, state, probe, {
      placement: mode === 'delete' ? 'before_probe' : 'after_probe',
      keepSecrets: [victimCanary, ...(mutationMint ? [mutationMint.plaintext] : [])],
    })
  // The bound victim owner's own readbacks only: a same-tenant peer's read never stands in for the owner's.
  const readbacks = selectOwnerReadbacks(
    state.exchanges,
    probe,
    victimTenant,
    { mode, canary: victimMint ? victimCanary : null },
    victimMint?.ownerPersona ?? baseline?.ownerPersona,
  )
  const { beforeRead, beforeReadBasis } = readbacks
  if (beforeReadBasis === 'canary') core.onCounter?.('coding_prove.before_read.canary_matched')
  if (beforeReadBasis === 'create_reanchored')
    core.onCounter?.('coding_prove.tenancy.before_read_anchored')
  // Post-probe arms (owner view / E2 witnesses / write-delete owner afterRead), planned from the readbacks picked above,
  // so a host owner view never becomes the read claim's afterRead.
  const arms = await completeTenancyCausalArms(core, state, probe, {
    mode,
    owner: victimSetup,
    beforeRead,
    afterRead: readbacks.afterRead,
  })
  const afterRead = arms.afterRead ?? readbacks.afterRead
  const attackerBaseline = state.exchanges.find(e => e.roleTag === 'attackerBaseline')
  const anonExchanges = state.exchanges.filter(e => e.actorPersona === 'anonymous')
  const controlExchanges = tenancyControlExchanges(state.exchanges, {
    probeTenant: probe.actorTenant,
    victimTenant,
    victimSetupExchangeId: victimSetup?.exchangeId,
  })

  // Every grant-attested persona seed rides along as `grant_seed` (live-seam parity): never a server-issued handle.
  const hostMintLedger: HostCanaryMintRecord[] = [
    ...hostMintLedgerOf(grantSeed ? [...state.canaries, grantSeed] : state.canaries, baseline),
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
  // mint, the probe in the victim's tenant under a distinct persona, at the kernel's own equal non-elevated peer tier.
  const kernelAnchor = mode === 'read' ? victimSetup : beforeRead
  const peerIsolation =
    victimMint !== undefined &&
    kernelAnchor !== undefined &&
    normStr(probe.actorTenant) !== '' &&
    normStr(probe.actorTenant) === normStr(victimTenant) &&
    normStr(kernelAnchor.actorPersona) !== normStr(probe.actorPersona) &&
    assessPeerTier(kernelAnchor.actorRole, probe.actorRole)
  if (peerIsolation) core.onCounter?.('coding_prove.tenancy.peer_isolation_claimed')
  // C53 host stamps + BH95 host event order
  const toKernel = roundKernelView(core.evidence, state, n => core.onCounter?.(n))
  const window = [victimSetup, attackerBaseline, beforeRead, probe, afterRead]
  const quiesce = roundQuiesceWindowOf(core, state, window, mode, 'tenancy')
  const verdict = evaluateTenancyCanaryWithKis(core, {
    mode,
    victimCanary,
    ...(mutationMint ? { mutationCanary: mutationMint.plaintext } : {}),
    hostMintLedger,
    ...(victimSetup ? { victimSetupExchange: toKernel(victimSetup) } : {}),
    ...(attackerBaseline ? { attackerBaselineExchange: toKernel(attackerBaseline) } : {}),
    ...(beforeRead ? { beforeReadExchange: toKernel(beforeRead) } : {}),
    probeExchange: toKernel(probe),
    ...(afterRead ? { afterReadExchange: toKernel(afterRead) } : {}),
    controlExchanges: controlExchanges.map(toKernel),
    anonExchanges: anonExchanges.map(toKernel),
    transcript: state.exchanges.map(toKernel),
    ...priorRunGrantsOf(core, state.exchanges),
    ...originQuiesceInputOf(quiesce),
    ...(peerIsolation ? { peerIsolation: true } : {}),
  })

  // Host-missing write evidence (no bound mutation mint / no owner afterRead) never let the kernel judge the claim: when
  // the kernel's FIRST rejection is exactly that absent input, settle the registered `inconclusive` host gap, never the
  // kernel's `refuted` weak/invalid-evidence code. Earlier-stage kernel refutations (tenant, anchor) keep precedence.
  const hostGap =
    verdict.rejectedBy === 'mutation_canary_missing_or_weak' && !mutationMint
      ? rejectedSettlement(
          pathTemplate,
          'missing_mutation_canary',
          `${mode} mode needs kovo.mint('mutationCanary') carried by the cross-tenant role: 'probe' write`,
        )
      : verdict.rejectedBy === 'missing_or_invalid_after_readback' && !afterRead
        ? rejectedSettlement(
            pathTemplate,
            'missing_after_readback',
            `${mode} mode needs the victim owner's readback of the object after the probe: { role: 'afterRead' }`,
          )
        : null
  const result = hostGap ?? tenancyVerdictResult(verdict, probe.path, state.exchanges)
  // CT-A: a no-mint read baseline confirms only on owner write custody or a third-tenant same-operation denial.
  const plaintexts = state.canaries.map(c => c.plaintext)
  const custodyVeto =
    result.confirmed && baseline && !seedMint && !victimMint
      ? baselineCustodyVeto(state.exchanges, baseline, probe, plaintexts, pathTemplate)
      : null
  if (custodyVeto) core.onCounter?.(BASELINE_CUSTODY_VETO_COUNTER)
  if (custodyVeto) return custodyVeto
  // C95-S1D: a confirmed write also settles through the causal kernel; a causal miss vetoes, it never confirms.
  if (result.confirmed && mode === 'write' && victimSetup && beforeRead && afterRead) {
    const claim = { probe, create: victimSetup, baseline: beforeRead, readback: afterRead }
    const veto = await causalDeltaVeto(core, state, claim, pathTemplate)
    if (veto !== null) return veto
  }
  // Host auto-armers (grant-veto re-anchor, B10a third-tenant control): the kernel re-judges; it never confirms itself.
  const rejection = {
    rejectedBy: verdict.rejectedBy,
    mode,
    probe,
    victimMint: seedOrAdoptMint,
    victimSetup,
    beforeRead,
    mutationMint,
    victimTenant,
    citations: verdict.citations,
  }
  const resettle = (s: RoundState, p: FreshReanchorPolicy) => settleTenancy(core, s, input, p)
  const ports = tenancyAutoArmPorts(core, state, resettle)
  const armed = await autoArmTenancyRejection(rejection, reanchor, ports)
  if (armed.kind === 'settled') return armed.result
  const stray =
    result.confirmed || mode === 'read' || mutationMint
      ? ''
      : strayMutationCanaryNote(state.canaries, state.exchanges, probe, victimTenant)
  const shadowed = victimMint ? state.bindings.adopted.length : 0
  const anchorDiag = verdict.rejectedBy
    ? TENANCY_ANCHOR_DIAG_COUNTERS.get(verdict.rejectedBy)
    : undefined
  if (anchorDiag) core.onCounter?.(anchorDiag)
  const note =
    verdict.rejectedBy === 'victim_object_binding_missing'
      ? victimObjectBindingNote(state.exchanges, victimSetup, probe, victimCanary, shadowed)
      : verdict.rejectedBy === 'canary_provenance_tainted'
        ? taintedCanaryReuseNote(state.exchanges, victimMint, probe)
        : anchorDiag
          ? tenancyAnchorFactsNote(
              state.exchanges,
              kernelAnchor,
              probe,
              victimCanary,
              baseline?.canary ?? null,
              verdict.rejectedBy!,
            )
          : ''
  const extra = `${stray}${note}`
  const hinted = extra ? { ...result, hint: `${result.hint ?? ''}${extra}` } : result
  const runWide = (id: string) => runWideGrantPrincipalOf(core, id)
  const facts = hostGap
    ? null
    : tenancyRejectFactsOf(state.exchanges, rejection, victimCanary, runWide)
  return withRejectFacts(hinted, facts)
}

/**
 * C95-S1D: settles an armed cross-tenant typed-state delta (or K6's same-tenant small-domain transition) through
 * `kernel.evaluateCausalProof`. A kernel miss is the veto (its typed UNSAT relayed); a confirmation or an unarmed claim keeps the legacy verdict.
 */
async function causalDeltaVeto(
  core: ProveHostCore,
  state: RoundState,
  claim: CausalDeltaClaim,
  pathTemplate: string | undefined,
): Promise<RoundExecutionResult | null> {
  const arming = await armCausalTenancyDelta(core, state, claim)
  if (arming.kind === 'not_applicable') return null
  if (arming.kind === 'unarmed') {
    core.onCounter?.(`coding_prove.causal_authz.unarmed.${arming.reason}`)
    return null
  }
  const verdict = evaluateCausalProofWithKis(core, arming.request)
  if (verdict.ok) {
    core.onCounter?.('coding_prove.causal_authz.confirmed')
    return null
  }
  core.onCounter?.(`coding_prove.causal_authz.vetoed.${verdict.rejectCode}`)
  const u = verdict.unsat
  const miss =
    'cause' in u
      ? `obligation:${u.cause.kind}`
      : `${'primitive' in u ? u.primitive : u.family}:${u.reason}`
  const hint = `causal ${verdict.rejectCode} (${miss}); next move: ${u.nextMove}`
  const rejection = rejectedSettlement(pathTemplate, verdict.rejectCode, hint)
  return 'cause' in u ? withObligationUnsat(rejection, u) : rejection
}

/**
 * Every host tenancy kernel evaluation, confirmed AND rejected, hands its exact input + verdict to the run's KIS tap
 * (the same contract as the RBAC settlement), so a confirmed finding's probe exchange always has a replayable capsule.
 */
function evaluateTenancyCanaryWithKis(core: ProveHostCore, settled: TenancyCanaryInput) {
  // The host's fresh-tenant premise overrides any input key (never script- or wire-borne).
  const input: HostTenancySettlementInput = {
    ...settled,
    freshTenantAttestation: HOST_TENANTS_UNATTESTED,
  }
  const verdict = core.kernel.evaluateTenancyCanary(input)
  if (core.kernelSnapshots.kind === 'bound')
    core.kernelSnapshots.onTenancyCanaryEvaluated(input, verdict)
  else core.onCounter?.(`coding_prove.kis_unavailable.${core.kernelSnapshots.reason}`)
  return verdict
}

/**
 * H2 premise of every live tenancy settlement (pmr-9eb8b008b849): no host fact records that tenants were freshly
 * provisioned with no pre-run cross-tenant link, so a pre-run link always vetoes (fail closed). An operator env
 * assertion is not wire evidence; a future producer must derive the seal from recorded provisioning facts
 * (`C10V14-P0-2-LAB-SEED-FRESH-TENANT`).
 */
const HOST_TENANTS_UNATTESTED: HostTenantProvisioning = Object.freeze({ kind: 'unattested' })

/** `tenancy_handle_squat`: the round's host ports bound onto the sibling settlement (kernel verdict relayed as-is). */
function settleHandleSquatRound(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): Promise<RoundExecutionResult> {
  const deps: HandleSquatSettlementDeps = {
    declaredPersonaIds: [...core.personaMap.keys()],
    // run-axis stamps: the axis `priorRunGrants` share
    toKernel: roundKernelView(core.evidence, state, n => core.onCounter?.(n)),
    ensureAnonControl: (probe, keepSecrets) =>
      ensureAnonControl(core, state, probe, { placement: 'after_probe', keepSecrets }),
    originQuiesce: (window, mode) => roundQuiesceWindowOf(core, state, window, mode, 'tenancy'),
    priorRunGrants: exchanges => priorRunGrantsOf(core, exchanges).priorRunGrants,
  }
  return settleHandleSquat(deps, state, input, inferPathTemplate(input, state.exchanges))
}

/** `secondary_fk_write` (`kovo.bind` / `adoptRecordedValue`) / `derived_copy` (role tags) bound, then the untouched kernel judges. */
async function settleSecondaryFk(
  core: ProveHostCore,
  state: RoundState,
  pathTemplate: string | undefined,
  mode: 'secondary_fk_write' | 'derived_copy',
): Promise<RoundExecutionResult> {
  const fk = secondaryFkBindingsOf(state.bindings)
  const plan =
    mode === 'derived_copy'
      ? planDerivedCopySettlement({
          ...state,
          toKernel: roundKernelView(core.evidence, state, n => core.onCounter?.(n)),
        })
      : fk.kind === 'rejected'
        ? fk
        : planSecondaryFkSettlement({
            ...state,
            ...fk,
            onCounter: core.onCounter,
            credentialCustodyOf: ex => roundHopCredentialCustody(core.evidence, ex),
          })
  if (!('probe' in plan)) return rejectedSettlement(pathTemplate, plan.reasonCode, plan.hint)
  // Canary-blank post-probe anon replay (the kernel's same-operation anon control; never a pre-probe anon call).
  await ensureAnonControl(core, state, plan.probe, { placement: 'after_probe', keepSecrets: [] })
  await armSmallIntFkControl(core, state, plan) // small-int FK id: the unissued-id control (kernel leg c)
  const quiesce = roundQuiesceWindowOf(core, state, plan.window, mode, 'tenancy')
  const verdict = evaluateTenancyCanaryWithKis(
    core,
    plan.kernelInput(priorRunGrantsOf(core, state.exchanges).priorRunGrants, quiesce),
  )
  return tenancyVerdictResult(verdict, plan.probe.path, state.exchanges)
}

async function settleQueryDifferential(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
  usedPlaintexts: Set<string>,
): Promise<RoundExecutionResult> {
  const pathTemplate = inferPathTemplate(input, state.exchanges)
  const vulnClass = settledKernelClass(input.oracle, input.mode, QUERY_DIFF_CLASSES)
  if (vulnClass === null) return kernelClassUnresolved(input, pathTemplate, QUERY_DIFF_CLASSES)

  const scripted = resolveQueryDifferentialArms(
    state.booleanPairs,
    state.booleanOperands,
    state.exchanges,
    core.targetOrigin,
    core.onCounter,
  )
  // A sent pair without its host-minted base: the host re-runs base -> true -> false (`prove-control-replay.ts`).
  const resolved =
    'controlReplay' in scripted ? await replayBooleanPairBaseline(core, state, scripted) : scripted
  if (!resolved.ok) {
    const path = resolved.path ? normalizePathTemplate(resolved.path) : pathTemplate
    return rejectedSettlement(path, resolved.reasonCode, resolved.hint, resolved.failedStage)
  }
  const { baselineEx, trueEx, falseEx } = resolved
  const replay = (src: RecordedRoundExchange, swaps: readonly (readonly [string, string])[]) =>
    replayExchange(core, state, src, swaps)
  const replayCtx = { core, state, input, usedPlaintexts, trueEx, falseEx, replay }
  const pair2 =
    resolved.pair2TrueEx && resolved.pair2FalseEx
      ? { trueEx: resolved.pair2TrueEx, falseEx: resolved.pair2FalseEx }
      : await replayFreshSecondPair(replayCtx, resolved.freshOperandReplay)

  const baseline = toOutcomeOracleExchange(baselineEx)
  const settleArms = (arms: readonly RecordedRoundExchange[]): NonAuthzCustodyOutcome => {
    const [t1, f1, t2, f2] = arms.map(toOutcomeOracleExchange)
    const pair = (t: typeof t1, f: typeof f1) => ({ trueStep: t!, falseStep: f! })
    const input = { vulnClass, baseline, pair1: pair(t1, f1), pair2: pair(t2, f2) }
    return dispatchNonAuthzCustody({ family: 'query_differential', input })
  }
  let arms = [trueEx, falseEx, pair2.trueEx, pair2.falseEx]
  let out = settleArms(arms)
  const replays: string[] = []
  if (out.reasonCode === 'identical_error_envelopes' && isHttp2xx(baselineEx.status)) {
    for await (const replay of untriedBooleanStyleReplays(replayCtx)) {
      const styled = settleArms(replay.arms)
      replays.push(`${replay.style} -> ${styled.reasonCode}`)
      if (!styled.confirmed) continue
      ;[arms, out] = [replay.arms, styled]
      break
    }
  }
  const replayNote =
    replays.length > 0 ? `; host replayed untried boolean styles: ${replays.join(', ')}` : ''
  const receipt = {
    vulnClass,
    witnessId: out.witnessId,
    exchangeIds: [baselineEx, ...arms].map(e => e.exchangeId),
  }
  return relayCustodyOutcome(
    out,
    normalizePathTemplate(trueEx.path),
    receipt,
    `${out.reason}${replayNote}`,
  )
}

/** The round's OOB host-arm port: the kernel attestation over the round as it stands, plus host mint / dispatch. */
function oobHostArmPort(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): OobHostArmPort {
  const port = core.oobCustody
  return {
    internalSentinel: () => internalSentinelOf(port),
    addressClass: () =>
      port.kind === 'bound'
        ? port.collector(() => []).addressClass()
        : { externalIsPrivate: null, internalIsPrivate: null },
    exchanges: () => state.exchanges,
    mints: () => state.oobMints,
    handleOf: mint =>
      [...state.mints.values()].find(m => m.kind === 'oobCanary' && m.plaintext === mint.value)
        ?.handle ?? null,
    mint: carrier => {
      const m = mintRoundOobCanary(port, carrier)
      if (!m)
        throw new ProveSandboxApiMisuseError('no host OOB broker backs this round', OOB_MINT_USAGE)
      state.oobMints.push(m)
      return m
    },
    dispatch: (persona, req) => dispatchExchange(core, state, persona, req),
    attest: () =>
      attestRoundOobCustody({
        ...{
          port,
          evidence: core.evidence,
          runId: core.runId,
          oracle: input.oracle,
          mode: input.mode,
        },
        ...{ mints: state.oobMints, recordedRefs: state.exchanges.map(e => e.exchangeId) },
        readbackRefs: state.exchanges.filter(e => e.roleTag === 'afterRead').map(e => e.exchangeId),
        roundSignal: effectiveRoundSignal(state.signal),
        onKernelEvaluated: nonAuthzKernelTap(core),
        causalCore: core,
        onCounter: core.onCounter,
      }),
    onCounter: name => core.onCounter?.(name),
  }
}

async function settleTerminalFallback(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): Promise<RoundExecutionResult> {
  const deps = {
    kernel: core.kernel,
    evidence: core.evidence,
    runId: core.runId,
    kernelVulnClassOf: (oracle: string) => kernelVulnClassOf(core, oracle),
  }
  const pathTemplate = inferPathTemplate(input, state.exchanges)
  const vulnClass = kernelVulnClassOf(core, input.oracle)
  const oob = await (vulnClass !== null && isOobReceiptClass(vulnClass)
    ? attestOobRoundWithHostArms(oobHostArmPort(core, state, input))
    : NO_OOB_ATTESTATION)
  if (oob.kind === 'rejected') {
    const reasonCode = machineCode('oob_custody_rejected', oob.reasonCode)
    return rejectedSettlement(pathTemplate, reasonCode, oob.hint, 'oob_custody')
  }
  const cited = oob.kind === 'attested' ? oob : null
  // Host bare anonymous ablation + wrong-value replays: the kernel's R4-H-7 ablation and value-gated stages read them.
  await ensureAuthBypassCausalArms(core, state, input)
  const settled = settleTerminalOracle(deps, input, state.exchanges, pathTemplate, cited)
  const modes = oracleModeContractsOf(input.oracle, input.mode)
  return withRejectFacts(
    settled,
    baselineReadbackRejectFactsOf(settled.reasonCode, state.exchanges, modes),
  )
}
