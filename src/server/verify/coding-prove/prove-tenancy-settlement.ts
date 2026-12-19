/**
 * Tenancy-family settlement (`layer: verify`; arms of `prove-host-settlement.ts`): the cross-tenant canary read /
 * write / delete claim, `secondary_fk_write` / `derived_copy`, `tenancy_handle_squat`, and the scalar aggregate-count
 * sub-route, each bound from the round's recorded exchanges and judged by the untouched confirmation kernel.
 */
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import type { TenancyCanaryInput } from '../../kernel/index.ts'
import { isValidBaselineObjectId } from '../../kernel/oracles/tenancy-secondary-fk.ts'
import { AGGREGATE_COUNT_ORACLE_ID } from '../../kernel/oracles/tenancy-count-delta-witness.ts'
import { isAnonExchange } from '../../kernel/support/tenant-identity.ts'
import { adoptedBaselineIneligibleHint } from '../inline/live-tenancy-baseline-helpers.ts'
import { settleWithAutoMatrix } from './prove-authz-settlement-dispatch.ts'
import {
  settleHandleSquat,
  type HandleSquatSettlementDeps,
} from './prove-handle-squat-settlement.ts'
import {
  runWideGrantPrincipalOf,
  tenancyRejectFactsOf,
  tenancySettledResult,
} from './prove-tenancy-reject-facts.ts'
import { withRejectFacts } from './prove-reject-facts-types.ts'
import { privateReadCustodyGapOf } from './prove-custody-gap-facts.ts'
import { evidenceFactLog } from './prove-host-ports.ts'
import { planSecondaryFkSettlement } from './prove-secondary-fk-settlement.ts'
import { secondaryFkBindingsOf } from './prove-explicit-bindings.ts'
import { planDerivedCopySettlement, roundKernelView } from './prove-derived-copy-plan.ts'
import {
  adoptedVictimBinding,
  adoptGetFallbackBinding,
  bindMutationCanary,
  bindVictimCanary,
  formattedVictimBinding,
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
import { evaluateTenancyCanaryWithKis, tenancyKernelInputOf } from './prove-tenancy-kernel-input.ts'
import {
  countGrantSeedOrigin,
  GRANT_SEED_BOUND_COUNTER,
  GRANT_SEED_TIER_REFUSED_COUNTER,
  grantSeedTierRefusalHint,
  grantSeedVictimMint,
  type GrantSeedBinding,
  unadoptableSeedFactLine,
} from './prove-grant-seed-binding.ts'
import { armSmallIntFkControl } from './prove-secondary-fk-int-control.ts'
import { ambiguousProbeTagRejection } from './prove-probe-tag.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'
import { rejectedSettlement } from './prove-terminal-evidence.ts'
import { priorRunGrantsOf, type ProveHostCore } from './prove-host-core.ts'
import {
  inferPathTemplate,
  type RoundExecutionResult,
  type RoundState,
} from './prove-round-state.ts'
import { ensureAnonControl } from './prove-host-dispatch.ts'
import { completeTenancyCausalArms } from './prove-causal-arm-broker.ts'
import {
  dispatchCanarylessRound,
  vetoConfirmedTenancy,
} from './prove-canaryless-causal-dispatch.ts'
import type { FreshReanchorPolicy } from './prove-fresh-object-reanchor.ts'
import { autoArmTenancyRejection, tenancyAutoArmPorts } from './auto-armer/families/tenancy.ts'
import { roundHopCredentialCustody } from './prove-prior-run-grants.ts'
import { roundQuiesceWindowOf } from './prove-quiet-window.ts'
import { settleAggregateCountRound } from './prove-aggregate-count-route.ts'
import { roundFirstSightOf, settlementAdoptedBindings } from './prove-auto-infer.ts'

/**
 * The `tenancy` arm: the aggregate-count sub-route on its own kernel witness, else the canary claim; a read round then
 * sweeps the auto-matrix (a write / delete round's verdict is its own: no read fact before its replay).
 */
export async function settleTenancyArm(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
  usedPlaintexts: Set<string>,
  canonical: string,
  withTenantHint: (r: RoundExecutionResult) => RoundExecutionResult,
): Promise<RoundExecutionResult> {
  // PGT2-K4: a scalar count's causal step linearity (never a canary echo) settles on its own kernel witness.
  if (canonical === AGGREGATE_COUNT_ORACLE_ID) return settleAggregateCountRound(core, state, input)
  const settled = withTenantHint(
    await settleTenancy(core, state, input, { kind: 'enabled', usedPlaintexts }),
  )
  // Only a read round sweeps: a write / delete round's verdict is its own (no read fact before its replay).
  if ((input.mode ?? 'read') !== 'read') return settled
  const read = autoMatrixRead(core, input, usedPlaintexts)
  return settleWithAutoMatrix(core, state, settled, 'adopt_same_endpoint_read', read)
}

/** The auto-matrix representative settlement: the tenancy READ kernel path on its isolated cell transcript. */
export const autoMatrixRead =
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
    const causal = await dispatchCanarylessRound(
      core,
      state,
      mode,
      selected,
      pathTemplate,
      missing.hint,
    )
    if (causal.kind === 'settled') return causal.result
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
  // The bound round facts -> the kernel's input (the one assembly seam: `prove-tenancy-kernel-input.ts`).
  const bound = { mode, probe, victimCanary, victimMint, victimTenant, victimSetup, baseline }
  const extras = { grantSeed, mutationMint, beforeRead, afterRead }
  const { input: kernelInput, kernelAnchor } = tenancyKernelInputOf(core, state, {
    ...bound,
    ...extras,
  })
  const verdict = evaluateTenancyCanaryWithKis(core, kernelInput)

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
  const result = hostGap ?? tenancySettledResult(verdict, probe, state.exchanges)
  // CT-A no-mint baseline custody + C95-S1D causal write veto: a confirmed verdict is re-judged, it never confirms.
  const noMintBaseline = seedMint || victimMint ? null : baseline
  const confirmed = { mode, result, probe, noMintBaseline, victimSetup, beforeRead, afterRead }
  const veto = await vetoConfirmedTenancy(core, state, confirmed, pathTemplate)
  if (veto !== null) return veto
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

/** `tenancy_handle_squat`: the round's host ports bound onto the sibling settlement (kernel verdict relayed as-is). */
export function settleHandleSquatRound(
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
  return tenancySettledResult(verdict, plan.probe, state.exchanges)
}
