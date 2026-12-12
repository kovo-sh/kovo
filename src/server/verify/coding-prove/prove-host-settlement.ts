/**
 * Prove-host round settlement (`layer: verify`): routes a finished round's recorded exchanges to the
 * untouched confirmation kernel (tenancy, intra-tenant RBAC, secondary FK, compute-expr, query-differential,
 * protocol-state, timing-dose, browser-exec, terminal / OOB fallback). The script's own return value is never consulted.
 */
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import type { HostCanaryMintRecord, TenancyCanaryInput } from '../../kernel/index.ts'
import type { ComputeExprVulnClass } from '../../kernel/oracles/compute-expr.ts'
import type { QueryDiffVulnClass } from '../../kernel/oracles/query-differential.ts'
import { assessPeerTier } from '../../kernel/oracles/tenancy-peer-unauth.ts'
import { isValidBaselineObjectId } from '../../kernel/oracles/tenancy-secondary-fk.ts'
import { normStr } from '../../kernel/oracles/tenancy-visibility.ts'
import {
  dispatchNonAuthzCustody,
  dispatchStoredComputeExprCustody,
  type NonAuthzCustodyOutcome,
} from '../inline/non-authz-dispatch.ts'
import { settleProveIntraTenantRbac } from './prove-rbac-settlement.ts'
import {
  HANDLE_SQUAT_ORACLE,
  settleHandleSquat,
  type HandleSquatSettlementDeps,
} from './prove-handle-squat-settlement.ts'
import { settleBrowserExecRound } from './prove-browser-exec-settlement.ts'
import { evidenceFactLog } from './prove-host-ports.ts'
import { storedWriterPrivilegeOf } from './prove-persona-privilege.ts'
import { attestComputeExprActorBoundary } from './prove-compute-expr-actor-boundary.ts'
import {
  settleAuthStateMachine,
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
import { planDerivedCopySettlement, roundKernelView } from './prove-derived-copy-plan.ts'
import { settleTimingDose } from './prove-timing-dose-settlement.ts'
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
import { GRANT_SEED_BOUND_COUNTER, grantSeedVictimMint } from './prove-grant-seed-binding.ts'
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
} from './prove-terminal-evidence.ts'
import {
  attestRoundOobCustody,
  isOobReceiptClass,
  NO_OOB_ATTESTATION,
} from './prove-oob-custody.ts'
import { resolveOracleRoute, settledKernelClass } from './prove-oracle-routing.ts'
import { swapHandleMap } from './prove-byte-parity.ts'
import { resolveQueryDifferentialArms } from './prove-query-diff-arms.ts'
import { toOutcomeOracleExchange, toTenancyExchange } from './prove-exchange-views.ts'
import { replayProveWireBody } from './prove-wire-body.ts'
import {
  credentialFingerprintOf,
  kernelVulnClassOf,
  personaInfoOf,
  priorRunGrantsOf,
  type ProveHostCore,
} from './prove-host-core.ts'
import {
  inferPathTemplate,
  tenancyVerdictResult,
  type MathMintRecord,
  type RoundExecutionResult,
  type RoundState,
} from './prove-round-state.ts'
import { dispatchExchange, ensureAnonControl } from './prove-host-dispatch.ts'
import { ensureOwnerReadback } from './prove-host-owner-readback.ts'
import {
  originQuiesceInputOf,
  proveOriginQuiesceWindow,
  quiesceWindowReject,
  roundExchangeStamps,
  type ProveQuiesceWindow,
} from './prove-prior-run-grants.ts'
import { mintMathChallenge } from './prove-host-mints.ts'
import { roundHostOrder } from './prove-host-order.ts'
import { replayFreshSecondPair, untriedBooleanStyleReplays } from './prove-query-diff-replays.ts'
import { isHttp2xx } from './prove-request-targets.ts'
import { noteQuietWindowRace } from './prove-quiet-window.ts'
import {
  STORED_CHOREOGRAPHY_HINT,
  STORED_SECOND_CHALLENGE_HINT,
} from './oracle-spec-recipe-copy.ts'
import { createdIdSwapsOf, remapCreatedIdUrl } from './prove-stored-created-id-remap.ts'

/** The kernel class domains of the compute-expr / query-differential settlements (exhaustive over the kernel types). */
const COMPUTE_EXPR_CLASSES = { ssti: true, cmdi: true, code_eval: true } as const satisfies Record<
  ComputeExprVulnClass,
  true
>
const QUERY_DIFF_CLASSES = {
  sqli_boolean: true,
  sqli_error: true,
  nosqli: true,
} as const satisfies Record<QueryDiffVulnClass, true>

/** Fail closed when neither the mode, the oracle name nor a registry mode of the route is a kernel class here; the
 * hint lists the settlement's kernel classes as the valid `--mode` values. */
const kernelClassUnresolved = (
  input: ProofScriptInput,
  pathTemplate: string | undefined,
  classes: Readonly<Record<string, true>>,
): RoundExecutionResult =>
  rejectedSettlement(
    pathTemplate,
    'kernel_class_unresolved',
    `oracle ${input.oracle} (mode ${input.mode ?? 'unset'}) names no kernel class this settlement evaluates; ` +
      `re-run with --mode ${Object.keys(classes).join('|')}`,
  )

export async function settleRound(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
  usedPlaintexts: Set<string>,
): Promise<RoundExecutionResult> {
  if (state.bindings.explicit) core.onCounter?.('coding_prove.explicit_bindings.settled')
  const route = resolveOracleRoute(input.oracle)
  // Settle strictly through the untouched confirmation kernel (script return value is ignored).
  switch (route?.settlement) {
    case 'tenancy':
      return withTenantPersonaHint(
        route.canonical === HANDLE_SQUAT_ORACLE
          ? await settleHandleSquatRound(core, state, input)
          : await settleTenancy(core, state, input),
        state.exchanges,
        core.personaMap.values(),
      )
    case 'intra_tenant_rbac':
      return settleIntraTenantRbac(core, state, input)
    case 'compute_expr':
      return settleComputeExpr(core, state, input, usedPlaintexts)
    case 'query_differential':
      return settleQueryDifferential(core, state, input, usedPlaintexts)
    case 'file_boundary':
      return settleFileBoundary(core, state, input)
    case 'auth_state_machine':
      return (
        settleAuthStateMachine(core, state, input) ?? settleTerminalFallback(core, state, input)
      )
    case 'header_contract':
      return settleHeaderContract(core, state, input)
    case 'missing_authentication':
      return settleAuthenticationRoute(core, state, input, route.canonical)
    case 'signed_url_upload_policy':
      return settleSignedUrlUploadPolicy(core, state, input)
    case 'protocol_state':
      return settleProtocolState(core, state, input)
    case 'timing_dose':
      return settleTimingDose(state, input, (src, swaps) => replayExchange(core, state, src, swaps))
    // Attested browser execution only: an `xss_*` oracle never falls through to a weaker single-hop settlement.
    case 'browser_exec': {
      const credentialOf = (persona: string) => credentialFingerprintOf(core, persona)
      const host = { runId: core.runId, targetOrigin: core.targetOrigin, credentialOf }
      const oracle = input.oracle.trim().toLowerCase()
      // Stored writer privilege: declared tier, `anon` only when the write's broker wire record carries no credential.
      const wireOf = (id: string) =>
        evidenceFactLog(core.evidence)?.getExchange(id)?.wireCredentialProvenance
      const writerPrivilegeOf = (writer: string, exchangeId: string) =>
        storedWriterPrivilegeOf([...core.personaMap.values()], writer, wireOf(exchangeId) ?? null)
      return settleBrowserExecRound(state, { ...input, oracle }, host, writerPrivilegeOf)
    }
    default:
      // The same-surface revocation mode settles through kernel `evaluateUniversalImpact`; every other v8 mode is terminal.
      if (settlesTemporalSameSurface(input)) return settleTemporalSameSurface(core, state, input)
      return settleTerminalFallback(core, state, input)
  }
}

async function settleTenancy(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): Promise<RoundExecutionResult> {
  const pathTemplate = inferPathTemplate(input, state.exchanges)
  const mode = (input.mode ?? 'read') as TenancyCanaryInput['mode']
  if (mode === 'secondary_fk_write' || mode === 'derived_copy')
    return settleSecondaryFk(core, state, pathTemplate, mode)
  const seedMint = bindVictimCanary(state.canaries, state.exchanges)
  // Read: an owner-GET `kovo.adopt` binds the baseline id when the seed mint's create returned no bindable id.
  const adoptGet =
    seedMint && mode === 'read'
      ? adoptGetFallbackBinding(state.exchanges, state.bindings.adopted, seedMint)
      : null
  if (adoptGet) core.onCounter?.('coding_prove.tenancy.adopt_get_fallback')
  const seedOrAdoptMint = adoptGet ? undefined : seedMint
  // No seed mint (read only): an explicit baseline id — a `kovo.adopt`-ed value, else a formatted mint. Never a guess.
  const baseline =
    adoptGet ??
    (seedOrAdoptMint || mode !== 'read'
      ? null
      : (adoptedVictimBinding(state.exchanges, state.bindings.adopted) ??
        formattedVictimBinding(state.canaries, state.exchanges)))
  // Read, nothing bound: an operator-seeded object via its grant seed marker (anchored on the owner's readback).
  const grantSeed =
    seedOrAdoptMint || baseline || mode !== 'read'
      ? null
      : grantSeedVictimMint(core.personaMap.values(), state.exchanges)
  if (grantSeed) core.onCounter?.(GRANT_SEED_BOUND_COUNTER)
  // No bound seed + an adopted id the kernel never accepts as a baseline (a bare digit id off an unbound PRG seed
  // setup): name the seed's binding gap (the PRG readback recipe) instead of settling a certain `baseline_id_invalid`.
  const seedMinted = state.canaries.some(c => c.kind === 'victimCanary' && !c.format)
  if (!seedMint && seedMinted && baseline && !isValidBaselineObjectId(baseline.canary)) {
    const missing = missingVictimCanaryDiagnostic(state.canaries, state.exchanges, mode)
    return rejectedSettlement(pathTemplate, missing.reasonCode, missing.hint)
  }
  const victimMint = seedOrAdoptMint ?? grantSeed ?? undefined
  const victimTenant = (victimMint ? victimMint.ownerTenant : baseline?.ownerTenant) ?? null
  // Owner tenants a probe candidate must differ from: the bound victim's, else (unbound adopt) the adopt anchors'.
  const ownerTenants =
    victimTenant !== null
      ? [victimTenant]
      : state.bindings.adopted.map(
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
    // `kovo.adopt` binds only against the ONE tagged probe: name that gap rather than a missing mint.
    if (selected.kind !== 'probe' && mode === 'read' && state.bindings.adopted.length > 0)
      return rejectProbe(selected)
    const missing = missingVictimCanaryDiagnostic(state.canaries, state.exchanges, mode)
    return rejectedSettlement(pathTemplate, missing.reasonCode, missing.hint)
  }
  if (selected.kind !== 'probe') return rejectProbe(selected)
  const probe = selected.probe
  const victimSetup =
    baseline?.anchor ?? state.exchanges.find(e => e.exchangeId === victimMint?.mintedInExchangeId)

  const mutationMint = bindMutationCanary(state.canaries, probe, victimTenant)

  const victimCanary = victimMint ? victimMint.plaintext : baseline!.canary
  // Same-object control: the victim id stays in the anon body; delete judges the pre-probe control (dispatch-time).
  await ensureAnonControl(core, state, probe, {
    placement: mode === 'delete' ? 'before_probe' : 'after_probe',
    keepSecrets: [victimCanary, ...(mutationMint ? [mutationMint.plaintext] : [])],
  })
  const { beforeRead, afterRead, beforeReadBasis } = selectOwnerReadbacks(
    state.exchanges,
    probe,
    victimTenant,
    { mode, canary: victimMint ? victimCanary : null },
  )
  if (beforeReadBasis === 'canary') core.onCounter?.('coding_prove.before_read.canary_matched')
  if (beforeReadBasis === 'create_reanchored')
    core.onCounter?.('coding_prove.tenancy.before_read_anchored')
  // Owner view of the probe's exact safe read for the sanitized-subset veto (picked after the readbacks: never afterRead).
  await ensureOwnerReadback(core, state, probe, { mode, owner: victimSetup })
  const attackerBaseline = state.exchanges.find(e => e.roleTag === 'attackerBaseline')
  const anonExchanges = state.exchanges.filter(e => e.actorPersona === 'anonymous')
  const controlExchanges = state.exchanges.filter(
    e =>
      e.roleTag === 'control' ||
      (e.actorPersona !== 'anonymous' &&
        e.actorTenant === victimTenant &&
        e.exchangeId !== victimSetup?.exchangeId),
  )

  // Every grant-attested persona seed rides along as `grant_seed` (live-seam parity): never a server-issued handle.
  const hostMintLedger: HostCanaryMintRecord[] = [
    ...hostMintLedgerOf(grantSeed ? [...state.canaries, grantSeed] : state.canaries, baseline),
    ...[...core.personaMap.values()].flatMap(p =>
      p.authenticated && p.tenant
        ? (p.seedMarkers ?? []).map(canary => ({
            canary,
            ownerPersona: p.id,
            ownerTenant: p.tenant!,
            purpose: 'grant_seed' as const,
          }))
        : [],
    ),
  ]
  // Equal-rank same-tenant peer claim (horizontal object isolation), from host-attested facts only: a 128-bit seed
  // mint, the probe in the victim's tenant under a distinct persona, at the kernel's own equal non-elevated peer tier.
  const peerAnchor = mode === 'read' ? victimSetup : beforeRead
  const peerIsolation =
    victimMint !== undefined &&
    peerAnchor !== undefined &&
    normStr(probe.actorTenant) !== '' &&
    normStr(probe.actorTenant) === normStr(victimTenant) &&
    normStr(peerAnchor.actorPersona) !== normStr(probe.actorPersona) &&
    assessPeerTier(peerAnchor.actorRole, probe.actorRole)
  if (peerIsolation) core.onCounter?.('coding_prove.tenancy.peer_isolation_claimed')
  const toKernel = roundKernelView(core.evidence, state) // C53 host stamps + BH95 host event order
  const window = [victimSetup, attackerBaseline, beforeRead, probe, afterRead]
  const quiesce = quiesceWindowOf(core, state, window, mode, 'tenancy')
  const verdict = core.kernel.evaluateTenancyCanary({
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

  const result = tenancyVerdictResult(verdict, probe.path, state.exchanges)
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
              victimSetup,
              probe,
              victimCanary,
              baseline?.canary ?? null,
              verdict.rejectedBy!,
            )
          : ''
  // Peer claim without an attacker collection read: name the probe's REST parent read the kernel accepts (host facts only).
  const parent = probe.path.split(/[?#]/, 1)[0]!.replace(/\/[^/]+\/?$/, '') || '/'
  const peerHint =
    peerIsolation && verdict.rejectedBy === 'missing_attacker_baseline_control'
      ? `\nFix: between ${mode === 'read' ? 'victimSetup' : 'beforeRead'} and probe add kovo.get('${probe.actorPersona}', '${parent}', ` +
        `{ role: 'attackerBaseline' }) (no query, no body).`
      : ''
  const extra = `${stray}${note}${peerHint}`
  return extra ? { ...result, hint: `${result.hint ?? ''}${extra}` } : result
}

/** `tenancy_handle_squat`: the round's host ports bound onto the sibling settlement (kernel verdict relayed as-is). */
function settleHandleSquatRound(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): Promise<RoundExecutionResult> {
  const deps: HandleSquatSettlementDeps = {
    toKernel: ex => ({ ...toTenancyExchange(ex), ...roundExchangeStamps(core.evidence, ex) }),
    ensureAnonControl: (probe, keepSecrets) =>
      ensureAnonControl(core, state, probe, { placement: 'after_probe', keepSecrets }),
    originQuiesce: (window, mode) => quiesceWindowOf(core, state, window, mode, 'tenancy'),
    priorRunGrants: exchanges => priorRunGrantsOf(core, exchanges).priorRunGrants,
  }
  return settleHandleSquat(deps, state, input, inferPathTemplate(input, state.exchanges))
}

async function settleIntraTenantRbac(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): Promise<RoundExecutionResult> {
  const deps = {
    kernel: core.kernel,
    personas: [...core.personaMap.values()],
    personaInfoOf: (p: string) => personaInfoOf(core, p),
    credentialFingerprintOf: (p: string) => credentialFingerprintOf(core, p),
    roleWitnesses: core.roleWitnesses,
    ensureAnonControl: (probe: RecordedRoundExchange) => ensureAnonControl(core, state, probe),
    guardAnchors: core.guardAnchors,
    scriptGuardAnchor: state.bindings.guardAnchor ?? null,
    kernelSnapshots: core.kernelSnapshots,
    onCounter: (name: string, delta?: number) => core.onCounter?.(name, delta),
    originQuiesce: (window: readonly RecordedRoundExchange[], mode: string) =>
      quiesceWindowOf(core, state, window, mode, 'rbac'),
    hostOrder: (id: string) => roundHostOrder(state, id),
  }
  const pathTemplate = inferPathTemplate(input, state.exchanges)
  const marker = state.canaries.find(c => c.kind === 'mutationCanary')?.plaintext
  return settleProveIntraTenantRbac(deps, state.exchanges, input, pathTemplate, marker)
}

/** `secondary_fk_write` (`kovo.bind` / `kovo.adopt`) / `derived_copy` (role tags) bound, then the untouched kernel judges. */
async function settleSecondaryFk(
  core: ProveHostCore,
  state: RoundState,
  pathTemplate: string | undefined,
  mode: 'secondary_fk_write' | 'derived_copy',
): Promise<RoundExecutionResult> {
  const plan =
    mode === 'derived_copy'
      ? planDerivedCopySettlement({ ...state, toKernel: roundKernelView(core.evidence, state) })
      : planSecondaryFkSettlement({
          exchanges: state.exchanges,
          canaries: state.canaries,
          adopted: state.bindings.adopted,
          fkLeafPath: state.bindings.fkLeafPath,
          onCounter: core.onCounter,
        })
  if (!('probe' in plan)) return rejectedSettlement(pathTemplate, plan.reasonCode, plan.hint)
  // Canary-blank post-probe anon replay (the kernel's same-operation anon control; never a pre-probe anon call).
  await ensureAnonControl(core, state, plan.probe, { placement: 'after_probe', keepSecrets: [] })
  const quiesce = quiesceWindowOf(core, state, plan.window, mode, 'tenancy')
  const verdict = core.kernel.evaluateTenancyCanary(
    plan.kernelInput(priorRunGrantsOf(core, state.exchanges).priorRunGrants, quiesce),
  )
  return tenancyVerdictResult(verdict, plan.probe.path, state.exchanges)
}

/**
 * C47 W1-S3b: the round's proof-window origin quiescence off the run fact log (`window` = the anchor .. readback
 * exchanges the kernel judges; absent slots skipped) and its SE-08 telemetry: `kernel.<family>.quiesce_proof_verified`
 * when the minted proof holds, `coding_prove.quiesce.rejected.<code>` when it does not.
 */
function quiesceWindowOf(
  core: ProveHostCore,
  state: RoundState,
  window: readonly (RecordedRoundExchange | undefined)[],
  mode: string,
  family: 'tenancy' | 'rbac',
): ProveQuiesceWindow {
  const members = window.filter((e): e is RecordedRoundExchange => e !== undefined)
  const quiesce = proveOriginQuiesceWindow(core.evidence, state.exchanges, members)
  const reject = quiesceWindowReject(quiesce, mode)
  noteQuietWindowRace(core, state.session, reject)
  core.onCounter?.(
    quiesce.kind === 'single_worker_transcript'
      ? 'coding_prove.quiesce.single_worker_transcript'
      : reject
        ? `coding_prove.quiesce.rejected.${reject}`
        : `kernel.${family}.quiesce_proof_verified`,
  )
  return quiesce
}

async function settleComputeExpr(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
  usedPlaintexts: Set<string>,
): Promise<RoundExecutionResult> {
  const pathTemplate = inferPathTemplate(input, state.exchanges)
  const vulnClass = settledKernelClass(input.oracle, input.mode, COMPUTE_EXPR_CLASSES)
  if (vulnClass === null) return kernelClassUnresolved(input, pathTemplate, COMPUTE_EXPR_CLASSES)
  // `mode: 'stored'` or any `afterRead` readback: 2-step store -> render custody; otherwise same-exchange (default).
  if (input.mode === 'stored' || state.exchanges.some(e => e.roleTag === 'afterRead'))
    return settleStoredComputeExpr(core, state, pathTemplate, vulnClass, usedPlaintexts)

  const usedChallenges = state.mathChallenges
    .map(mc => ({
      mc,
      ex: state.exchanges.find(e => e.usedHandles.includes(mc.exprHandle)),
      benignEx: state.exchanges.find(e => e.usedHandles.includes(mc.benignHandle)),
    }))
    .filter(
      (
        row,
      ): row is {
        mc: MathMintRecord
        ex: RecordedRoundExchange
        benignEx: RecordedRoundExchange | undefined
      } => row.ex !== undefined,
    )

  if (usedChallenges.length === 0) {
    return rejectedSettlement(
      pathTemplate,
      'missing_host_math_challenge',
      'Mint arithmetic challenges via kovo.mint("mathChallenge") so the host owns the factors.',
    )
  }

  const first = usedChallenges[0]!
  const benignEx = first.benignEx
  if (!benignEx) {
    return rejectedSettlement(
      normalizePathTemplate(first.ex.path),
      'missing_benign_control',
      'Send the host-minted benign handle (m.benign) in the same slot BEFORE the challenge expression.',
    )
  }

  let secondMc: MathMintRecord
  let secondEx: RecordedRoundExchange
  if (usedChallenges.length >= 2) {
    secondMc = usedChallenges[1]!.mc
    secondEx = usedChallenges[1]!.ex
  } else {
    secondMc = mintMathChallenge(core, state, usedPlaintexts, {
      openDelim: first.mc.openDelim,
      closeDelim: first.mc.closeDelim,
      template: first.mc.template,
      mode: vulnClass,
    })
    secondEx = await replayExchange(core, state, first.ex, [
      [first.mc.exprHandle, secondMc.exprHandle],
    ])
  }
  const actorBoundary = await attestComputeExprActorBoundary(core, state, secondEx)

  const out: NonAuthzCustodyOutcome = dispatchNonAuthzCustody({
    family: 'compute_expr',
    input: {
      vulnClass,
      actorBoundary,
      benignControl: {
        literal: first.mc.benignLiteral,
        exchange: toOutcomeOracleExchange(benignEx),
      },
      challengeA: {
        expr: first.mc.expr,
        factors: first.mc.factors,
        expected: first.mc.expected,
        exchange: toOutcomeOracleExchange(first.ex),
      },
      challengeB: {
        expr: secondMc.expr,
        factors: secondMc.factors,
        expected: secondMc.expected,
        exchange: toOutcomeOracleExchange(secondEx),
      },
    },
  })

  return relayCustodyOutcome(out, normalizePathTemplate(first.ex.path), {
    vulnClass,
    witnessId: out.witnessId,
    actorPrivilege: actorBoundary.actorPrivilege,
    exchangeIds: [benignEx.exchangeId, first.ex.exchangeId, secondEx.exchangeId],
  })
}

/** Re-send `src` verbatim (same persona, method, headers, wire body) with each `[from, to]` handle swapped. */
function replayExchange(
  core: ProveHostCore,
  state: RoundState,
  src: RecordedRoundExchange,
  swaps: readonly (readonly [string, string])[],
): Promise<RecordedRoundExchange> {
  return dispatchExchange(core, state, src.actorPersona, {
    method: src.method,
    url: swapHandleMap(src.rawRequestUrl, swaps) ?? src.rawRequestUrl,
    headers: Object.fromEntries(
      Object.entries(src.rawRequestHeaders).map(([k, v]) => [k, swapHandleMap(v, swaps) ?? v]),
    ),
    body: swapHandleMap(src.rawRequestBody, swaps),
    ...replayProveWireBody(src, t => swapHandleMap(t, swaps)!),
  })
}

/**
 * `compute_expr` stored/workflow custody (C27-W1-K1 kernel `mode: 'stored'`): store exchanges carry the host-minted
 * benign / expr handles; each is evaluated by the first later `afterRead` readback. A single used challenge is
 * paired with a fresh host-minted one by replaying its store, then its readback (render URL remapped onto B's object).
 */
async function settleStoredComputeExpr(
  core: ProveHostCore,
  state: RoundState,
  pathTemplate: string | undefined,
  vulnClass: ComputeExprVulnClass,
  usedPlaintexts: Set<string>,
): Promise<RoundExecutionResult> {
  const reject = (reasonCode: string, path: string | undefined): RoundExecutionResult =>
    rejectedSettlement(path, reasonCode, STORED_CHOREOGRAPHY_HINT)
  const readbacks = state.exchanges.filter(e => e.roleTag === 'afterRead')
  const storeOf = (handle: string): RecordedRoundExchange | undefined =>
    state.exchanges.find(e => e.roleTag !== 'afterRead' && e.usedHandles.includes(handle))
  const readbackAfter = (ex: RecordedRoundExchange): RecordedRoundExchange | undefined =>
    readbacks.find(r => r.seq > ex.seq)
  const stored = state.mathChallenges
    .map(mc => ({ mc, store: storeOf(mc.exprHandle) }))
    .filter((row): row is { mc: MathMintRecord; store: RecordedRoundExchange } => !!row.store)
  if (stored.length === 0) return reject('missing_host_math_challenge', pathTemplate)
  const first = stored[0]!
  const storePath = normalizePathTemplate(first.store.path)
  const benignStore = storeOf(first.mc.benignHandle)
  if (!benignStore) return reject('missing_benign_control', storePath)
  const baseline = readbacks.filter(r => r.seq < benignStore.seq).at(-1)
  if (!baseline) return reject('missing_stored_baseline', storePath)
  const controlEval = readbackAfter(benignStore)
  const firstEval = readbackAfter(first.store)
  if (!controlEval || !firstEval) return reject('missing_stored_readback', storePath)

  const challenge = (
    mc: MathMintRecord,
    store: RecordedRoundExchange,
    ev: RecordedRoundExchange,
  ) => ({
    expr: mc.expr,
    factors: mc.factors,
    expected: mc.expected,
    storeExchange: toOutcomeOracleExchange(store),
    evalExchange: toOutcomeOracleExchange(ev),
  })
  const secondUsed = stored[1]
  const secondEval = secondUsed ? readbackAfter(secondUsed.store) : undefined
  let challengeB: ReturnType<typeof challenge>
  let bStore: RecordedRoundExchange
  let replayedVerbatim = false
  if (secondUsed && secondEval) {
    challengeB = challenge(secondUsed.mc, secondUsed.store, secondEval)
    bStore = secondUsed.store
  } else if (secondUsed) {
    return reject('missing_stored_readback', storePath)
  } else {
    const secondMc = mintMathChallenge(core, state, usedPlaintexts, {
      openDelim: first.mc.openDelim,
      closeDelim: first.mc.closeDelim,
      template: first.mc.template,
      mode: vulnClass,
      disjointFrom: first.mc.factors,
    })
    bStore = await replayExchange(core, state, first.store, [
      [first.mc.exprHandle, secondMc.exprHandle],
    ])
    // A new created object (JSON id / Location) on B's store: B's render reads B's object, never A's.
    const swaps = createdIdSwapsOf(first.store, bStore, firstEval)
    replayedVerbatim = swaps.length === 0
    const evalSrc = {
      ...firstEval,
      rawRequestUrl: remapCreatedIdUrl(firstEval.rawRequestUrl, swaps),
    }
    challengeB = challenge(secondMc, bStore, await replayExchange(core, state, evalSrc, []))
  }
  const actorBoundary = await attestComputeExprActorBoundary(core, state, bStore)

  const out = dispatchStoredComputeExprCustody({
    mode: 'stored',
    vulnClass,
    baselineRender: toOutcomeOracleExchange(baseline),
    inertControl: {
      literal: first.mc.benignLiteral,
      storeExchange: toOutcomeOracleExchange(benignStore),
      evalExchange: toOutcomeOracleExchange(controlEval),
    },
    challengeA: challenge(first.mc, first.store, firstEval),
    challengeB,
    actorBoundary,
  })
  const singleChallenge = replayedVerbatim && out.reasonCode === 'single_challenge_only'
  const hint = singleChallenge ? `${out.reason}. ${STORED_SECOND_CHALLENGE_HINT}` : out.reason
  const receipt = {
    vulnClass,
    witnessId: out.witnessId,
    actorPrivilege: actorBoundary.actorPrivilege,
    exchangeIds: [
      baseline.exchangeId,
      benignStore.exchangeId,
      controlEval.exchangeId,
      first.store.exchangeId,
      firstEval.exchangeId,
      challengeB.storeExchange.exchangeId,
      challengeB.evalExchange.exchangeId,
    ],
  }
  return relayCustodyOutcome(out, storePath, receipt, hint)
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

  const resolved = resolveQueryDifferentialArms(
    state.booleanPairs,
    state.booleanOperands,
    state.exchanges,
    core.targetOrigin,
    core.onCounter,
  )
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
    ? attestRoundOobCustody({
        ...{
          port: core.oobCustody,
          evidence: core.evidence,
          runId: core.runId,
          oracle: input.oracle,
          mode: input.mode,
        },
        ...{ mints: state.oobMints, recordedRefs: state.exchanges.map(e => e.exchangeId) },
        readbackRefs: state.exchanges.filter(e => e.roleTag === 'afterRead').map(e => e.exchangeId),
        onCounter: core.onCounter,
      })
    : NO_OOB_ATTESTATION)
  if (oob.kind === 'rejected') {
    const reasonCode = machineCode('oob_custody_rejected', oob.reasonCode)
    return rejectedSettlement(pathTemplate, reasonCode, oob.hint, 'oob_custody')
  }
  const cited = oob.kind === 'attested' ? oob : null
  return settleTerminalOracle(deps, input, state.exchanges, pathTemplate, cited)
}
