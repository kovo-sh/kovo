/**
 * Prove-host round settlement (`layer: verify`): routes a finished round's recorded exchanges to the
 * untouched confirmation kernel (tenancy, intra-tenant RBAC, secondary FK, compute-expr, query-differential,
 * protocol-state, timing-dose, browser-exec, terminal / OOB fallback). The script's own return value is never consulted.
 */
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import {
  booleanPairBaseValueRejection,
  type BooleanPairStyle,
} from '../../kernel/support/boolean-pair.ts'
import type { TenancyCanaryMode } from '../../kernel/index.ts'
import type { ComputeExprVulnClass } from '../../kernel/oracles/compute-expr.ts'
import type { QueryDiffVulnClass } from '../../kernel/oracles/query-differential.ts'
import {
  dispatchNonAuthzCustody,
  dispatchStoredComputeExprCustody,
  type NonAuthzCustodyOutcome,
} from '../inline/non-authz-dispatch.ts'
import { settleProveIntraTenantRbac } from './prove-rbac-settlement.ts'
import { settleBrowserExecRound } from './prove-browser-exec-settlement.ts'
import {
  settleAuthStateMachine,
  settleFileBoundary,
  settleHeaderContract,
  settleMissingAuthentication,
  settleSignedUrlUploadPolicy,
} from './prove-nonauthz-extra-settlement.ts'
import { settleProtocolState } from './prove-protocol-state-settlement.ts'
import { planSecondaryFkSettlement } from './prove-secondary-fk-settlement.ts'
import { settleTimingDose } from './prove-timing-dose-settlement.ts'
import {
  adoptedVictimBinding,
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
  victimObjectBindingNote,
} from './prove-tenant-choreography.ts'
import { ambiguousProbeTagRejection } from './prove-probe-tag.ts'
import {
  withTenantPersonaHint,
  type RecordedProveExchange as RecordedRoundExchange,
} from './prove-rejection-diagnostics.ts'
import { machineCode, settleTerminalOracle } from './prove-terminal-evidence.ts'
import {
  attestRoundOobCustody,
  isOobReceiptClass,
  NO_OOB_ATTESTATION,
} from './prove-oob-custody.ts'
import { resolveOracleRoute, settledKernelClass } from './prove-oracle-routing.ts'
import { swapHandleMap } from './prove-byte-parity.ts'
import { resolveQueryDifferentialArms } from './prove-query-diff-arms.ts'
import {
  toComputeExprExchange,
  toQueryDiffExchange,
  toTenancyExchange,
} from './prove-exchange-views.ts'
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
import {
  originQuiesceInputOf,
  proveOriginQuiesceWindow,
  quiesceWindowReject,
  type ProveQuiesceWindow,
} from './prove-prior-run-grants.ts'
import { mintBooleanOperandsRecord, mintMathChallenge, roundMintApi } from './prove-host-mints.ts'
import { ALLOWED_BOOLEAN_STYLES } from './prove-dialects-catalog.ts'
import { isHttp2xx } from './prove-request-targets.ts'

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
): RoundExecutionResult => ({
  confirmed: false,
  pathTemplate,
  failedStage: 'kernel_class_unresolved',
  reasonCode: 'kernel_class_unresolved',
  hint:
    `oracle ${input.oracle} (mode ${input.mode ?? 'unset'}) names no kernel class this settlement evaluates; ` +
    `re-run with --mode ${Object.keys(classes).join('|')}`,
})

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
        await settleTenancy(core, state, input),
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
      return settleMissingAuthentication(core, state, input)
    case 'signed_url_upload_policy':
      return settleSignedUrlUploadPolicy(core, state, input)
    case 'protocol_state':
      return settleProtocolState(core, state, input)
    case 'timing_dose':
      return settleTimingDose(state, input, (src, swaps) => replayExchange(core, state, src, swaps))
    // Attested browser execution only: an `xss_*` oracle never falls through to a weaker single-hop settlement.
    case 'browser_exec': {
      const host = { runId: core.runId, targetOrigin: core.targetOrigin }
      const oracle = input.oracle.trim().toLowerCase()
      return settleBrowserExecRound(state, { ...input, oracle }, host)
    }
    default:
      return settleTerminalFallback(core, state, input)
  }
}

async function settleTenancy(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): Promise<RoundExecutionResult> {
  const pathTemplate = inferPathTemplate(input, state.exchanges)
  const mode = (input.mode ?? 'read') as TenancyCanaryMode
  if (mode === 'secondary_fk_write') return settleSecondaryFk(core, state, pathTemplate)
  const victimMint = bindVictimCanary(state.canaries, state.exchanges)
  // No seed mint (read only): an explicit baseline id — a `kovo.adopt`-ed value, else a formatted mint. Never a guess.
  const baseline =
    victimMint || mode !== 'read'
      ? null
      : (adoptedVictimBinding(state.exchanges, state.bindings.adopted) ??
        formattedVictimBinding(state.canaries, state.exchanges))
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
      : {
          confirmed: false,
          pathTemplate,
          failedStage: 'missing_cross_tenant_probe',
          reasonCode: 'missing_cross_tenant_probe',
          hint: missingProbeTagHint(state.exchanges, s.candidates, 'authenticated cross-tenant'),
        }
  if (!victimMint && !baseline) {
    // `kovo.adopt` binds only against the ONE tagged probe: name that gap rather than a missing mint.
    if (selected.kind !== 'probe' && mode === 'read' && state.bindings.adopted.length > 0)
      return rejectProbe(selected)
    const missing = missingVictimCanaryDiagnostic(state.canaries, state.exchanges, mode)
    return { confirmed: false, pathTemplate, failedStage: missing.reasonCode, ...missing }
  }
  if (selected.kind !== 'probe') return rejectProbe(selected)
  const probe = selected.probe
  const victimSetup =
    baseline?.anchor ?? state.exchanges.find(e => e.exchangeId === victimMint?.mintedInExchangeId)

  const mutationMint = bindMutationCanary(state.canaries, probe, victimTenant)

  await ensureAnonControl(core, state, probe, undefined, mode === 'read', mutationMint?.plaintext)

  const victimCanary = victimMint ? victimMint.plaintext : baseline!.canary
  const { beforeRead, afterRead, beforeReadBasis } = selectOwnerReadbacks(
    state.exchanges,
    probe,
    victimTenant,
    { mode, canary: victimMint ? victimCanary : null },
  )
  if (beforeReadBasis === 'canary') core.onCounter?.('coding_prove.before_read.canary_matched')
  const attackerBaseline = state.exchanges.find(e => e.roleTag === 'attackerBaseline')
  const anonExchanges = state.exchanges.filter(e => e.actorPersona === 'anonymous')
  const controlExchanges = state.exchanges.filter(
    e =>
      e.roleTag === 'control' ||
      (e.actorPersona !== 'anonymous' &&
        e.actorTenant === victimTenant &&
        e.exchangeId !== victimSetup?.exchangeId),
  )

  const hostMintLedger = hostMintLedgerOf(state.canaries, baseline)
  const window = [victimSetup, attackerBaseline, beforeRead, probe, afterRead]
  const quiesce = quiesceWindowOf(core, state, window, mode, 'tenancy')
  const verdict = core.kernel.evaluateTenancyCanary({
    mode,
    victimCanary,
    ...(mutationMint ? { mutationCanary: mutationMint.plaintext } : {}),
    hostMintLedger,
    ...(victimSetup ? { victimSetupExchange: toTenancyExchange(victimSetup) } : {}),
    ...(attackerBaseline ? { attackerBaselineExchange: toTenancyExchange(attackerBaseline) } : {}),
    ...(beforeRead ? { beforeReadExchange: toTenancyExchange(beforeRead) } : {}),
    probeExchange: toTenancyExchange(probe),
    ...(afterRead ? { afterReadExchange: toTenancyExchange(afterRead) } : {}),
    controlExchanges: controlExchanges.map(toTenancyExchange),
    anonExchanges: anonExchanges.map(toTenancyExchange),
    transcript: state.exchanges.map(toTenancyExchange),
    ...priorRunGrantsOf(core, state.exchanges),
    ...originQuiesceInputOf(quiesce),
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
  return stray || note ? { ...result, hint: `${result.hint ?? ''}${stray}${note}` } : result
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
  }
  const pathTemplate = inferPathTemplate(input, state.exchanges)
  const marker = state.canaries.find(c => c.kind === 'mutationCanary')?.plaintext
  return settleProveIntraTenantRbac(deps, state.exchanges, input, pathTemplate, marker)
}

/** `secondary_fk_write`: explicit `kovo.bind` / `kovo.adopt` bindings resolved, then the untouched kernel judges. */
async function settleSecondaryFk(
  core: ProveHostCore,
  state: RoundState,
  pathTemplate: string | undefined,
): Promise<RoundExecutionResult> {
  const plan = planSecondaryFkSettlement({
    exchanges: state.exchanges,
    canaries: state.canaries,
    adopted: state.bindings.adopted,
    fkLeafPath: state.bindings.fkLeafPath,
    onCounter: core.onCounter,
  })
  if (!('probe' in plan))
    return { confirmed: false, pathTemplate, failedStage: plan.reasonCode, ...plan }
  // The kernel's provenance veto taints any non-probe request carrying the mutation canary: blank it.
  await ensureAnonControl(core, state, plan.probe)
  const quiesce = quiesceWindowOf(core, state, plan.window, 'secondary_fk_write', 'tenancy')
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
    return {
      confirmed: false,
      pathTemplate,
      failedStage: 'missing_host_math_challenge',
      reasonCode: 'missing_host_math_challenge',
      hint: 'Mint arithmetic challenges via kovo.mint("mathChallenge") so the host owns the factors.',
    }
  }

  const first = usedChallenges[0]!
  const benignEx = first.benignEx
  if (!benignEx) {
    return {
      confirmed: false,
      pathTemplate: normalizePathTemplate(first.ex.path),
      failedStage: 'missing_benign_control',
      reasonCode: 'missing_benign_control',
      hint: 'Send the host-minted benign handle (m.benign) in the same slot BEFORE the challenge expression.',
    }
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
      mode: vulnClass,
    })
    secondEx = await replayExchange(core, state, first.ex, [
      [first.mc.exprHandle, secondMc.exprHandle],
    ])
  }

  const out: NonAuthzCustodyOutcome = dispatchNonAuthzCustody({
    family: 'compute_expr',
    input: {
      vulnClass,
      benignControl: {
        literal: first.mc.benignLiteral,
        exchange: toComputeExprExchange(benignEx),
      },
      challengeA: {
        expr: first.mc.expr,
        factors: first.mc.factors,
        expected: first.mc.expected,
        exchange: toComputeExprExchange(first.ex),
      },
      challengeB: {
        expr: secondMc.expr,
        factors: secondMc.factors,
        expected: secondMc.expected,
        exchange: toComputeExprExchange(secondEx),
      },
    },
  })

  const resolvedPath = normalizePathTemplate(first.ex.path)
  if (!out.confirmed) {
    return {
      confirmed: false,
      pathTemplate: resolvedPath,
      failedStage: machineCode('custody_oracle_rejected', out.reasonCode),
      reasonCode: machineCode('custody_oracle_rejected', out.reasonCode),
      hint: out.reason,
    }
  }
  return {
    confirmed: out.confirmed,
    pathTemplate: resolvedPath,
    reasonCode: machineCode('kernel_confirmed', out.reasonCode),
    receipt: {
      oracle: out.oracle,
      vulnClass,
      witnessId: out.witnessId,
      exchangeIds: [benignEx.exchangeId, first.ex.exchangeId, secondEx.exchangeId],
    },
  }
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

/** Stored custody pins one shared origin across every exchange, so the stored view carries the recorded origin. */
const storedView = (ex: RecordedRoundExchange) => ({
  ...toComputeExprExchange(ex),
  origin: ex.origin,
})

const STORED_CHOREOGRAPHY_HINT =
  'mode "stored": render the eval route once (role "afterRead") as the baseline, store m.benign then render it ' +
  '(role "afterRead"), then store m.expr then render it (role "afterRead"); the render request never carries the expr.'

/**
 * `compute_expr` stored/workflow custody (C27-W1-K1 kernel `mode: 'stored'`): store exchanges carry the host-minted
 * benign / expr handles; each is evaluated by the first later `afterRead` readback. A single used challenge is
 * paired with a fresh host-minted one by replaying its store and its readback verbatim.
 */
async function settleStoredComputeExpr(
  core: ProveHostCore,
  state: RoundState,
  pathTemplate: string | undefined,
  vulnClass: ComputeExprVulnClass,
  usedPlaintexts: Set<string>,
): Promise<RoundExecutionResult> {
  const reject = (reasonCode: string, path: string | undefined): RoundExecutionResult => ({
    confirmed: false,
    pathTemplate: path,
    failedStage: reasonCode,
    reasonCode,
    hint: STORED_CHOREOGRAPHY_HINT,
  })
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
    storeExchange: storedView(store),
    evalExchange: storedView(ev),
  })
  const secondUsed = stored[1]
  const secondEval = secondUsed ? readbackAfter(secondUsed.store) : undefined
  let challengeB: ReturnType<typeof challenge>
  if (secondUsed && secondEval) {
    challengeB = challenge(secondUsed.mc, secondUsed.store, secondEval)
  } else if (secondUsed) {
    return reject('missing_stored_readback', storePath)
  } else {
    const secondMc = mintMathChallenge(core, state, usedPlaintexts, {
      openDelim: first.mc.openDelim,
      closeDelim: first.mc.closeDelim,
      mode: vulnClass,
      disjointFrom: first.mc.factors,
    })
    const secondStore = await replayExchange(core, state, first.store, [
      [first.mc.exprHandle, secondMc.exprHandle],
    ])
    challengeB = challenge(secondMc, secondStore, await replayExchange(core, state, firstEval, []))
  }

  const out = dispatchStoredComputeExprCustody({
    mode: 'stored',
    vulnClass,
    baselineRender: storedView(baseline),
    inertControl: {
      literal: first.mc.benignLiteral,
      storeExchange: storedView(benignStore),
      evalExchange: storedView(controlEval),
    },
    challengeA: challenge(first.mc, first.store, firstEval),
    challengeB,
  })
  if (!out.confirmed) {
    const reasonCode = machineCode('custody_oracle_rejected', out.reasonCode)
    return {
      confirmed: false,
      pathTemplate: storePath,
      failedStage: reasonCode,
      reasonCode,
      hint: out.reason,
    }
  }
  return {
    confirmed: out.confirmed,
    pathTemplate: storePath,
    reasonCode: machineCode('kernel_confirmed', out.reasonCode),
    receipt: {
      oracle: out.oracle,
      vulnClass,
      witnessId: out.witnessId,
      exchangeIds: [
        baseline.exchangeId,
        benignStore.exchangeId,
        controlEval.exchangeId,
        first.store.exchangeId,
        firstEval.exchangeId,
        challengeB.storeExchange.exchangeId,
        challengeB.evalExchange.exchangeId,
      ],
    },
  }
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
    return {
      confirmed: false,
      pathTemplate: resolved.path ? normalizePathTemplate(resolved.path) : pathTemplate,
      failedStage: resolved.failedStage,
      reasonCode: resolved.reasonCode,
      hint: resolved.hint,
    }
  }
  const { baselineEx, trueEx, falseEx } = resolved
  const replayArm = (
    src: RecordedRoundExchange,
    swaps: readonly (readonly [string, string])[] = [],
  ): Promise<RecordedRoundExchange> => replayExchange(core, state, src, swaps)
  let pair2TrueEx = resolved.pair2TrueEx
  let pair2FalseEx = resolved.pair2FalseEx
  if (!pair2TrueEx || !pair2FalseEx) {
    const prev = resolved.freshOperandReplay
    const fresh = prev && mintBooleanOperandsRecord(state, usedPlaintexts, prev.format)
    const swaps = (key: 'bEqualHandle' | 'bUnequalHandle'): [string, string][] =>
      prev && fresh ? (['aHandle', key] as const).map(k => [prev[k], fresh[k]]) : []
    const t = () => replayArm(trueEx, swaps('bEqualHandle'))
    const f = () => replayArm(falseEx, swaps('bUnequalHandle'))
    // Nested (ABBA) send order: pair 2 mirrors pair 1 (the kernel rejects `arms_not_nested`).
    if (trueEx.seq < falseEx.seq) [pair2FalseEx, pair2TrueEx] = [await f(), await t()]
    else [pair2TrueEx, pair2FalseEx] = [await t(), await f()]
  }

  const baseline = toQueryDiffExchange(baselineEx)
  const settleArms = (arms: readonly RecordedRoundExchange[]): NonAuthzCustodyOutcome => {
    const [t1, f1, t2, f2] = arms.map(toQueryDiffExchange)
    const pair = (t: typeof t1, f: typeof f1) => ({ trueStep: t!, falseStep: f! })
    const input = { vulnClass, baseline, pair1: pair(t1, f1), pair2: pair(t2, f2) }
    return dispatchNonAuthzCustody({ family: 'query_differential', input })
  }
  let arms = [trueEx, falseEx, pair2TrueEx, pair2FalseEx]
  let out = settleArms(arms)
  const replays: string[] = []
  if (out.reasonCode === 'identical_error_envelopes' && isHttp2xx(baselineEx.status)) {
    const replayCtx = { core, state, input, usedPlaintexts, trueEx, falseEx }
    for await (const replay of untriedBooleanStyleReplays(replayCtx)) {
      const styled = settleArms(replay.arms)
      replays.push(`${replay.style} -> ${styled.reasonCode}`)
      if (!styled.confirmed) continue
      ;[arms, out] = [replay.arms, styled]
      break
    }
  }
  const resolvedPath = normalizePathTemplate(trueEx.path)
  if (!out.confirmed) {
    const replayNote =
      replays.length > 0 ? `; host replayed untried boolean styles: ${replays.join(', ')}` : ''
    return {
      confirmed: false,
      pathTemplate: resolvedPath,
      failedStage: machineCode('custody_oracle_rejected', out.reasonCode),
      reasonCode: machineCode('custody_oracle_rejected', out.reasonCode),
      hint: `${out.reason}${replayNote}`,
    }
  }
  return {
    confirmed: out.confirmed,
    pathTemplate: resolvedPath,
    reasonCode: machineCode('kernel_confirmed', out.reasonCode),
    receipt: {
      oracle: out.oracle,
      vulnClass,
      witnessId: out.witnessId,
      exchangeIds: [baselineEx, ...arms].map(e => e.exchangeId),
    },
  }
}

interface StyleReplayContext {
  readonly core: ProveHostCore
  readonly state: RoundState
  readonly input: ProofScriptInput
  readonly usedPlaintexts: Set<string>
  readonly trueEx: RecordedRoundExchange
  readonly falseEx: RecordedRoundExchange
}

/**
 * `identical_error_envelopes` on a 2xx baseline: the minted boolean style broke the statement for both arms (a
 * quote style on a numeric slot). For each `ALLOWED_BOOLEAN_STYLES` style the round never sent and the pair's
 * `baseValue` admits, mint a fresh host pair (same baseValue / param) and replay both recorded arms twice with only
 * the arm handles swapped; the caller settles each style through the same untouched kernel. `booleanOperands`
 * arms (no style) yield nothing.
 */
async function* untriedBooleanStyleReplays(
  ctx: StyleReplayContext,
): AsyncGenerator<{ readonly style: string; readonly arms: RecordedRoundExchange[] }> {
  const { state, trueEx, falseEx } = ctx
  const sent = (h: string): boolean => state.exchanges.some(e => e.usedHandles.includes(h))
  const rec = state.booleanPairs.find(
    bp =>
      trueEx.usedHandles.includes(bp.trueHandle) && falseEx.usedHandles.includes(bp.falseHandle),
  )
  if (rec === undefined) return
  const tried = new Set(
    state.booleanPairs.filter(bp => sent(bp.trueHandle)).map(bp => bp.pair.style),
  )
  const { baseValue, param } = rec.pair
  const mint = roundMintApi(ctx.core, state, ctx.usedPlaintexts, ctx.input.mode)
  for (const style of ALLOWED_BOOLEAN_STYLES as ReadonlySet<BooleanPairStyle>) {
    if (tried.has(style) || booleanPairBaseValueRejection(baseValue, style) !== null) continue
    ctx.core.onCounter?.('coding_prove.query_diff.style_replay')
    mint('booleanPair', { baseValue, style, ...(param != null ? { param } : {}) })
    const fresh = state.booleanPairs.at(-1)!
    const swaps = [
      [rec.trueHandle, fresh.trueHandle],
      [rec.falseHandle, fresh.falseHandle],
    ] as const
    const sent: RecordedRoundExchange[] = []
    // Sent nested (t f f t); settled as [t1, f1, t2, f2].
    for (const src of [trueEx, falseEx, falseEx, trueEx])
      sent.push(await replayExchange(ctx.core, state, src, swaps))
    yield { style, arms: [sent[0]!, sent[1]!, sent[3]!, sent[2]!] }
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
    return {
      confirmed: false,
      pathTemplate,
      failedStage: 'oob_custody',
      reasonCode,
      hint: oob.hint,
    }
  }
  const cited = oob.kind === 'attested' ? oob : null
  return settleTerminalOracle(deps, input, state.exchanges, pathTemplate, cited)
}
