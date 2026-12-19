/**
 * Gate-6 lab trial (split from `patch-workflow.ts`): the per-run-locked trial (composite multi-hop chain, stored
 * prove script via `retestProveScript` with fresh mints, or single replay spec), its mandatory unpatched control, the
 * benign baseline caller replayed BEFORE and AFTER the patch (which alone decides Gate 4 caller compatibility), and the
 * fail-closed workspace / container rollback. Baseline synthesis and the per-run lock stay facade-owned behind
 * `PatchWorkflowHostPort`; the author repair loop lives in `patch-workflow-repair-loop.ts`.
 */
import { randomUUID } from 'node:crypto'
import { existsSync, mkdtempSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import type { Finding } from '../../domain.ts'
import { PATCH_AUTHOR_BUDGETS } from '../core/budgets/run-safety-budgets-patch-author.ts'
import { applyUnifiedDiffToDirectory } from '../lab-runner.ts'
import {
  copyTreeCow,
  repoStageDetail,
  resolveKovoTmpDir,
} from '../runtime/lab/lab-runner-repo-sandbox.ts'
import { redact } from '../redact.ts'
import { invertUnifiedDiff, parseUnifiedDiff } from '../unified-diff.ts'
import type { PersistedProveArtifact } from '../verify/coding-prove/prove-artifact.ts'
import { retestProveScript } from '../verify/coding-prove/retest-prove-script.ts'
import { retestReplaySpec } from '../verify/replay/replay-verifier.ts'
import {
  evaluateGate6BaselineDecision,
  settleGate6TrialOutcome,
  type Gate6BaselineDecision,
  type Gate6BaselineOutcome,
  type Gate6BaselineReasonCode,
} from './patch-workflow-gate6-baseline.ts'
import { retestCompositeChainPatch } from './patch-workflow-composite.ts'
import { gate6ProveRetestDeps, loadGate6ProveArtifact } from './patch-workflow-gate6-prove.ts'
import {
  buildIdentityDiffForDir,
  computeCompositeRetestProofDigest,
  hasValidCompositeProofDigest,
  restoreWorkspaceSnapshot,
  workspaceMatchesBackupForPaths,
} from './patch-workflow-git.ts'
import {
  persistProposalGate6CompositeArtifact,
  resolvePersistedCompositeProofForGate6,
} from './patch-workflow-persist.ts'
import {
  hostParsedRepoRelPath,
  patchWorkflowHost,
  type BrokerCompositeReplayContext,
  type CallerCompatibility,
  type CompositePatchRetestProof,
  type CompositePatchRetestVerdict,
  type DynamicRetestVerdict,
  type PatchAuthorOutput,
  type PatchGateResult,
  type PatchLabRetestContext,
  type PatchStatus,
  type PatchWorkflowParams,
  type RepoRelPath,
  type SynthesizedBaselineCaller,
} from './patch-workflow-types.ts'

/**
 * A Gate-6 trial's settled reason: the pure baseline decision, or `rollback_desync` when the lab / workspace could not be
 * restored afterwards (an environment outcome no re-authored patch can repair; it overrides the decision).
 */
export type Gate6TrialReasonCode = Gate6BaselineReasonCode | 'rollback_desync'

/** Mutable Gate-4/6 verdict state shared by the trial stages; folded into the proposal at the end. */
export interface Gate6State {
  finalStatus: PatchStatus
  callerCompatibility: CallerCompatibility
  /** The settled decision's reason (absent when the trial errored or never decided). */
  reasonCode?: Gate6TrialReasonCode
  dynamicRetestVerdict: DynamicRetestVerdict
  dynamicRetestSummary?: string
  patchBrokeHopId?: string | null
  compositeVerdict?: CompositePatchRetestVerdict | null
  compositeRetestProof?: CompositePatchRetestProof
  labRevision?: string
  gates: PatchGateResult[]
}

/** Host-side scratch / backup workspace for one Gate-6 trial, and what the rollback must restore. */
interface Gate6Workspace {
  sanitizedRepoDir: string | undefined
  scratchDir: string | null
  backupDir: string | null
  rebuildSucceeded: boolean
  touchedPaths: RepoRelPath[]
}

/** Inputs shared by every Gate-6 trial stage. */
interface Gate6Trial {
  params: PatchWorkflowParams
  lr: PatchLabRetestContext
  authorOutput: PatchAuthorOutput
  proposalId: string
  st: Gate6State
  ws: Gate6Workspace
  /** The benign baseline caller resolved once per trial and replayed before + after the patch. */
  baseline: SynthesizedBaselineCaller | null
  baselineBefore: BaselineProbe | null
  /** The pure Gate-4/6 decision's outcome once one was applied (`null` before any decision or after an error). */
  decided: Gate6BaselineOutcome | null
}

interface BaselineProbe {
  readonly status: number | null
  readonly healthy: boolean
  /** Transport error text when the probe got no HTTP response at all (`null` once any status came back). */
  readonly probeError: string | null
}

/** Derive Gate-6 `envelopeTrust` cleanly (H-5): explicit override > DB verification when replaySpecId claimed > host_persisted. */
export function deriveGate6EnvelopeTrust(
  lr: Pick<PatchLabRetestContext, 'envelopeTrust' | 'storage' | 'runId' | 'replaySpecId'>,
  finding?: Pick<Finding, 'replaySpecId'>,
): 'host_persisted' | 'untrusted' {
  if (lr.envelopeTrust !== undefined) return lr.envelopeTrust
  const claimedSpecId = lr.replaySpecId ?? finding?.replaySpecId ?? undefined
  if (lr.storage && claimedSpecId) {
    try {
      return lr.storage.getReplaySpec(lr.runId, claimedSpecId) ? 'host_persisted' : 'untrusted'
    } catch {
      return 'untrusted'
    }
  }
  return 'host_persisted'
}

/** Record the Gate-6 summary and its `dynamic_retest` gate row. */
function recordGate6(st: Gate6State, passed: boolean, summary: string): void {
  st.dynamicRetestSummary = summary
  st.gates[5] = { gate: 6, name: 'dynamic_retest', passed, detail: summary }
}

/**
 * One Gate-6 lab trial (call under the per-run lock): dispatch, fail-closed error capture, and rollback. Returns the
 * final settled outcome AFTER rollback / error precedence (`settleGate6TrialOutcome`).
 */
export async function runGate6LabTrial(
  params: PatchWorkflowParams,
  lr: PatchLabRetestContext,
  authorOutput: PatchAuthorOutput,
  proposalId: string,
  st: Gate6State,
): Promise<Gate6BaselineOutcome> {
  const sanitizedRepoDir =
    lr.sanitizedRepoDir ??
    lr.labRunner?.supervisor?.getActiveRun?.(lr.runId)?.handle?.sanitizedRepoDir
  const ws: Gate6Workspace = {
    sanitizedRepoDir,
    scratchDir: null,
    backupDir: null,
    rebuildSucceeded: false,
    touchedPaths: [],
  }
  const trial: Gate6Trial = {
    params,
    lr,
    authorOutput,
    proposalId,
    st,
    ws,
    baseline: null,
    baselineBefore: null,
    decided: null,
  }
  let rollbackDesynced = false

  try {
    try {
      ws.touchedPaths = parseUnifiedDiff(authorOutput.diff).map(fp =>
        hostParsedRepoRelPath(fp.normalizedPath),
      )
    } catch {
      ws.touchedPaths = (authorOutput.applicability?.filesModified ?? []).map(hostParsedRepoRelPath)
    }

    const resolvedComposite = resolvePersistedCompositeProofForGate6(lr, params.finding)
    const gate6Trust = deriveGate6EnvelopeTrust(lr, params.finding)
    const proveArtifact = resolvedComposite
      ? null
      : loadGate6ProveArtifact(lr.storage, lr.runId, params.finding.id)

    // Gate 4 baseline: resolved once, replayed on the UNPATCHED lab before any patch is applied.
    trial.baseline = resolveGate6Baseline(trial)
    trial.baselineBefore = trial.baseline ? await probeBaseline(trial, trial.baseline) : null

    if (resolvedComposite) await runCompositeGate6Trial(trial, resolvedComposite, gate6Trust)
    else if (proveArtifact) await runProveScriptGate6Trial(trial, proveArtifact)
    else await runReplayGate6Trial(trial, gate6Trust)
  } catch (err) {
    trial.decided = null
    st.dynamicRetestVerdict = 'skipped'
    st.finalStatus = 'withheld'
    recordGate6(st, false, `Dynamic fix retest failed: ${errorText(err)}`)
  } finally {
    rollbackDesynced = await rollbackGate6Trial(trial)
  }
  return settleGate6TrialOutcome(trial.decided, rollbackDesynced)
}

/**
 * Stage host-side scratch + backup CoW copies of the sanitized repo on the disk-backed Kovo scratch root
 * (never `/tmp` tmpfs), then rebuild the lab with the patch.
 */
async function applyPatchToLab(trial: Gate6Trial): Promise<void> {
  const { params, lr, authorOutput, ws } = trial
  if (ws.sanitizedRepoDir && existsSync(ws.sanitizedRepoDir)) {
    const scratchRoot = resolveKovoTmpDir()
    ws.scratchDir = mkdtempSync(join(scratchRoot, 'kovo-patch-gate6-work-'))
    const work = copyTreeCow(ws.sanitizedRepoDir, ws.scratchDir, { sanitize: false })
    applyUnifiedDiffToDirectory(ws.scratchDir, authorOutput.diff)
    ws.backupDir = mkdtempSync(join(scratchRoot, 'kovo-patch-gate6-backup-'))
    const backup = copyTreeCow(ws.sanitizedRepoDir, ws.backupDir, { sanitize: false })
    lr.storage?.event(
      lr.runId,
      'lab.patch_trial_staged',
      'Gate-6 work + backup trees staged on CoW scratch',
      {
        work: repoStageDetail(ws.scratchDir, work),
        backup: repoStageDetail(ws.backupDir, backup),
      },
    )
  }

  await lr.labRunner.rebuildWithPatch(lr.runId, authorOutput.diff, params.signal)
  ws.rebuildSucceeded = true
}

/** Resolve the safe read-only / idempotent benign baseline caller for this trial (`null` when none exists). */
function resolveGate6Baseline(trial: Gate6Trial): SynthesizedBaselineCaller | null {
  const { params, lr } = trial
  return patchWorkflowHost().synthesizeGate6BaselineCaller({
    explicitBaselineCaller: lr.baselineCaller,
    explicitExpectStatus: lr.baselineExpectStatus,
    replaySpec: lr.replaySpec,
    finding: params.finding,
    storage: lr.storage,
    runId: lr.runId,
    grant: lr.grant,
  })
}

/** Replay the benign baseline caller once against the lab in its current (unpatched or patched) state. */
async function probeBaseline(
  trial: Gate6Trial,
  baseline: SynthesizedBaselineCaller,
): Promise<BaselineProbe> {
  const { params, lr } = trial
  try {
    const res = await lr.broker.executeHttp(
      baseline.caller,
      lr.grant,
      params.signal ?? AbortSignal.timeout(30_000),
    )
    return {
      status: res.status,
      healthy: baseline.expectStatus.includes(res.status),
      probeError: null,
    }
  } catch (err) {
    const probeError = errorText(err)
    trial.lr.storage?.event(
      lr.runId,
      'lab.patch_baseline_probe_failed',
      'Gate-6 baseline probe failed',
      { error: probeError },
    )
    return { status: null, healthy: false, probeError }
  }
}

/** Replay the baseline on the PATCHED lab and fold before/after into the shared Gate-4/6 decision input. */
async function replayBaselineAfterPatch(trial: Gate6Trial): Promise<{
  baselineObserved: boolean
  baselineHealthyBefore: boolean
  baselineHealthy: boolean
  baselineAfterProbeError: boolean
  afterStatus: number | null
  afterProbeError: string | null
}> {
  const after = trial.baseline ? await probeBaseline(trial, trial.baseline) : null
  return {
    baselineObserved: Boolean(trial.baseline && trial.baselineBefore && after),
    baselineHealthyBefore: trial.baselineBefore?.healthy ?? false,
    baselineHealthy: after?.healthy ?? false,
    baselineAfterProbeError: after?.probeError != null,
    afterStatus: after?.status ?? null,
    afterProbeError: after?.probeError ?? null,
  }
}

/** Shared baseline summary fragments (caller label, source tag, before/after statuses). */
function baselineLabels(trial: Gate6Trial, afterStatus: number | null) {
  const base = trial.baseline
  return {
    caller: base ? `${base.caller.method} ${base.caller.pathAndQuery}` : '',
    tag: !base || base.source === 'explicit' ? '' : ` [${base.source}]`,
    before: trial.baselineBefore?.status ?? 'error',
    after: afterStatus ?? 'error',
  }
}

type ResolvedGate6Composite = NonNullable<ReturnType<typeof resolvePersistedCompositeProofForGate6>>

/** Composite multi-hop Gate 6: H-5 trust gate, mandatory unpatched control, then the patched retest. */
async function runCompositeGate6Trial(
  trial: Gate6Trial,
  resolvedComposite: ResolvedGate6Composite,
  gate6Trust: 'host_persisted' | 'untrusted',
): Promise<void> {
  const { params, lr, authorOutput, proposalId, st } = trial
  const labRevision =
    lr.labRevision ??
    `lab:${lr.runId}:${patchWorkflowHost().sha256Hex(authorOutput.diff).slice(0, 12)}`
  st.labRevision = labRevision
  if (gate6Trust === 'untrusted') {
    st.dynamicRetestVerdict = 'skipped'
    st.finalStatus = 'withheld'
    st.compositeVerdict = 'inconclusive'
    st.patchBrokeHopId = null
    recordGate6(
      st,
      false,
      'Dynamic composite fix retest withheld (H-5): untrusted replay envelope cannot be verified as fixed.',
    )
    return
  }
  const sharedBrokerCtx: BrokerCompositeReplayContext = {
    broker: lr.broker,
    grant: lr.grant,
    storage: lr.storage,
    runId: lr.runId,
    assignmentId: lr.assignmentId,
    findingId: params.finding.id,
    replaySpecId: resolvedComposite.replaySpecId,
    replaySpec: lr.replaySpec,
    hopActors: resolvedComposite.hopActors,
    browser: lr.browser,
    canaryBroker: lr.canaryBroker,
    factLog: lr.factLog,
    labRevision,
    // R4-H-10: Gate-6 candidate-patch trials MUST NEVER write finding-level retest_runs
    // or overwrite replay_specs.proof_receipt.
    persistRetest: false,
  }

  // R4-H-9: Mandatory unpatched reproduction control BEFORE applying the candidate patch.
  // Accept "blocked" as "fixed" ONLY after the same runner proves it reproduces the chain
  // on the pre-patch baseline lab (or an authoritative verified pre-patch proof is supplied).
  let prePatchProof: CompositePatchRetestProof | null = null
  if (
    lr.prePatchReproductionProof &&
    lr.prePatchReproductionProof.verdict === 'still_vulnerable' &&
    lr.prePatchReproductionProof.chainId === resolvedComposite.receipt.chainId &&
    hasValidCompositeProofDigest(lr.prePatchReproductionProof)
  ) {
    prePatchProof = lr.prePatchReproductionProof
  } else {
    prePatchProof = await retestCompositeChainPatch({
      receipt: resolvedComposite.receipt,
      ...(lr.compositeRunner ? { runner: lr.compositeRunner } : {}),
      brokerContext: sharedBrokerCtx,
      ...(lr.compositeVerifyOptions ? { verifyOptions: lr.compositeVerifyOptions } : {}),
      prePatchControlRun: true,
      targetRevision: `pre-patch:${labRevision}`,
      secrets: params.secrets,
      signal: params.signal ?? AbortSignal.timeout(60_000),
    })
  }

  if (prePatchProof.verdict !== 'still_vulnerable') {
    recordUnreproducedControl(trial, resolvedComposite, prePatchProof, labRevision)
    return
  }

  await applyPatchToLab(trial)

  const proof = await retestCompositeChainPatch({
    receipt: resolvedComposite.receipt,
    ...(lr.compositeRunner ? { runner: lr.compositeRunner } : {}),
    brokerContext: sharedBrokerCtx,
    ...(lr.compositeVerifyOptions ? { verifyOptions: lr.compositeVerifyOptions } : {}),
    prePatchProof,
    requireUnpatchedControl: true,
    patchId: proposalId,
    targetRevision: labRevision,
    secrets: params.secrets,
    signal: params.signal ?? AbortSignal.timeout(60_000),
  })
  st.compositeRetestProof = proof
  st.compositeVerdict = proof.verdict
  st.patchBrokeHopId = proof.verdict === 'fixed' ? proof.patchBrokeHopId : null

  await classifyPatchedCompositeProof(trial, proof)

  persistProposalGate6CompositeArtifact(lr, {
    patchId: proposalId,
    findingId: params.finding.id,
    replaySpecId: resolvedComposite.replaySpecId,
    labRevision,
    status: st.finalStatus,
    dynamicRetestVerdict: st.dynamicRetestVerdict,
    proof,
    secrets: params.secrets,
  })
}

/** The unpatched control did not reproduce the chain: withhold with an inconclusive, digest-sealed proof. */
function recordUnreproducedControl(
  trial: Gate6Trial,
  resolvedComposite: ResolvedGate6Composite,
  prePatchProof: CompositePatchRetestProof,
  labRevision: string,
): void {
  const { params, lr, proposalId, st } = trial
  const mappedVerdict: CompositePatchRetestVerdict =
    prePatchProof.verdict === 'precondition_changed' ? 'precondition_changed' : 'inconclusive'
  const controlSummary =
    mappedVerdict === 'precondition_changed'
      ? `Dynamic composite fix retest inconclusive (precondition_changed on unpatched control): ${prePatchProof.summary}`
      : `Dynamic composite fix retest inconclusive: pre-patch reproduction control failed to reproduce the chain on the unpatched lab (${prePatchProof.summary})`
  const baseProof: Omit<CompositePatchRetestProof, 'proofSha256'> = {
    schemaVersion: 1,
    retestId: randomUUID(),
    chainId: resolvedComposite.receipt.chainId,
    terminalVulnClass: resolvedComposite.receipt.terminalVulnClass,
    terminalHopId: resolvedComposite.receipt.terminalImpact.terminalHopId,
    verdict: mappedVerdict,
    patchClosed: false,
    patchBrokeHopId: null,
    brokeCausalEdge: null,
    brokeReason: null,
    benignPrefixHops: [],
    topoOrder: [...prePatchProof.topoOrder],
    hopResults: [...prePatchProof.hopResults],
    exchangeIds: [...prePatchProof.exchangeIds],
    summary: redact(controlSummary, params.secrets),
    ...(prePatchProof.compositeVerification
      ? { compositeVerification: prePatchProof.compositeVerification }
      : {}),
    targetRevision: labRevision,
    patchId: proposalId,
    testedAt: new Date().toISOString(),
  }
  st.compositeRetestProof = {
    ...baseProof,
    proofSha256: computeCompositeRetestProofDigest(baseProof),
  }
  st.dynamicRetestVerdict = 'skipped'
  st.finalStatus = 'withheld'
  st.compositeVerdict = mappedVerdict
  st.patchBrokeHopId = null
  recordGate6(st, false, controlSummary)
  persistProposalGate6CompositeArtifact(lr, {
    patchId: proposalId,
    findingId: params.finding.id,
    replaySpecId: resolvedComposite.replaySpecId,
    labRevision,
    status: st.finalStatus,
    dynamicRetestVerdict: st.dynamicRetestVerdict,
    proof: st.compositeRetestProof,
    secrets: params.secrets,
  })
}

/** Baseline-driven summaries shared by every trial kind (`what` names the exploit retest that reported fixed). */
function baselineSummaries(
  trial: Gate6Trial,
  afterStatus: number | null,
  what: string,
): Pick<
  Record<Gate6BaselineReasonCode, () => string>,
  'baseline_missing' | 'baseline_regressed' | 'baseline_precondition_changed'
> {
  const { caller, before, after } = baselineLabels(trial, afterStatus)
  return {
    // R4-H-9: never pass Gate 6 without a baseline caller proven healthy before and after the patch.
    baseline_missing: () =>
      `${what} reports fixed, but Gates 4/6 are unverified: no safe read-only/idempotent baseline caller could be resolved and replayed before and after the patch.`,
    baseline_regressed: () =>
      `${what} reports fixed, but the benign baseline caller (${caller}) regressed from HTTP ${before} before the patch to HTTP ${after} after it; the patch breaks legitimate callers.`,
    baseline_precondition_changed: () =>
      `${what} reports fixed, but the benign baseline caller (${caller}) was already unhealthy on the UNPATCHED lab (HTTP ${before}); caller compatibility cannot be decided (precondition_changed).`,
  }
}

/** Map the patched composite retest verdict plus the before/after baseline replay onto Gates 4 and 6. */
async function classifyPatchedCompositeProof(
  trial: Gate6Trial,
  proof: CompositePatchRetestProof,
): Promise<void> {
  const replay = await replayBaselineAfterPatch(trial)
  const decision = evaluateGate6BaselineDecision({
    retestVerdict:
      proof.verdict === 'fixed'
        ? 'fixed'
        : proof.verdict === 'still_vulnerable'
          ? 'reproduced'
          : 'inconclusive',
    ...replay,
  })
  const hop = proof.patchBrokeHopId ?? 'unknown'
  const { caller, tag, after } = baselineLabels(trial, replay.afterStatus)
  trial.st.patchBrokeHopId = decision.outcome === 'fixed' ? proof.patchBrokeHopId : null
  const summaries: Record<Gate6BaselineReasonCode, () => string> = {
    fixed_baseline_healthy: () =>
      `Zero-LLM dynamic composite fix retest confirmed reproduced → fixed at "${hop}": ${proof.summary}; benign baseline caller${tag} (${caller}) healthy before and after the patch (HTTP ${after})`,
    ...baselineSummaries(trial, replay.afterStatus, `Composite chain retest (fixed at "${hop}")`),
    still_reproduced: () =>
      `Multi-hop composite chain still reproduced after patch rebuild: ${proof.summary}`,
    retest_inconclusive: () =>
      proof.verdict === 'precondition_changed'
        ? `Dynamic composite fix retest inconclusive (precondition_changed): ${proof.summary}`
        : `Dynamic composite fix retest inconclusive: ${proof.summary}`,
  }
  applyGate6Decision(trial, decision, summaries[decision.reasonCode](), replay)
}

/**
 * Stored prove-script Gate 6 (`retestProveScript`): a mandatory unpatched control round that must reproduce, then the
 * patched round with fresh host mints, settled by the untouched kernel; plus the before/after baseline replay.
 */
async function runProveScriptGate6Trial(
  trial: Gate6Trial,
  artifact: PersistedProveArtifact,
): Promise<void> {
  const { params, lr, st } = trial
  const deps = gate6ProveRetestDeps({
    runId: lr.runId,
    sanitizedRepoDir: trial.ws.sanitizedRepoDir ?? null,
    ...(lr.assignmentId ? { assignmentId: lr.assignmentId } : {}),
    broker: lr.broker,
    grant: lr.grant,
    artifact,
    ...(params.onCounter ? { onCounter: params.onCounter } : {}),
  })
  const control = await retestProveScript(artifact, deps)
  if (control.verdict !== 'reproduced') {
    st.dynamicRetestVerdict = 'skipped'
    st.finalStatus = 'withheld'
    st.reasonCode = 'retest_inconclusive'
    recordGate6(
      st,
      false,
      `Dynamic prove-script retest inconclusive: the unpatched control did not reproduce (${control.verdict}: ${control.reasonCode}).`,
    )
    return
  }

  await applyPatchToLab(trial)
  // The unpatched control reproduced: it is the differential positive control of the patched round's refutation.
  const retest = await retestProveScript(artifact, {
    ...deps,
    positiveControl: { kind: 'unpatched_reproduced', reasonCode: control.reasonCode },
  })
  const replay = await replayBaselineAfterPatch(trial)
  const decision = evaluateGate6BaselineDecision({ retestVerdict: retest.verdict, ...replay })
  const { caller, tag, after } = baselineLabels(trial, replay.afterStatus)
  const summaries: Record<Gate6BaselineReasonCode, () => string> = {
    fixed_baseline_healthy: () =>
      `Zero-LLM prove-script retest (fresh mints) confirmed reproduced → fixed (${retest.reasonCode}); benign baseline caller${tag} (${caller}) healthy before and after the patch (HTTP ${after})`,
    ...baselineSummaries(trial, replay.afterStatus, `Prove-script retest (${retest.reasonCode})`),
    still_reproduced: () =>
      `Prove script still reproduced on the patched lab (${retest.reasonCode}); the kernel re-confirmed the finding.`,
    retest_inconclusive: () =>
      `Dynamic prove-script retest inconclusive on the patched lab (${retest.reasonCode}).`,
  }
  applyGate6Decision(trial, decision, summaries[decision.reasonCode](), replay)
}

/** Single replay-spec Gate 6: patched exploit replay plus the before/after benign baseline replay. */
async function runReplayGate6Trial(
  trial: Gate6Trial,
  gate6Trust: 'host_persisted' | 'untrusted',
): Promise<void> {
  const { params, lr, st } = trial
  await applyPatchToLab(trial)

  const retest = await retestReplaySpec({
    spec: lr.replaySpec,
    broker: lr.broker,
    browser: lr.browser,
    canaryBroker: lr.canaryBroker,
    backend: lr.backend,
    grant: lr.grant,
    signal: params.signal ?? AbortSignal.timeout(60_000),
    storage: lr.storage,
    runId: lr.runId,
    assignmentId: lr.assignmentId,
    envelopeTrust: gate6Trust,
  })

  const replay = await replayBaselineAfterPatch(trial)
  const decision = evaluateGate6BaselineDecision({
    retestVerdict:
      retest.verdict === 'fixed' || retest.verdict === 'reproduced'
        ? retest.verdict
        : 'inconclusive',
    ...replay,
  })
  const observed = retest.replay.outcome.observed
  const { caller, tag, after } = baselineLabels(trial, replay.afterStatus)
  const summaries: Record<Gate6BaselineReasonCode, () => string> = {
    fixed_baseline_healthy: () =>
      `Zero-LLM dynamic fix retest confirmed reproduced → fixed: ${observed}; benign baseline caller${tag} (${caller}) healthy before and after the patch (HTTP ${after})`,
    ...baselineSummaries(trial, replay.afterStatus, 'Exploit replay'),
    still_reproduced: () => `Vulnerability still reproduced after patch rebuild: ${observed}`,
    retest_inconclusive: () => `Dynamic fix retest inconclusive: ${observed}`,
  }
  applyGate6Decision(trial, decision, summaries[decision.reasonCode](), replay)
}

/** Fold a pure Gate-4/6 decision into the trial state; a `fixed` outcome keeps the status. */
function applyGate6Decision(
  trial: Gate6Trial,
  decision: Gate6BaselineDecision,
  retestSummary: string,
  replay: { afterProbeError: string | null },
): void {
  const { st } = trial
  trial.decided = decision.outcome
  const summary =
    decision.reasonCode === 'retest_inconclusive' && replay.afterProbeError !== null
      ? `${retestSummary}; benign baseline caller got no HTTP response on the patched lab ` +
        `(${replay.afterProbeError}): caller compatibility undecided (transient probe error, not breaks_callers)`
      : retestSummary
  st.dynamicRetestVerdict = decision.dynamicRetestVerdict
  st.reasonCode = decision.reasonCode
  if (decision.outcome !== 'fixed') st.finalStatus = decision.outcome
  if (decision.callerCompatibility) {
    st.callerCompatibility = decision.callerCompatibility
    st.gates[3] = {
      gate: 4,
      name: 'caller_compatibility',
      passed: decision.callerCompatibility === 'attacker_only',
      detail:
        decision.callerCompatibility === 'attacker_only'
          ? 'Benign baseline caller replay: healthy on the unpatched lab and still healthy on the patched lab.'
          : 'Benign baseline caller replay: healthy on the unpatched lab but regressed on the patched lab (breaks_callers).',
    }
  }
  recordGate6(st, decision.gatePassed, summary)
}

/**
 * Revert the lab container (inverse diff, then snapshot restore + identity rebuild on drift) or the host workspace;
 * on a rollback desync withhold and stop (quarantine) the lab target, then always remove the scratch / backup copies.
 * Returns whether the rollback desynced.
 */
async function rollbackGate6Trial(trial: Gate6Trial): Promise<boolean> {
  const { lr, st, ws } = trial
  let rollbackError = ws.rebuildSucceeded
    ? await revertLabContainer(trial)
    : restoreHostWorkspace(ws)
  if (rollbackError) {
    if (ws.rebuildSucceeded) rollbackError += await quarantineDesyncedLab(lr, rollbackError)
    st.dynamicRetestVerdict = 'skipped'
    st.finalStatus = 'withheld'
    st.reasonCode = 'rollback_desync'
    recordGate6(
      st,
      false,
      st.dynamicRetestSummary ? `${st.dynamicRetestSummary}; ${rollbackError}` : rollbackError,
    )
  }
  for (const dir of [ws.scratchDir, ws.backupDir]) {
    if (!dir) continue
    try {
      rmSync(dir, { recursive: true, force: true })
    } catch (err) {
      lr.storage?.event(lr.runId, 'lab.patch_trial_scratch_cleanup_failed', errorText(err), { dir })
    }
  }
  return Boolean(rollbackError)
}

/**
 * Rebuild the patched lab back to its pre-trial state under one registered rollback ceiling (never the trial's own,
 * possibly-aborted signal). Returns the desync reason, or `null` once the container and workspace are restored.
 */
async function revertLabContainer(trial: Gate6Trial): Promise<string | null> {
  const { lr, authorOutput, ws } = trial
  const { sanitizedRepoDir, backupDir, touchedPaths } = ws
  const signal = AbortSignal.timeout(PATCH_AUTHOR_BUDGETS.gate6RollbackWallClockMs)
  let lastErr: unknown = null
  try {
    await lr.labRunner.rebuildWithPatch(lr.runId, invertUnifiedDiff(authorOutput.diff), signal)
    if (
      !sanitizedRepoDir ||
      !backupDir ||
      workspaceMatchesBackupForPaths(sanitizedRepoDir, backupDir, touchedPaths)
    )
      return null
  } catch (err) {
    lastErr = err
  }
  if (sanitizedRepoDir && backupDir) {
    try {
      restoreWorkspaceSnapshot(sanitizedRepoDir, backupDir)
      const idDiff = buildIdentityDiffForDir(sanitizedRepoDir, touchedPaths)
      if (!idDiff)
        throw new Error(
          'Could not construct identity diff to rebuild clean container after snapshot restore.',
        )
      await lr.labRunner.rebuildWithPatch(lr.runId, idDiff, signal)
      return null
    } catch (err) {
      lastErr = err
    }
  }
  return `Gate-6 rollback desync: failed to revert live container to pre-trial state (${errorText(lastErr)})`
}

/** Host-workspace-only rollback (the lab was never rebuilt): restore the snapshot, or return the failure reason. */
function restoreHostWorkspace(ws: Gate6Workspace): string | null {
  if (!ws.sanitizedRepoDir || !ws.backupDir) return null
  try {
    restoreWorkspaceSnapshot(ws.sanitizedRepoDir, ws.backupDir)
    return null
  } catch (err) {
    return `Gate-6 workspace snapshot restore failed (${errorText(err)})`
  }
}

/** A desynced lab may still serve the patched build: stop the run's lab target so no later retest replays on it. */
async function quarantineDesyncedLab(lr: PatchLabRetestContext, reason: string): Promise<string> {
  try {
    await lr.labRunner.stopLabTarget(lr.runId)
  } catch (err) {
    return `; quarantine failed: lab target stop errored (${errorText(err)})`
  }
  lr.storage?.event(lr.runId, 'lab.patch_rollback_quarantined', 'Gate-6 lab target stopped', {
    reason,
  })
  return '; lab target stopped (quarantined)'
}

const errorText = (err: unknown): string => (err instanceof Error ? err.message : String(err))
