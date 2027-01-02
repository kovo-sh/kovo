/**
 * Gate-6 lab trial (split from `patch-workflow.ts`): the per-run-locked trial (stored prove script via
 * `retestProveScript` with fresh mints, or single replay spec), its mandatory unpatched control, the
 * benign baseline caller replayed BEFORE and AFTER the patch (which alone decides Gate 4 caller compatibility), and the
 * fail-closed workspace / container rollback. Baseline synthesis and the per-run lock stay facade-owned behind
 * `PatchWorkflowHostPort`; the author repair loop lives in `patch-workflow-repair-loop.ts`.
 */
import { existsSync, mkdtempSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import type { Finding } from '../../domain.ts'
import { assertNever } from '../../shared/run-status.ts'
import { PATCH_AUTHOR_BUDGETS } from '../core/budgets/run-safety-budgets-patch-author.ts'
import { hideSecrets } from '../core/redact/hidden-text.ts'
import { applyUnifiedDiffToDirectory, type LabTargetHandle } from '../lab-runner.ts'
import {
  copyTreeCow,
  repoStageDetail,
  resolveKovoTmpDir,
} from '../runtime/lab/lab-runner-repo-sandbox.ts'
import { invertUnifiedDiff, parseUnifiedDiff } from '../unified-diff.ts'
import type { PersistedProveArtifact } from '../verify/coding-prove/prove-artifact.ts'
import { retestProveScript } from '../verify/coding-prove/retest-prove-script.ts'
import { retestReplaySpec } from '../verify/replay/replay-verifier.ts'
import { retestReasonText } from '../verify/replay/retest-broker-request.ts'
import {
  evaluateGate6BaselineDecision,
  settleGate6TrialOutcome,
  type Gate6BaselineDecision,
  type Gate6BaselineOutcome,
  type Gate6BaselineReasonCode,
} from './patch-workflow-gate6-baseline.ts'
import {
  gate6ProveRetestDeps,
  loadGate6ProveArtifact,
  type Gate6StoredProveArtifact,
} from './patch-workflow-gate6-prove.ts'
import {
  buildIdentityDiffForDir,
  restoreWorkspaceSnapshot,
  workspaceMatchesBackupForPaths,
} from './patch-workflow-git.ts'
import {
  hostParsedRepoRelPath,
  patchWorkflowHost,
  type CallerCompatibility,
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
  gates: PatchGateResult[]
}

/** Host-side scratch / backup workspace for one Gate-6 trial, and what the rollback must restore. */
interface Gate6Workspace {
  sanitizedRepoDir: string
  scratchDir: string | null
  backupDir: string | null
  /** The app container before the trial: another one in its place is the patched app. */
  appBefore: string | undefined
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

/**
 * Pre-v9 rows persisted a multi-hop `$.compositeReceipt` (or a bare composite receipt) in `replay_specs.proof_receipt`.
 * Nothing writes or replays that shape any more, so Gate 6 refuses it (the trial withholds before touching the lab)
 * instead of downgrading a chain finding to a single-spec replay that could read as `fixed`.
 */
function refuseLegacyCompositeReceipt(
  lr: PatchLabRetestContext,
  finding: Pick<Finding, 'id' | 'replaySpecId'>,
): void {
  if (!lr.storage) return
  const claimedSpecId = lr.replaySpecId ?? finding.replaySpecId
  const rows = [
    ...(claimedSpecId ? [lr.storage.getReplaySpec(lr.runId, claimedSpecId)] : []),
    ...lr.storage.listReplaySpecsForFinding(lr.runId, finding.id),
  ]
  for (const { id, proofReceipt } of rows) {
    if (!proofReceipt || typeof proofReceipt !== 'object') continue
    if ('compositeReceipt' in proofReceipt || 'hops' in proofReceipt)
      throw new Error(
        `replay spec ${id} holds a legacy composite receipt that Gate 6 no longer replays; re-confirm the finding first`,
      )
  }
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
  const ws: Gate6Workspace = {
    sanitizedRepoDir: lr.sanitizedRepoDir,
    scratchDir: null,
    backupDir: null,
    appBefore: lr.labRunner.getBackingTarget(lr.runId)?.containerName,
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

    refuseLegacyCompositeReceipt(lr, params.finding)
    const gate6Trust = deriveGate6EnvelopeTrust(lr, params.finding)
    const stored = loadGate6ProveArtifact(lr.storage, lr.runId, params.finding.id)
    if (stored.kind === 'retired_v1') recordRetiredArtifact(st, stored.reason)
    else await runStoredProofGate6Trial(trial, stored, gate6Trust)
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

/** A retired proof script decides nothing about the patch: withheld as inconclusive before any hop or lab rebuild. */
function recordRetiredArtifact(st: Gate6State, reason: string): void {
  st.dynamicRetestVerdict = 'inconclusive'
  st.finalStatus = 'withheld'
  st.reasonCode = 'retest_inconclusive'
  recordGate6(st, false, reason)
}

/** Replay the benign baseline on the unpatched lab, then the finding's stored proof (prove script or replay spec). */
async function runStoredProofGate6Trial(
  trial: Gate6Trial,
  stored: Exclude<Gate6StoredProveArtifact, { readonly kind: 'retired_v1' }>,
  gate6Trust: 'host_persisted' | 'untrusted',
): Promise<void> {
  // Gate 4 baseline: resolved once, replayed on the UNPATCHED lab before any patch is applied.
  trial.baseline = resolveGate6Baseline(trial)
  trial.baselineBefore = trial.baseline ? await probeBaseline(trial, trial.baseline) : null
  switch (stored.kind) {
    case 'current':
      return runProveScriptGate6Trial(trial, stored.artifact)
    case 'absent':
      return runReplayGate6Trial(trial, gate6Trust)
    default:
      return assertNever(stored, 'Gate6StoredProveArtifact')
  }
}

/**
 * Stage host-side scratch + backup CoW copies of the sanitized repo on the disk-backed Kovo scratch root
 * (never `/tmp` tmpfs), then rebuild the lab with the patch.
 */
async function applyPatchToLab(trial: Gate6Trial): Promise<void> {
  const { params, lr, authorOutput, ws } = trial
  if (existsSync(ws.sanitizedRepoDir)) {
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

  await lr.labRunner.rebuildWithPatch(
    lr.runId,
    authorOutput.diff,
    retestSignal(trial, params.signal),
  )
}

/** The retest job's own signal, joined with the caller's signal or the stage's time limit. */
function retestSignal({ lr }: Gate6Trial, other: AbortSignal | undefined): AbortSignal {
  return other ? AbortSignal.any([lr.signal, other]) : lr.signal
}

/** Resolve the safe read-only / idempotent benign baseline caller for this trial (`null` when none exists). */
function resolveGate6Baseline(trial: Gate6Trial): SynthesizedBaselineCaller | null {
  const { lr } = trial
  return patchWorkflowHost().synthesizeGate6BaselineCaller({
    ...(lr.baselineCaller !== undefined ? { explicitBaselineCaller: lr.baselineCaller } : {}),
    ...(lr.baselineExpectStatus !== undefined
      ? { explicitExpectStatus: lr.baselineExpectStatus }
      : {}),
    replaySpec: lr.replaySpec,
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
      retestSignal(trial, params.signal ?? AbortSignal.timeout(30_000)),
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
    sanitizedRepoDir: trial.ws.sanitizedRepoDir,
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
      `Dynamic prove-script retest inconclusive: the unpatched control did not reproduce (${control.verdict}: ${retestReasonText(control.reasonCode)}).`,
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
      `Dynamic prove-script retest inconclusive on the patched lab (${retestReasonText(retest.reasonCode)}).`,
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
    grant: lr.grant,
    signal: retestSignal(trial, params.signal ?? AbortSignal.timeout(60_000)),
    ...(lr.storage !== undefined ? { storage: lr.storage } : {}),
    runId: lr.runId,
    ...(lr.assignmentId !== undefined ? { assignmentId: lr.assignmentId } : {}),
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
  const lab = lr.labRunner.getBackingTarget(lr.runId)
  const patched = lab !== undefined && lab.containerName !== ws.appBefore
  let rollbackError: string | null
  if (patched) rollbackError = await revertLabContainer(trial)
  else if (lab?.containerName === ws.appBefore) rollbackError = restoreHostWorkspace(ws)
  else rollbackError = 'the lab was stopped during the trial' // and its sources went with it
  if (rollbackError) {
    if (patched) rollbackError += await quarantineDesyncedLab(lr, lab, rollbackError)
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
      // Kept current by the caller while the trial runs; a caller without accounts gives none.
      const why = hideSecrets(errorText(err), trial.params.secrets ?? [])
      lr.storage?.event(lr.runId, 'lab.patch_trial_scratch_cleanup_failed', why, { dir })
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
    if (!backupDir || workspaceMatchesBackupForPaths(sanitizedRepoDir, backupDir, touchedPaths))
      return null
  } catch (err) {
    lastErr = err
  }
  if (backupDir) {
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
  if (!ws.backupDir) return null
  try {
    restoreWorkspaceSnapshot(ws.sanitizedRepoDir, ws.backupDir)
    return null
  } catch (err) {
    return `Gate-6 workspace snapshot restore failed (${errorText(err)})`
  }
}

/** A desynced lab may still serve the patched build: stop the lab itself, adopted or not, so no later retest replays on it. */
async function quarantineDesyncedLab(
  lr: PatchLabRetestContext,
  lab: LabTargetHandle,
  reason: string,
): Promise<string> {
  try {
    await lab.stop()
  } catch (err) {
    return `; quarantine failed: lab target stop errored (${errorText(err)})`
  }
  lr.storage?.event(lr.runId, 'lab.patch_rollback_quarantined', 'Gate-6 lab target stopped', {
    reason,
  })
  return '; lab target stopped (quarantined)'
}

const errorText = (err: unknown): string => (err instanceof Error ? err.message : String(err))
