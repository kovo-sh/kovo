#!/usr/bin/env node
// @coord-callable: dispatch remote coding/research/ops DAGs
/**
 * kovo-dispatch: ONE declarative cluster dispatcher for Claude Code workers (single job + DAG).
 *
 * Callers hand it pure data (a stream name + prompt file, or a JSON manifest) and never write SSH /
 * scp / git-bundle / worktree commands themselves. It composes the existing primitives unchanged:
 *
 *   scripts/run-batch.mjs      runBatch(): one batch, one summary, per-job timeout, HANDOFF_IMMEDIATE.
 *   scripts/pool-scheduler.mjs selectNode()/probePool() placement for EVERY job (a single job too),
 *                              so work lands on the node with the most live + predicted headroom
 *                              (`local` vs every headless kovo-worker-*) and never piles onto `local` by default;
 *                              remote placement goes through `remote-exec` (the local HEAD sha is git-bundled
 *                              into an isolated remote worktree with both `node_modules` and
 *                              `worker/node_modules` symlinked; new commits come back through a forced
 *                              `+HEAD:refs/heads/agents/<stream>` bundle fetch).
 *   scripts/dispatch-worker.mjs runDispatch(): pinned-model no-fallback watchdog, 12G MemoryMax scope,
 *                              transient retry, exit-42 `.kovo-handoff.json` ladder, worker registry.
 *
 * Models: `--model opus` -> `--expected-model claude-opus-5-6` (dispatch-worker's own `--model opus`);
 * `--model fable` -> `--expected-model claude-fable-5-2`, and the worker's `claude -p` invocation gets
 * `--model fable` (in-process spawn seam: only the `--model` value changes; the watchdog then fails
 * closed on any non-Fable frame, exactly as it does for Opus).
 *
 * Every job runs `node scripts/kovo-dispatch.mjs worker-exec ...` on its node (cwd = repo root locally,
 * the isolated remote worktree remotely). worker-exec:
 *   - implement + local: reuses the stream's existing worktree, else `scripts/wt-new.sh --reuse
 *     agents/<stream> <worktrees>/<stream> <base-sha>` (seeded, node_modules symlinked);
 *   - implement + remote: the remote-exec worktree; a non-zero exit (42 handoff, oom, error) is
 *     rescued into one WIP commit + a RESCUE marker so the commits are pulled back and the run-level
 *     hook re-creates the preserved worktree + `.kovo-handoff.json` LOCALLY (Tier-2 ladder intact);
 *   - ops: local in the repo root unless the registry disables `local` (then remote, research-style --out relay);
 *   - research/review: read-only, on the repo root (local) or the shipped HEAD (remote); on exit 0
 *     the final `result` frame of the worker JSONL log is relayed (base64 RESULT marker) and written
 *     to `--out <path>` locally.
 * The run-level `job-done` hook (run-batch `--on-job-done`) fires the moment each job finishes: writes
 * `--out`, prints HANDOFF_IMMEDIATE for rescued remote handoffs, and prepares each branch for landing.
 * `--auto-repair <N>` hot-resumes mechanical merge bounces. `--dag <dag.json>` runs an eager dependency DAG.
 * `--target-branch <ref>`
 * (+ `--promote-main`) lands jobs on an integration branch instead of main; a transient `<synthetic>` exit-42
 * frame (safetyStops 0) retries once (research too: its out-of-repo handoff is relayed back through the job log)
 * along a placement ladder (headless siblings before `local`); a node whose job ended keeps a short cooldown lease;
 * tight (>= 720L) cited files get a headroom warning (scripts/lib/kovo-dispatch-helpers.mjs).
 * Claude jobs (`--job-kind`) pass the usage-quota lane gate (scripts/lib/pool-disk-quota.mjs) before dispatch;
 * `--target-mirror <dir>` runs a read-only research/review audit inside an external repo mirror (local only).
 *
 * Zero dependencies. Pure helpers are exported for hermetic tests; the CLI runs only when executed.
 * Exit: 0 all clean; 42 when the only failures are exit-42 handoffs; 2 usage; else first failure.
 */

import { spawn as nodeSpawn, spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { writeGeneratedBrief } from './lib/log-redact.mts'
import { ensureKovoTmpEnv, KOVO_TMPDIR_SHELL_PRELUDE, resolveKovoTmpDir } from './lib/kovo-tmpdir.mjs'
import { DISPATCH_SELF_VAR, JOB_WORKTREE_ARG, dispatchSelfShellLine } from './lib/pool-remote-worktree.mts'
import { jobWorktreeShellLine } from './lib/pool-remote-worktree.mts'
import { ANTHROPIC_ENV_FILE, POST_JOB_KIND } from './lib/post-job-placement.mts'
import { basename, dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { buildClaudeInvocation, HANDOFF_EXIT_CODE, HANDOFF_FILENAME, RESEARCH_HANDOFF_DIRNAME } from './dispatch-worker.mjs'
import { claudeWorkerLoadsHooks } from './dispatch-worker.mjs'
import { openWorkerInbox, publishDispatchedStream, settleDispatchedStream } from './lib/worker-inbox.mts'
import { createLogSink, registerWorkerExit, registerWorkerStart, resolveWorkerLogPath, runDispatch } from './dispatch-worker.mjs'
import { installCompactDispatchOutput } from './lib/kovo-dispatch-compact-output.mts'
import { FABLE_CYBER_MODEL, OPUS_CYBER_MODEL, cyberEnvPresent } from './dispatch-worker.mjs'
import { CYBER_REFUSAL_REASONS, workerModelPinArgv } from './lib/dispatch-cyber-env.mts'
import { CLAUDE_EFFORT_LEVELS, effortChoiceError } from './lib/dispatch-velocity-preamble.mts'
import { analyzeDagCriticalPath, formatCriticalPathSummary } from './lib/dag-parallelism-lint.mts'
import { ALLOW_DEEP_DAG_FLAG, DAG_PARALLELISM_VIOLATION, dagParallelismGate } from './lib/dag-parallelism-lint.mts'
import { formatDagParallelismHint, headImportGraph, lintDagParallelism } from './lib/dag-parallelism-lint.mts'
import { WORKER_SELF_CHECK_STREAM_ENV, WORKER_STREAM_ENV } from './lib/worker-registry.mjs'
import { jobGateFailureLines, workerGateFailuresEnv } from './lib/worker-self-check-select.mts'
import { labelArgv, labelEnvShellLines, labelLogFields, labelsFromEnv, normalizeLabels } from './lib/dispatch-title-why.mjs'
import { autofixOwnedLeaseRefusal, formatInjectedRulesSection, selectMatchingRuleFiles } from './lib/dispatch-lease-rules.mts'
import { formatLeaseBriefTelemetry, injectLeaseWithTurn0Neighborhood } from './lib/dispatch-lease-prompt-inject.mts'
import { defaultSymbolMapCacheDir } from './lib/repo-symbol-neighborhood.mts'
import { readDispatchManifest, waveTitleLogField } from './lib/dispatch-title-why.mjs'
import { DEFAULT_AUTO_REPAIR, MAX_AUTO_REPAIR, parseDagManifest, repairMergeFailedRow, runDagDispatch } from './lib/kovo-dispatch-dag.mjs'
import { isDispatchModel } from './lib/dispatch-model-choices.mts'
import { dagNodeTargetProblem, serializedNodeTargets } from './lib/kovo-dispatch-dag-targets.mts'
import { dagPlanEdges } from './lib/kovo-dispatch-dag.mjs'
import { APPEND_FLAG, APPEND_WINDOW_SEC, dagRunsDir, openDagRun, runDagAppend } from './lib/kovo-dispatch-dag-inbox.mts'
import { awaitDispatchQueue, nodeExclusiveWaiter, nodeQueueWaiter, parseAfterBranches, queueFlagProblem } from './lib/kovo-dispatch-lease-queue.mts'
import { widenTicketLease } from './lib/kovo-dispatch-optimistic-lease.mts'
import { claimStreamJobs, probeRepairClaim, settleAndRepairRows } from './lib/kovo-dispatch-repair-claim.mts'
import { fileLeaseRebaseRows } from './lib/kovo-dispatch-lease-rebase.mts'
import { detachForRemoteResume, gitFailure, landedRepairSkip } from './lib/kovo-dispatch-resume-placement.mts'
import { createWorkerSessionTracker, failFastDispatchQueue, failFastQueueWaiter } from './lib/kovo-dispatch-resume.mts'
import { openWorkerExecSession, parseSessionMarker, remoteSessionPorts } from './lib/kovo-dispatch-worker-session.mts'
import { QUEUE_POLL_MS, QUEUE_WAIT_TIMEOUT_EXIT_CODE } from './lib/kovo-dispatch-lease-queue.mts'
import { QUEUE_WAIT_TIMEOUT_REASON, ledgerNodeWaitFailures, recordDispatchParkFailure } from './lib/kovo-dispatch-queue-timeout-ledger.mts'
import { checkAgentDocsDispatch } from './lib/agent-docs-dispatch.mts'
import { NODE_RUNTIME_MISMATCH_EXIT, resolveWorkerNodeBin } from './lib/node-runtime-pin.mts'
import { fileInLease } from './lib/kovo-dispatch-greening.mjs'
import { retryLeaseWiden } from './lib/kovo-dispatch-lease-widen.mts'
import { PREFLIGHT_REVIEW_USAGE, PREMERGE_FLAGS, premergeJobCtx, premergePlan } from './lib/kovo-dispatch-preflight-review.mjs'
import { PREMERGE_HEAD_UNATTESTED, preMergeSeamResult, runPreMergeChain } from './lib/kovo-dispatch-preflight-review.mjs'
import { kernelGuardJobCtx, runKernelGuardedPreMerge } from './lib/kovo-dispatch-kernel-guard.mjs'
import { admitKernelLaneHead, recoveredHookGuard } from './lib/kovo-dispatch-recovered-attest.mts'
import { HOLD_FLAG, MERGE_PRIORITY_FLAG, parseMergePriority, planIsHeld, resolveCliAutoMerge } from './lib/kovo-dispatch-auto-merge.mts'
import { parseDagDrum } from './lib/kovo-dispatch-auto-merge.mts'
import { applyDispatchDrumAutoTag } from './lib/merge-train-drum-autotag.mts'
import { needsProofGtCassettes, normalizeProofGtJobFields, PROOF_GT_JOB_KEYS, proofGtJobCtx } from './lib/proof-gt-enqueue-gates.mts'
import { syncProofGtCassettesForJobs } from './lib/pool-cassette-sync.mts'
import { effectiveMergeLane, parseDrumId, readActiveDrum } from './lib/merge-train-drum.mts'
import { normalizeTicketPriority, parseCriticalReason } from './lib/merge-train-priority.mts'
import { CRITICAL_REASON_FLAG, namedCriticalReason, withMergeTrainPressure } from './lib/kovo-dispatch-pressure.mts'
import { DEFAULT_RED_LOCK_WAIT_SEC, MAX_RED_LOCK_WAIT_SEC, rebaseStreamOntoMain, runMergeStreamOffLoop } from './lib/kovo-dispatch-dag.mjs'
import { landWithLeaseGate, nodeTicketFacts, supersededP0Row } from './lib/kovo-dispatch-dag-lease.mjs'
import { MERGE_LOCK_NAME, MERGE_LOCK_TIMEOUT_MS, MERGE_REMOTE_GATE, MERGE_LOCK_POLL_MS } from './lib/kovo-dispatch-results.mjs'
import { buildMergeCommand, extractMergeErrorSummary, mergeFailureDetail } from './lib/kovo-dispatch-results.mjs'
import { createDagMergeTrain } from './lib/merge-train-queue.mjs'
import { DISPATCH_STREAM_RE, STREAM_BRANCH_PREFIX } from './lib/merge-train-stream-key.mts'
import { ABORT_EXIT_CODE, DONE_PREFIX, KovoDispatchUsageError, RESCUE_MARKER, RESULT_MARKER } from './lib/kovo-dispatch-results.mjs'
import { defaultGit, extractFinalResult, finalExitCode, formatSummary, readOr } from './lib/kovo-dispatch-results.mjs'
import { readJobLog, readJobResult, resolveJobExit, runJobDone, statusForExit } from './lib/kovo-dispatch-results.mjs'
import { RESULT_LOG_UNREADABLE, readWorkerResult } from './lib/worker-result-relay.mts'
import { INFRA_FAULT_EXIT } from './lib/merge-infra-verdict.mts'
import { resolveBeforeDispatch } from './lib/kovo-dispatch-dag-early-resolve.mts'
import { earlyStartPlan } from './lib/kovo-dispatch-dag-early-rule.mts'
import { attachDeliverableResume } from './lib/deliverable-retry-resume.mts'
import { runMergeStream, runPreGateOxfmtAll, withMergeLock } from './lib/kovo-dispatch-results.mjs'
import { preGateOxfmtShaLine } from './lib/pre-gate-oxfmt-sha.mts'
import {
  SYNC_KERNEL_REVIEW_REASON_FLAG, SYNC_KERNEL_REVIEW_REASON_KEY, syncKernelReviewReasonTypeProblem,
} from './lib/kovo-dispatch-sync-kernel-review.mts'
import { REPEAT_PATCH_FLAG_KEYS, repeatPatchExemptionFields } from './lib/repeat-patch-tripwire.mts'
import { validateDispatchJobs } from './lib/kovo-dispatch-job-validate.mts'
import { parseJobDoneResultV1 } from './lib/harness-contracts.mts'
import { branchStartTip, rescueWipSubject, SEAM_CONTRACT_PREAMBLE, withSeamContractPreamble } from './lib/kovo-dispatch-velocity.mjs'
import {
  checkpointDirtyResumes,
  checkpointWorktree,
  createProgressPassthrough,
  timeoutCheckpointSubject,
} from './lib/kovo-dispatch-timeout-rescue.mjs'
import { applyPathPreflight, indexTrackedFiles, listTrackedFiles } from './lib/dispatch-preflight.mts'
import { applyFileSizePreflight, buildPromoteCommand, ensureTargetBranch, fastMergeOntoTarget } from './lib/kovo-dispatch-helpers.mjs'
import { classifySyntheticHandoff, formatTargetBranchPlan, readFreshHandoff, repoLineCounter } from './lib/kovo-dispatch-helpers.mjs'
import { recordCooldownLease, retryPlacementLadder, targetBranchProblem, targetLockDir } from './lib/kovo-dispatch-helpers.mjs'
import { dagLeaseOf } from './lib/raw-facts-brief-gate.mts'
import { ALLOW_RAW_SECURITY_TERMS_FLAG, formatBriefLintFailure, lintDispatchJobs } from './check-worker-brief.mjs'
import { runDispatchValidate, VALIDATE_FLAG } from './lib/kovo-dispatch-validate.mts'
import { applyDagSignoffOrigin, createDispatchSignoffs, recordAuditDeliveries } from './lib/kovo-dispatch-signoff.mts'
import { MILESTONE_ID_FLAG, ORIGIN_ROOM_FLAG, signoffOriginFields } from './lib/kovo-dispatch-signoff.mts'
import { SNIPER_VERIFY_FLAG, normalizeSniperVerify, parseSniperVerifyFlag } from './lib/kovo-dispatch-sniper-verify.mts'
import { JOB_PROFILES, PoolConfigError, REMOTE_PATH_PREFIX, WAIT_EXIT_CODE, loadPoolConfig, shellQuote, validateBranchName } from './pool-scheduler.mjs'
import { excludeBrokerNodes } from './lib/pool-registry.mts'
import { isLocalNodeDisabled } from './lib/post-job-remote-offload.mts'
import { LOCAL_POOL_DISABLED, localEmergencyLine, localOnlyJobs, localPoolDisabledMessage } from './lib/dispatch-local-lock.mts'
import { readLocalPoolLock } from './lib/dispatch-local-lock.mts'
import { ATTACH_FLAG, normalizeAttachments, withAttachedFiles } from './lib/dispatch-attachments.mts'
import { installHangupAsTerm } from './lib/dispatch-teardown.mts'
import { normalizeExtraRefs } from './pool-scheduler.mjs'
import { QUOTA_LANES, defaultQuotaLane, quotaAdmission, readUsageQuota } from './lib/pool-disk-quota.mjs'
import { MirrorSpecError, resolveTargetMirror } from './lib/oss-mirror-cache.mjs'
import { TARGET_REF_NOT_FF_DETAIL } from './lib/kovo-dispatch-target-ref.mts'
import { landingBaseShellLines, mainLandingSha } from './lib/landing-base.mts'
import { ALREADY_ON_MAIN_DETAIL } from './lib/no-commits-outcome.mts'
import { HANDOFF_OVERRIDE_DETAIL, gateOverrideMarkerLine } from './lib/gate-override.mts'
import { OPS_MODE, OPS_TOOLS, OUT_OF_REPO_HANDOFF_MODES, opsFlagConflict, opsJobPlanFields, opsLocalPin } from './lib/dispatch-ops-mode.mjs'
import { CODEX_BACKEND, CODEX_MODEL_ALIASES, codexJobPlanFields, isCodexModel } from './lib/dispatch-codex.mjs'
import { AGY_BACKEND, AGY_MODEL_ALIASES, GEMINI_OPT_IN_KEYS, agyJobPlanFields, formatAgyDone } from './lib/dispatch-agy.mts'
import { applyGeminiOptIns, geminiDispatchRefusal, isGeminiAgentDocsAuthor, pickGeminiOptIns } from './lib/dispatch-agy.mts'
import { isAgyModel, isLocalCliModel, LOCAL_CLI_BACKENDS, localCliModeError, localCliPlacement, localCliPlacementLine } from './lib/dispatch-agy.mts'
import { AGY_MOVE_SESSION_FLAG, openAgyNodeStore } from './lib/agy-node-registry.mts'
import { refreshOfflineAgyNodes, refreshStaleAgyNodesForDispatch } from './lib/agy-node-registry-auto-refresh.mts'
import { startAgyBatch } from './lib/agy-session-start.mts'
import { retryAgyNodeLost } from './lib/agy-node-lost-retry.mts'
import { scheduleHousekeeping } from './lib/housekeeping-throttle.mts'
import { DEFAULT_REVIEW_MODEL, REVIEW_MODEL_CHOICES } from './lib/kovo-dispatch-kernel-review.mjs'
import { parentPostReviewsProblem } from './lib/kovo-dispatch-review-commit.mts'
import { REMOTE_UNREACHABLE_EXIT_CODE, computeHeadroom, probePool } from './pool-scheduler.mjs'
import { resolveAgyModel, runAgyWorker, splitLocalCliPlan } from './lib/dispatch-agy.mts'
import { WORKTREE_CHECKPOINT_EXCLUDES } from './lib/dispatch-codex.mjs'
import { deadlineEnvShellLine, formatWideLeaseWarning, wideLeaseWarning } from './lib/dispatch-safeguards.mts'
import { formatCodexDone, resolveCodexModel, runCodexWorker } from './lib/dispatch-codex.mjs'
import { CODEX_SPILL_EFFORT, CODEX_SPILL_MODEL, codexSpillFields, jobRunModels, withSpillPoolNodes } from './lib/codex-headroom-spill.mts'
import { CODEX_AUTH_MISSING, codexBatchPoolNodes, codexPlacementLine, placeCodexJob, splitCodexRemotePlan } from './lib/dispatch-codex.mjs'
import { MAX_JOB_TIMEOUT_SEC, TIMEOUT_EXIT_CODE, createInflightLedger, createPoolProbeCache, poolOffByEnv, runBatch } from './run-batch.mjs'
import { POOL_UNAVAILABLE_EXIT_CODE, resolveLogDir } from './run-batch.mjs'
import { recordDispatchRejection, streamsFromArgv } from './lib/dispatch-rejections.mts'
import { recordJobDoneHookFailure, recoverJobDoneHookFailure } from './lib/merge-queue-silent-failures.mts'
import { NO_AUTO_ESCALATE_FLAG, OPENCODE_TIER, OPENCODE_WORKER_TIER_ARGS, createAutoEscalation, opencodeModeError } from './lib/kovo-dispatch-escalation.mts'
import { OPUS56_MODEL } from './lib/kovo-dispatch-escalation.mts'
import { ALLOW_PROACTIVE_CYBER_FLAG, ALLOW_PROACTIVE_CYBER_KEY, PROACTIVE_CYBER_OPT_IN_REQUIRED } from './lib/dispatch-proactive-cyber.mts'
import { opusCyber56SeatRefusal, proactiveCyberRefusal } from './lib/dispatch-proactive-cyber.mts'
import { OPUS_CYBER_56_MODEL } from './lib/dispatch-cyber-env.mts'
import { EXTERNAL_JOB_GATES, EXTERNAL_WORKER_EXEC_FLAG, REPO_FLAG, expandRepoDir } from './lib/kovo-dispatch-repo.mts'
import { externalBatchPoolNodes, externalJobPlacement } from './lib/kovo-dispatch-repo.mts'
import { externalRepoContext, externalRepoLine, externalSalvageSkip, resolveDispatchRepo, wtNewArgs } from './lib/kovo-dispatch-repo.mts'
import { relayDispatchToHost, shouldRelayDispatchToHost } from './lib/dispatch-from-node.mts'
import { AUDIT_BRANCH_FLAG, AUDIT_BRANCH_MODES, auditBranchProblem, auditBriefSection } from './lib/kovo-dispatch-target-branch.mts'
import { openAuditMirror, syncTargetBranch } from './lib/kovo-dispatch-target-branch.mts'
import { NO_TARGET_SYNC_FLAG, TARGET_SYNC_BOOL_FLAGS, targetSyncFlagProblem } from './lib/kovo-dispatch-target-branch.mts'
import { resolveTargetSyncConflict, settleTargetSyncConflict, spawnResolverDispatch } from './lib/kovo-dispatch-target-branch.mts'
import { createEarlyTargetSync } from './lib/kovo-dispatch-target-early-sync.mts'
import { targetSyncJobDetail } from './lib/kovo-dispatch-target-sync-report.mts'
import { parseLease } from './lib/kovo-dispatch-dag-manifest.mts'
import { OWNER_LEASE_ORIGIN } from './lib/merge-train-lease-source.mts'
import { execArgOverflow } from './lib/remote-job-launch.mts'

export const SELF = fileURLToPath(import.meta.url)
export const SELF_REL = 'scripts/kovo-dispatch.mjs'
export const USAGE_EXIT_CODE = 2

export const MODEL_MAP = Object.freeze({
  opus: Object.freeze({ alias: 'opus', expectedModel: 'claude-opus-5-6' }),
  // Accepted synonym of `opus` (existing callers / DAGs): same model, lanes and escalation.
  [OPUS56_MODEL]: Object.freeze({ alias: OPUS56_MODEL, expectedModel: 'claude-opus-5-6' }),
  fable: Object.freeze({ alias: 'fable', expectedModel: 'claude-fable-5-2' }),
  // Tier 1.5: dispatch-worker `--model opus-cyber|fable-cyber` loads the cyber env file on the node
  // (KOVO_CYBER_OPUS56_MODEL / KOVO_CYBER_FABLE_MODEL pin it); plain opus / fable never read that file.
  [OPUS_CYBER_MODEL]: Object.freeze({ alias: OPUS_CYBER_MODEL, expectedModel: 'claude-opus-5-6', workerModel: OPUS_CYBER_MODEL }),
  [FABLE_CYBER_MODEL]: Object.freeze({ alias: FABLE_CYBER_MODEL, expectedModel: 'claude-fable-5-2', workerModel: FABLE_CYBER_MODEL }),
  // OPUS56-REDTEAM-SEAT: research-only seat on the same model (opusCyber56SeatRefusal); never a job's escalation hop.
  [OPUS_CYBER_56_MODEL]: Object.freeze({ alias: OPUS_CYBER_56_MODEL, expectedModel: 'claude-opus-5-6', workerModel: OPUS_CYBER_56_MODEL }),
})
/** The model of every job that names none, whatever its mode or kernel lane. */
export const DEFAULT_MODEL = 'opus'
export const DISPATCH_MODES = Object.freeze(['implement', 'research', 'review', OPS_MODE])
/** No-commit modes: run in the repo root (or a mirror), relay their final text to --out. */
export const READ_ONLY_MODES = Object.freeze(['research', 'review', OPS_MODE])
export const DEFAULT_MODE = 'implement'
export const POOL_CHOICES = Object.freeze(['auto', 'local', 'remote'])
export const JOB_KIND = 'coding-worker'
/** Claude-backed pool job kinds a dispatch may declare (`--job-kind`); `--target-mirror` audits default to code-audit. */
const dispatchKind = (k) => JOB_PROFILES[k].requiresClaude && k !== POST_JOB_KIND.session // job-done places post-job sessions
export const DISPATCH_JOB_KINDS = Object.freeze(Object.keys(JOB_PROFILES).filter(dispatchKind))
/** worker-exec relays a research handoff record (written outside the repo) through the job log on this line. */
export const RESEARCH_HANDOFF_MARKER = '[kovo-dispatch] RESEARCH_HANDOFF b64='
export const BRANCH_PREFIX = STREAM_BRANCH_PREFIX // merge-train-stream-key.mts owns the namespace + grammar
/**
 * The ONE brief ceiling, local and remote alike. The base64 prompt rides the job command, which run-batch passes as
 * one local argv string (buildJobPlan re-checks its final size: execArgOverflow); remote nodes get it over ssh stdin.
 */
export const MAX_PROMPT_BYTES = 48 * 1024
/** run-batch waits this long for job-done hooks (serialized merges) before printing the batch summary. */
export const HOOK_DRAIN_MS = MERGE_LOCK_TIMEOUT_MS
export { withMergeLock } from './lib/kovo-dispatch-results.mjs'
export { KovoDispatchUsageError, RESCUE_MARKER, RESULT_MARKER, extractFinalResult, finalExitCode } from './lib/kovo-dispatch-results.mjs'
export { parseJobLog, resolveJobExit, runJobDone } from './lib/kovo-dispatch-results.mjs'

const STREAM_RE = DISPATCH_STREAM_RE
const SHA_RE = /^[0-9a-f]{40}$/
/** Local-only resume tip handoff (older worker-exec versions ignore unknown env, unlike unknown flags). */
const RESUME_TIP_ENV = 'KOVO_JOB_RESUME_TIP'
const JOB_KEYS = new Set(['stream', 'promptFile', 'model', 'mode', 'out', 'kernelReview', 'allowKernel', 'targetMirror', 'jobKind', 'lane'])
JOB_KEYS.add('syncKernelReview') // R305-POST-MERGE-POLICY a: opt back into the pre-merge Opus reviewer turn
JOB_KEYS.add(SYNC_KERNEL_REVIEW_REASON_KEY) // ENCODE-ASYNC-R305-DEFAULT: the sync opt-in's required justification
JOB_KEYS.add('closesPostReviews') // parent post-review ids the sync R3-05 host commit closes (kernel P0 fix-forward)
JOB_KEYS.add('allowRawSecurityTerms').add('serviceTier').add('title').add('why').add('effort').add('reviewEffort').add('mergePriority').add('autoEscalate')
JOB_KEYS.add('priority').add('reviewModel').add('extraRef').add('resliceOf').add('drum') // resliceOf: merge-train-reslice.mts lineage
JOB_KEYS.add('criticalReason') // p0|merge-infra|main-red: named, never defaulted, on the merge ticket (namedCriticalReason)
JOB_KEYS.add('sniperVerify') // warm-farm pre-merge live check (kovo-dispatch-sniper-verify.mts)
JOB_KEYS.add('attach') // read-only input files shipped to the worker (dispatch-attachments.mts)
JOB_KEYS.add('originRoom').add('milestoneId') // design-jam sign-off ledger key (kovo-dispatch-signoff.mts)
for (const key of Object.values(REPEAT_PATCH_FLAG_KEYS)) JOB_KEYS.add(key) // repeat-patch-tripwire.mts exemptions
/** Fleet lane: `critical|high|normal|low` or a case-insensitive `p0..p3` alias, normalized to the canonical lane. */
const parseLane = (raw, where) => parseMergePriority(normalizeTicketPriority(raw), where, KovoDispatchUsageError)
const criticalReasonOf = (raw) => {
  try { return parseCriticalReason(raw) } catch (err) { throw new KovoDispatchUsageError(`${CRITICAL_REASON_FLAG}: ${err.message}`) }
}
const drumIdOf = (raw, where) => {
  try { return parseDrumId(raw, where) } catch (err) { throw new KovoDispatchUsageError(err.message) }
}
/** The lane a job's ticket is enqueued in (CLI overrides applied); its drum must be valid for exactly that lane. */
function jobMergeLane(job, cli) {
  const lane = effectiveMergeLane(job, cli)
  if (job.drum !== undefined) parseDagDrum(job.drum, lane, `${job.stream} drum`, KovoDispatchUsageError)
  return lane
}
JOB_KEYS.add(ALLOW_PROACTIVE_CYBER_KEY).add('auditBranch')
for (const key of PROOF_GT_JOB_KEYS) JOB_KEYS.add(key) // proveFlip / allowPlanDoc (proof-gt-enqueue-gates.mts)
for (const key of Object.values(GEMINI_OPT_IN_KEYS)) JOB_KEYS.add(key)

export const USAGE = `Usage:
  node scripts/kovo-dispatch.mjs --stream <name> --prompt-file <path> [--model opus|fable|<codex>|<agy>] [--service-tier <t>]
      [--mode implement|research|review|ops] [--out <path>] [--pool auto|local|remote] [--hold]
      [--kernel-review [--sync-kernel-review]] [--preflight-review] [--timeout-sec <n>] [--dry-run] [--target-mirror <dir>]
      [--job-kind <kind>] [--lane <lane>] [--no-seam-preamble] [--allow-raw-security-terms] [--title <str>] [--why <str>]
      [--effort <level>] [--repo <dir>] [${AUDIT_BRANCH_FLAG} <ref>] [--lease <glob>[,<glob>]]
  node scripts/kovo-dispatch.mjs --dag <dag.json> [--pool auto|local|remote] [--effort <level>]
      [--hold] [--kernel-review [--sync-kernel-review]] [--auto-repair <n>] [--timeout-sec <n>] [--red-lock-wait-sec <n>]
      [--dry-run [--json]]
      [--target-branch <ref> [--promote-main | ${NO_TARGET_SYNC_FLAG}]] [--preflight-review]
      [--wave-title <str>] [${NO_AUTO_ESCALATE_FLAG}]
      [--append-window-sec <n>]   (prints run_id=<id>; --append accepted for n s, default ${APPEND_WINDOW_SEC}, 0 = off)
  any dispatch: [${VALIDATE_FLAG}]   run only the pre-spawn validator: JSON result on stdout, exit 0 or 2 (<1s)
  queue mode (single job or --dag): [--after-branch <b>[,<b>]]... [--wait-leases] [--queue-max-wait-sec <n>]
      [--queue-poll-ms <n>]   park ($0, no LLM) until every <b> landed on main and (--wait-leases) no other live --dag
      run holds an active "exclusive" node overlapping a lease (plain overlaps: SOFT_LEASE_OVERLAP_HINT, never a park);
      DAG jobs may set "afterBranches": [...] to wait per node. Timeout exits 75. Per-node "targetBranch",
      "promoteMain" override the CLI target flags (main- and cutover-bound jobs in one DAG). DAG jobs may set
      "requires": [{"kind":"file","path":..}|{"kind":"export","file":..,"name":..}] checked on the node's baseSha
      before launch ($0; a miss fails the node with PREFLIGHT_MISSING_PREREQ).
  node scripts/kovo-dispatch.mjs ${APPEND_FLAG} <run-id|latest> (--stream <s> --prompt-file <f> [--title|--why|--model|--effort|
      --mode ...] [--lease <globs>] [--depends-on <ids>] [--lease-wait <ids>] [--sync-kernel-review --sync-kernel-review-reason
      <text>] | --dag <extra.json>) [--no-auto-chain] [--dry-run]   (every job check a launch runs: validateDispatchJobs)
      [${ALLOW_PROACTIVE_CYBER_FLAG}] [${ALLOW_DEEP_DAG_FLAG} <reason>] [--repo <dir>] [--any-room]   (latest = newest live run of
      this repo + room; the live DAG plus appended nodes passes the same DAG_PARALLELISM_VIOLATION gate)

One declarative Claude Code dispatcher for the compute pool (local + the headless workers). Every job (a
single job too) is placed by scripts/pool-scheduler.mjs on the node with the most headroom and runs
scripts/dispatch-worker.mjs (pinned-model watchdog, 12G MemoryMax, exit-42 handoff) there.

  --stream <name>        Stream name ([A-Za-z0-9._-], max 64). implement writes branch agents/<name>.
  --prompt-file <path>   UTF-8 brief (max ${MAX_PROMPT_BYTES} bytes).
  --lease <globs>        implement: the single job's file lease (comma-separated, repeatable; a DAG job sets "lease").
  --model opus|${OPUS56_MODEL}|fable  opus -> claude-opus-5-6 (default in every mode and kernel lane); ${OPUS56_MODEL}: accepted synonym;
                         fable -> claude-fable-5-2; ${OPENCODE_TIER}: Tier-5 implement fallback;
                         ${OPUS_CYBER_MODEL} / ${FABLE_CYBER_MODEL}: Tier-1.5 cyber-verified Opus / Fable proxy (the node's
                         anthropic-cyber.env custody file). ${OPUS_CYBER_56_MODEL} -> claude-opus-5-6: research-only red-team
                         seat (needs --mode research ${ALLOW_PROACTIVE_CYBER_FLAG}; never --allow-kernel / --kernel-review).
  --model sol|sol-fast|sol-6|sol-61|astra  Codex backend (scripts/lib/dispatch-codex.mjs; codexAttested nodes: local if attested, else SSH):
                         sol -> gpt-6.2-sol (Tier 1; sol-fast = legacy alias); sol-6 -> gpt-6-sol + daybreak (Tier 3); sol-61 ->
                         gpt-6.1-sol; astra -> gpt-6.3-astra; standard (non-fast) tier by default; never --mode review (R3-05).
  --model neon[-xhigh|-medium|-low]|carbon  AgY/Gemini (scripts/lib/dispatch-agy.mts): gemini-4-neon high|xhigh|medium|low,
                         gemini-4-carbon high (or a gemini-* id); research/ops need --allow-gemini-research|ops (DAG allowGemini*);
                         implement needs failed sol-fast + sol-6 codexAttempts in an exit-42 .kovo-handoff.json, or a Neon
                         agent-docs-only DAG lease + --allow-gemini-implement (scripts/lib/dispatch-agy.mts); review runs agy --mode auto.
                         Placement (scripts/lib/agy-node-registry.mts): the stream's session pin, else the signed-in remote
                         node whose account has the most spare Gemini quota before its reset (GEMINI-SPEND), else local.
                         ${AGY_MOVE_SESSION_FLAG} re-places a
                         pinned session whose node is unavailable (otherwise AGY_PINNED_NODE_UNAVAILABLE).
  --service-tier <t>     Codex only: opt-in tier (fast|priority|flex) as -c service_tier; omitted = standard; ultrafast removed.
  --effort <level>       Claude only: ${CLAUDE_EFFORT_LEVELS.join('|')} reasoning effort forwarded as dispatch-worker --effort
                         (omitted: dispatch-worker's default, medium in every mode). With --dag it is the default for Claude jobs;
                         a per-job "effort" wins. Codex jobs keep their own effort (a codex "effort" is a usage error).
  --mode <m>             implement (default): own worktree + branch agents/<stream>;
                         research | review: read-only (Read,Grep,Glob), no commits;
                         ops: live SSH/Docker/SQLite/VM ops (${OPS_TOOLS}, never Edit/Write) in the repo root,
                         local unless compute-pool.json disables local (then remote), no worktree/commits;
                         never merges; not with --auto-merge, --kernel-review.
  --out <path>           research/review/ops: write the worker's final result text here (local path).
  --target-mirror <dir>  research/review: run the read-only worker INSIDE this external repo mirror (e.g. a
                         $HOME/.cache/kovo/oss-mirrors/<slug>/<sha> checkout); pins the job local. Default kind code-audit.
  ${AUDIT_BRANCH_FLAG} <ref>   research/review (DAG "auditBranch"): run the worker inside a detached read-only worktree of
                         <ref> holding <ref>.diff (three-dot vs the newest of origin/main / main); removed on exit. Local only.
  --job-kind <kind>      Pool job kind for placement + quota (${DISPATCH_JOB_KINDS.join(' | ')}; default ${JOB_KIND}).
  --extra-ref <ref>      Repeatable (DAG: "extraRef": <ref> | [refs]): ship this local ref's commits in the remote
                         worker's in.bundle (cherry-pick / recover local branches remotely; KOVO_EXTRA_REFS=<ref>=<sha>).
  --attach <path>        Repeatable (DAG: "attach": <path> | [paths]): ship a read-only input file (<= 5 MiB, unique
                         basename, never a credential path) to $REMOTE_TMP/attachments/<basename>; the prompt gains an
                         "## Attached Input Files" section with the exact paths on the executing node.
  --sniper-verify <app>:<id1,id2>  implement only (DAG "sniperVerify": {app, caseIds, timeoutSec?}): before R3-05 /
                         MERGE_ENQUEUED, the warm-farm must confirm every case on the branch head (scripts/warm-farm-sniper.mts
                         queue; default 600s); fail / FP / unconfirmed / SNIPER_VERIFY_TIMEOUT fail the job closed.
  --lane <lane>          Usage-quota lane: ${Object.keys(QUOTA_LANES).join(' | ')} (default: review -> r305-review,
                         else standard). ~/.config/kovo/usage-quota.json tiers: full (weekly > 25% and 5h > 20%) runs
                         every lane; priority_and_r305 (weekly 10-25%) runs r305-review + priority; r305_only (< 10%)
                         runs only r305-review. A gated job is not spawned: STATUS quota-gated:<tier>, exit ${WAIT_EXIT_CODE}.
  --title / --why <str>  Display-only label (<= 8 words) + 1-line purpose (<= 15 words) for Pino's Activity panel;
                         echoed JSON-quoted on start lines and stored in worker-registry.json. --wave-title labels a DAG.
  --dag <dag.json>       JSON array or {"title"?: "<wave title>", "jobs": [...]}; paths are relative to the manifest.
                         Worker entries take "stream", "promptFile", and optional per-job settings such as "model",
                         "mode", "out", "effort", and "lease" (repo-relative globs). DAG fields include "id"? (default stream),
                         "dependsOn"?: [ids], "leaseWait"?: [ids], "hold"?: true (per-job opt-out of the auto-merge
                         default; "autoMerge": false is the same, "autoMerge": true a no-op). Supports local {"id", "cmd"}
                         jobs. Validated up front (missing ref / cycle). Each job starts the moment its dependsOn
                         upstreams succeed (and merge, when auto-merge applies); a failure skips only its transitive
                         dependents (skipped-upstream-failed). "leaseWait" (alias "softDependsOn") is a file-lease mutex:
                         the job starts once those upstreams terminated (ok, failed or skipped) on the then-current base
                         and is never skipped for their failure. Leases are soft hints (optimistic git concurrency):
                         overlapping leases launch concurrently (SOFT_LEASE_OVERLAP_HINT) and out-of-lease files land
                         (SOFT_LEASE_WIDENED) unless they cross the kernel boundary or train-owned generated JSON.
                         "exclusive": true (needs "lease") serializes a job against overlapping leases (an implicit
                         leaseWait, --append auto-chains it; per-node claim across dispatchers until it terminates).
                         A job starts early, on main + its upstreams' checked heads, once they passed their pre-enqueue
                         check; it is still enqueued only after they landed, as its own change on main (DAG_EARLY_START).
                         "earlyStart": false waits for the landed SHA. Kernel, targetBranch, hold, exclusive, leaseWait
                         and cmd jobs always wait.
                         --dry-run prints the topological wave plan and which jobs could start early.
  --batch <jobs.json>    Deprecated alias for --dag. Dry runs retain the JSON worker plan.
  --pool <mode>          auto (default; local under CI / KOVO_POOL_OFF=1) | local | remote. When compute-pool.json
                         disables \`local\`, pool local or any local-only job fails closed (LOCAL_POOL_DISABLED, exit 2;
                         only the human KOVO_ALLOW_DEVBOX_LOCAL_EMERGENCY=1 env opens it): use --attach for input files.
  --post-job-pool <mode> auto (default, even with --pool local) | local | remote: pre-enqueue / preflight / review placement.
  --repo <dir>           Target git repo (default: the cwd's checkout; \`~/\` expands). An external repo (not this guardian
                         checkout) always holds, runs local only, and refuses guardian-only flags (--auto-merge,
                         --kernel-review, --allow-kernel, --preflight-review, --promote-main, --merge-priority, --drum,
                         --auto-repair); helper scripts always resolve from this script's checkout.
  (default) auto-merge   implement jobs land successful branches on main through the ONE coalescing merge train
                         (scripts/lib/merge-train-queue.mjs), single jobs and DAGs alike. research / review / ops
                         and --dry-run never merge.
  --hold                 opt out of the auto-merge default: green implement branches stay on agents/<stream>
                         unlanded (start line prints hold=1). Not with --auto-merge or --promote-main.
  --auto-merge           accepted no-op (auto-merge is the default for implement jobs).
  --priority <p>         critical|high|normal|low or p0|p1|p2|p3 (any case; DAG job field "priority"): fleet lane for
                         pool admission (P0 jobs are admitted first when the pool is saturated; waiting jobs age up a
                         lane every KOVO_PRIORITY_AGE_BOOST_SEC, default 1200) and the default --merge-priority.
  --merge-priority <p>   critical|high|normal|low|p0..p3 (default normal): merge-train ticket lane for landing implement
                         jobs (DAG job field "mergePriority"). critical = fix-forwards of main (P0 / ci-auto-heal),
                         high = council cutover streams, low = background recall / bug-hunt streams.
  --critical-reason <r>  merge-infra|main-red|p0: operator exemption from merge-train backpressure (each new implement
                         job is admitted by scripts/lib/merge-train-pressure.mts before it spawns and parks at $0 with
                         PRESSURE_PARK while a queued ticket has waited > 20 min; --queue-poll-ms / --queue-max-wait-sec).
                         A critical job never parks, but lands at high unless this (or DAG "criticalReason") is named.
  --drum <id>            value-stream drum the single job's high merge-train ticket feeds (DAG job field "drum";
                         scripts/lib/merge-train-drum.mts). Needs --merge-priority/--priority high; else exit 2.
  --origin-room <slug> --milestone-id <id>  design-jam room + milestone this job serves (declared together; DAG job
                         or manifest-object fields "originRoom"/"milestoneId"): registers a pending sign-off at launch
                         and prints SIGNOFF_DUE once its implement branches land (scripts/pending-signoffs.mts).
                         Before any merge, a clean branch failing check-oxfmt-changed on formatting only gets
                         a "style: auto-oxfmt before merge gate" commit (PRE_GATE_OXFMT, zero LLM), then a
                         PRE_ENQUEUE_CHECK (tsc + graph-selected tests on the branch merged with main; a failure
                         goes straight to --auto-repair and never enters the merge train).
  --no-pre-enqueue-check Skip the PRE_ENQUEUE_CHECK (debugging / tests).
  --prove-flip <csv>     Proof-GT case ids (DAG job field "proveFlip": [...]) that MUST replay confirmed at fpP0=0 on
                         the branch merged with main (scripts/lib/prove-flip-gate.mts, remote pool node only) before
                         R3-05 / enqueue; else PRE_ENQUEUE_FAIL reason=prove-flip-not-met. Cassettes sync first.
  --allow-plan-doc       let a pgt-* / c10* / recall-* / proof_gt_ceiling branch add plans/*.md (DAG "allowPlanDoc");
                         else PRE_ENQUEUE_FAIL reason=cutover-deferral (CUTOVER_DEFERRAL_FORBIDDEN). Any tracked or
                         untracked plans/ path still fails scripts/check-no-oss-vuln-leaks.mts.
  --auto-repair <n>      Mechanical merge bounces (oxfmt, check-unwired, ratchets, tsc,
                         fast tests, conflict / moved main) rebase agents/<stream> onto main and re-dispatch a
                         focused repair worker on the same local worktree, then re-merge, up to n times
                         (default ${DEFAULT_AUTO_REPAIR} under auto-merge; 0 disables). Red main / R3-05 kernel review never repair.
                         BLOCKED_OPUS_REVIEW with structured P0 findings repairs at most once (else it stops).
  --no-seam-preamble     Do not append the 8-Rule seam-contract checklist to implement briefs.
  --allow-raw-security-terms  Do not block on scripts/check-worker-brief.mjs findings (per job:
                         "allowRawSecurityTerms": true). Default: BRIEF_LINT_FAIL exits ${USAGE_EXIT_CODE} before any spawn.
  --kernel-review        implement jobs that exit 0 and touch scripts/kernel-manifest.json files take the R3-05 lane.
                         Default (R305-POST-MERGE-POLICY a): after the clean-twin fuzz pre-check the host stamps
                         "Post-review: pending <id>" (check-kernel-review.ts --base main must pass) and enqueues at
                         once; every deterministic gate still blocks; post-land-orchestrator runs the independent
                         claude-opus-5-6 review after landing; flips/releases stay blocked until it closes.
                         Per job: "kernelReview": true|false.
  --sync-kernel-review   With --kernel-review: run the fresh claude-opus-5-6 R3-05 review on agents/<stream> BEFORE
                         enqueue (check-kernel-review.ts --base main and --fail-on-pending must pass, else the job
                         fails closed and never merges). Per job: "syncKernelReview": true|false. Needs a reason:
  --sync-kernel-review-reason <text>  Required with --sync-kernel-review (>= 8 chars, e.g. the human approval or
                         release-cut gate); per job: "syncKernelReviewReason". Missing: SYNC_KERNEL_REVIEW_REQUIRES_REASON
                         exits ${USAGE_EXIT_CODE} (AGENTS.md R3-05 defaults to the async post-merge review: --kernel-review alone).
  --systemic-redesign <report>  implement only (DAG "systemicRedesign"): an existing, non-empty audit / council report. Without
                         an exemption, leasing a src/server/** file with >= 2 bugfix commits in the last 72 hours exits
                         ${USAGE_EXIT_CODE} (REPEAT_PATCH_TRIPWIRE_TRIGGERED: file + SHAs). A present main-red.lock also exempts.
  --emergency red-main|fp-p0|post-merge-p0  tripwire exemption (DAG "emergency"): a red-main fix, a live clean-twin FP P0
                         soundness fix, or the fix-forward of an open post-merge review P0. The last two also need
                         --emergency-ref <audit-or-incident-ref> (DAG "emergencyRef").
  --allow-deep-dag <reason>  --dag / --append only: launch despite a DAG_PARALLELISM_VIOLATION (critical path > 3 hops, a > 5
                         src/scripts-file blocker with >= 2 waiters, or a CLI-wide --after-branch barrier); >= 8 chars, names every
                         flagged job id, logged as DAG_PARALLELISM_OVERRIDE. Manifest object: "allowDeepDagReason". Else exits ${USAGE_EXIT_CODE}.
  --review-effort <level> ${CLAUDE_EFFORT_LEVELS.join('|')} effort for that Opus reviewer (model stays pinned; omitted: the
                         reviewer's default). Per job: "reviewEffort" wins over the CLI default.
  --review-model ${REVIEW_MODEL_CHOICES.join('|')}  R3-05 reviewer (default ${DEFAULT_REVIEW_MODEL}: claude-opus-5-6). Kernel reviews
                         are Opus-only: auto/neon are rejected (exit 2); never routed to Gemini.
                         Per job: "reviewModel" wins over the CLI default.
  --allow-kernel         implement jobs may touch scripts/kernel-manifest.json / src/server/kernel/** files. Without it
                         (or --kernel-review), such a job fails KERNEL_MANIFEST_VIOLATION <files> before any merge (branch
                         kept). Per job: "allowKernel": true|false. A kernel diff that would auto-merge also needs
                         --kernel-review, else it fails KERNEL_REVIEW_REQUIRED and is never enqueued (or pass --hold).
${PREFLIGHT_REVIEW_USAGE.trimEnd()}
  --timeout-sec <n>      Kill a job (or --dag cmd job) still running after n seconds (exit ${TIMEOUT_EXIT_CODE}).
  --red-lock-wait-sec <n> --dag: a job whose merge is blocked by main-red.lock waits up to n seconds
                         (default ${DEFAULT_RED_LOCK_WAIT_SEC}; DAG_WAIT_RED_MAIN) for the lock to clear, then
                         re-merges before its dependents are skipped.
  --target-branch <ref>  Integration branch (e.g. agents/c25-int; created from main when absent). Before launch and
                         before --promote-main, origin/main / main are merged into <ref> (TARGET_SYNC: fast-forward or a
                         --no-edit merge in a temporary worktree). A launch-time sync conflict always runs ONE opus
                         resolver job onto <ref> (leased on the conflicted + both-sides-changed files, so it gets the
                         normal gate repair round; --allow-kernel --kernel-review when
                         <ref>'s diff has kernel files; landing gated by the preflight typecheck), then TARGET_SYNC must come back
                         clean, else TARGET_SYNC_FAILED plus a target_sync_failed row in <state>/dispatch-rejections.jsonl
                         (an external --repo always holds: its conflict is ledgered without a resolver). The job's
                         result line names the failed check, the retry command and the conflicting files. After each
                         landing on <ref> it is synced again at once if main changed a file <ref> also changed.
                         ${NO_TARGET_SYNC_FLAG}: held experiments launch on <ref> as-is (never with --promote-main).
                         Jobs branch from its current HEAD; unless --hold, each green implement job fast-merges onto <ref>
                         (no main gate; serialized by a per-target lock), so --dag dependents start from the
                         updated <ref>. A conflicting landing fails the job (no auto-repair onto <ref>).
  --promote-main         With --target-branch (not --hold): once every job succeeded, ONE
                         bash scripts/merge-stream.sh <ref> --remote-gate ${MERGE_REMOTE_GATE} lands <ref> on main.
  Path preflight: backticked src/ scripts/ tests/ packages/ paths in a brief that are not tracked at
                         HEAD but uniquely match a tracked file get a "## Path Preflight Notes" section;
                         cited src/ scripts/ files at >= 720 lines get a "## File-Size Headroom Warning".
  Transient retry: an implement/review/research exit 42 whose ${HANDOFF_FILENAME} reason is only
                         model-mismatch:assistant:<synthetic> with safetyStops 0 is re-run ONCE before surfacing 42
                         (safetyStops > 0 never retries) along a placement ladder: the failed worker's headless
                         siblings (any headless worker after a local failure), then local (--pool remote: headless
                         only); each next step runs only when the previous had no eligible node (exit ${POOL_UNAVAILABLE_EXIT_CODE}).
  ${NO_AUTO_ESCALATE_FLAG}     Opt out of the 5-tier implement auto-escalation (per job: "autoEscalate": false).
                         By default an implement job that hands off (exit ${HANDOFF_EXIT_CODE}), is quota-gated
                         (exit ${WAIT_EXIT_CODE}), or whose codex/agy turn never completed re-runs on the same stream
                         one tier up (opus -> sol-fast -> sol-6 -> neon -> ${OPENCODE_TIER}; AUTO_ESCALATE).
                         AUTH_MISSING (exit 77) alerts, cools the node for this run and retries the same
                         tier on a healthy sibling first. Code/test/gate failures and review/research never escalate.
  ${ALLOW_PROACTIVE_CYBER_FLAG}  Admit a multi-job batch that requests ${OPUS_CYBER_MODEL} / ${FABLE_CYBER_MODEL} up front (per job:
                         "${ALLOW_PROACTIVE_CYBER_KEY}": true); otherwise refused pre-spawn (${PROACTIVE_CYBER_OPT_IN_REQUIRED}).
                         The reactive exit-${HANDOFF_EXIT_CODE} cyber hop never needs it.
  --dry-run              Print the plan without spawning or probing. Single-job plans are JSON.
  --json                 With --dag --dry-run, print worker argv, placement, merge wiring and the "dag" edge table
                         ({id, kind, dependsOn, leaseWait} per job) as JSON.
  -h, --help             Show this help.

Remote nodes: HEAD's exact sha is shipped by git bundle into an isolated worktree (never moves a
checked-out remote branch), node_modules + worker/node_modules are symlinked, ${ANTHROPIC_ENV_FILE}
is sourced and mise shims are on PATH (KOVO_DISPATCH_CLAUDE_BIN). An existing local agents/<stream>
branch pins its job to local (resume; never overwritten by a remote pull-back).
Output: one summary table (STREAM | MODE | MODEL | NODE | EXIT | STATUS | LOG). Exit-42 handoffs
print HANDOFF_IMMEDIATE on stderr the moment they happen (local: [run-batch], remote: [kovo-dispatch],
with the re-created local worktree + ${HANDOFF_FILENAME}).
Exit: 0 all clean; ${HANDOFF_EXIT_CODE} if the only failures are handoffs; ${USAGE_EXIT_CODE} usage; else the first failure.
`

// ---------------------------------------------------------------------------------------------
// Argument parsing (pure)
// ---------------------------------------------------------------------------------------------

function choice(flag, value, choices) {
  if (choices === REVIEW_MODEL_CHOICES && !choices.includes(value))
    throw new KovoDispatchUsageError(`${flag} must be opus (got ${JSON.stringify(value)}): kernel reviews are Opus-only`)
  if (!choices.includes(value)) throw new KovoDispatchUsageError(`${flag} must be one of ${choices.join('|')} (got ${JSON.stringify(value)})`)
  return value
}

/** Validate + normalize one pure-data job. `baseDir` resolves relative paths. */
export function normalizeJob(raw, { baseDir = process.cwd(), where = 'job' } = {}) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new KovoDispatchUsageError(`${where} must be an object`)
  const unknown = Object.keys(raw).filter((k) => !JOB_KEYS.has(k))
  if (unknown.length) throw new KovoDispatchUsageError(`${where} has unknown key(s): ${unknown.join(', ')} (allowed: ${[...JOB_KEYS].join(', ')})`)
  const { stream, promptFile } = raw
  if (typeof stream !== 'string' || !STREAM_RE.test(stream)) {
    throw new KovoDispatchUsageError(`${where}: invalid stream ${JSON.stringify(stream)} (use [A-Za-z0-9._-], max 64)`)
  }
  try {
    validateBranchName(`${BRANCH_PREFIX}${stream}`)
  } catch (err) {
    throw new KovoDispatchUsageError(`${where}: ${err?.message ?? err}`)
  }
  if (typeof promptFile !== 'string' || !promptFile.trim()) throw new KovoDispatchUsageError(`${where} (${stream}): promptFile is required`)
  const model = modelChoice(`${where} (${stream}) model`, raw.model ?? DEFAULT_MODEL)
  const mode = choice(`${where} (${stream}) mode`, raw.mode ?? DEFAULT_MODE, DISPATCH_MODES)
  if (localCliModeError(model, mode)) throw new KovoDispatchUsageError(`${where} (${stream}): ${localCliModeError(model, mode)}`)
  if (opencodeModeError(model, mode)) throw new KovoDispatchUsageError(`${where} (${stream}): ${opencodeModeError(model, mode)}`)
  if (raw.serviceTier !== undefined) {
    if (!isCodexModel(model)) throw new KovoDispatchUsageError(`${where} (${stream}): serviceTier only applies to codex models`)
    resolveModel(model, raw.serviceTier)
  }
  if (raw.out !== undefined) {
    if (typeof raw.out !== 'string' || !raw.out.trim()) throw new KovoDispatchUsageError(`${where} (${stream}): out must be a non-empty path`)
    if (!READ_ONLY_MODES.includes(mode)) throw new KovoDispatchUsageError(`${where} (${stream}): out only applies to research/review/ops (implement results land on agents/${stream})`)
  }
  const boolKeys = ['kernelReview', 'syncKernelReview', 'allowKernel', ...Object.values(GEMINI_OPT_IN_KEYS), 'autoEscalate']
  for (const key of [...boolKeys, ALLOW_PROACTIVE_CYBER_KEY]) {
    if (raw[key] === undefined || typeof raw[key] === 'boolean') continue
    throw new KovoDispatchUsageError(`${where} (${stream}): ${key} must be a boolean`)
  }
  const allowRaw = raw.allowRawSecurityTerms
  if (allowRaw !== undefined && typeof allowRaw !== 'boolean') {
    throw new KovoDispatchUsageError(`${where} (${stream}): allowRawSecurityTerms must be a boolean`)
  }
  if (raw.effort !== undefined) {
    if (isLocalCliModel(model)) throw new KovoDispatchUsageError(`${where} (${stream}): effort only applies to Claude models`)
    const bad = effortChoiceError(`${where} (${stream}) effort`, raw.effort)
    if (bad) throw new KovoDispatchUsageError(bad)
  }
  const badReviewEffort = raw.reviewEffort === undefined ? null : effortChoiceError(`${where} (${stream}) reviewEffort`, raw.reviewEffort)
  if (badReviewEffort) throw new KovoDispatchUsageError(badReviewEffort)
  if (raw.reviewModel !== undefined) choice(`${where} (${stream}) reviewModel`, raw.reviewModel, REVIEW_MODEL_CHOICES)
  const reasonTypeProblem = syncKernelReviewReasonTypeProblem(raw.syncKernelReviewReason)
  if (reasonTypeProblem) throw new KovoDispatchUsageError(`${where} (${stream}): ${reasonTypeProblem}`)
  const closesProblem = raw.closesPostReviews === undefined ? null : parentPostReviewsProblem(raw.closesPostReviews)
  if (closesProblem) throw new KovoDispatchUsageError(`${where} (${stream}): ${closesProblem}`)
  const mergePriority = raw.mergePriority === undefined ? undefined : parseLane(raw.mergePriority, `${where} (${stream}) mergePriority`)
  const priority = raw.priority === undefined ? undefined : parseLane(raw.priority, `${where} (${stream}) priority`)
  const criticalReason = raw.criticalReason === undefined ? undefined : criticalReasonOf(raw.criticalReason)
  const drum = raw.drum === undefined ? undefined : drumIdOf(raw.drum, `${where} (${stream}) drum`) // lane: buildJobPlan
  if (raw.resliceOf !== undefined && (typeof raw.resliceOf !== 'string' || !STREAM_RE.test(raw.resliceOf)))
    throw new KovoDispatchUsageError(`${where} (${stream}) resliceOf must be a stream name`)
  if (raw.jobKind !== undefined) choice(`${where} (${stream}) jobKind`, raw.jobKind, DISPATCH_JOB_KINDS)
  if (raw.lane !== undefined) choice(`${where} (${stream}) lane`, raw.lane, Object.keys(QUOTA_LANES))
  const mirrorAt = { baseDir, where, stream }
  const targetMirror = raw.targetMirror === undefined ? undefined : normalizeTargetMirror(raw.targetMirror, mode, mirrorAt)
  const extraRef = raw.extraRef === undefined ? undefined : extraRefsOf(raw.extraRef, `${where} (${stream})`)
  const attachAt = { baseDir, where: `${where} (${stream})`, UsageError: KovoDispatchUsageError }
  const attach = raw.attach === undefined ? undefined : normalizeAttachments(raw.attach, attachAt)
  if (raw.auditBranch !== undefined) normalizeAuditBranch(raw, mode, `${where} (${stream})`)
  if (raw.sniperVerify !== undefined && READ_ONLY_MODES.includes(mode))
    throw new KovoDispatchUsageError(`${where} (${stream}): sniperVerify only applies to implement jobs`)
  const sniperAt = `${where} (${stream})`
  const sniper = raw.sniperVerify === undefined ? undefined : normalizeSniperVerify(raw.sniperVerify, sniperAt, KovoDispatchUsageError)
  return {
    ...(targetMirror ? { targetMirror } : {}),
    ...(raw.auditBranch !== undefined ? { auditBranch: raw.auditBranch } : {}),
    ...(raw.jobKind !== undefined ? { jobKind: raw.jobKind } : {}),
    ...(raw.lane !== undefined ? { lane: raw.lane } : {}),
    stream,
    promptFile: resolve(baseDir, promptFile),
    model,
    mode,
    ...(raw.out !== undefined ? { out: resolve(baseDir, raw.out) } : {}),
    ...(raw.kernelReview !== undefined ? { kernelReview: raw.kernelReview } : {}),
    ...(raw.syncKernelReview !== undefined ? { syncKernelReview: raw.syncKernelReview } : {}),
    ...(raw.syncKernelReviewReason !== undefined ? { syncKernelReviewReason: raw.syncKernelReviewReason } : {}),
    ...(raw.closesPostReviews !== undefined ? { closesPostReviews: [...raw.closesPostReviews] } : {}),
    ...(raw.allowKernel !== undefined ? { allowKernel: raw.allowKernel } : {}),
    ...pickGeminiOptIns(raw),
    ...(raw.autoEscalate !== undefined ? { autoEscalate: raw.autoEscalate } : {}),
    ...(raw.allowProactiveCyber !== undefined ? { allowProactiveCyber: raw.allowProactiveCyber } : {}),
    ...(allowRaw !== undefined ? { allowRawSecurityTerms: allowRaw } : {}),
    ...(raw.serviceTier !== undefined ? { serviceTier: raw.serviceTier } : {}),
    ...(raw.effort !== undefined ? { effort: raw.effort } : {}),
    ...(raw.reviewEffort !== undefined ? { reviewEffort: raw.reviewEffort } : {}), // R3-05 Opus reviewer effort only
    ...(raw.reviewModel !== undefined ? { reviewModel: raw.reviewModel } : {}), // R3-05 reviewer (Opus-only)
    ...(mergePriority !== undefined ? { mergePriority } : {}),
    ...(drum !== undefined ? { drum } : {}), // value-stream drum a high ticket feeds (merge-train-drum.mts)
    ...(priority !== undefined ? { priority } : {}),
    ...(criticalReason !== undefined ? { criticalReason } : {}),
    ...(raw.resliceOf !== undefined ? { resliceOf: raw.resliceOf } : {}),
    ...(extraRef ? { extraRef } : {}),
    ...(attach ? { attach } : {}),
    ...(sniper ? { sniperVerify: sniper } : {}),
    ...normalizeLabels(raw, `${where} (${stream})`, KovoDispatchUsageError),
    ...normalizeProofGtJobFields(raw, `${where} (${stream})`, KovoDispatchUsageError),
    ...signoffOriginFields(raw, `${where} (${stream})`, KovoDispatchUsageError),
    ...repeatPatchExemptionFields(raw, { mode, baseDir, where: `${where} (${stream})`, UsageError: KovoDispatchUsageError }),
  }
}

/** `--extra-ref` / "extraRef": pool-scheduler's ref grammar (the remote-exec bundle re-validates it). */
function extraRefsOf(value, where) {
  try {
    return normalizeExtraRefs(value, KovoDispatchUsageError)
  } catch (err) {
    throw new KovoDispatchUsageError(`${where}: extraRef: ${err?.message ?? err}`)
  }
}

/** Claude alias (MODEL_MAP), a codex alias / gpt-6.* id, or an agy alias / gemini-* id (scripts/lib/dispatch-agy.mts). */
function modelChoice(flag, value) {
  if (isDispatchModel(value)) return value // the canonical set wave-ledger plans share (dispatch-model-choices.mts)
  return choice(flag, value, [...Object.keys(MODEL_MAP), ...CODEX_MODEL_ALIASES, ...AGY_MODEL_ALIASES, OPENCODE_TIER])
}

/** `--target-mirror`: read-only modes only; an existing local directory (resolved against `baseDir`). */
function normalizeTargetMirror(dir, mode, { baseDir, where, stream }) {
  if (!READ_ONLY_MODES.includes(mode)) throw new KovoDispatchUsageError(`${where} (${stream}): targetMirror only applies to research/review`)
  try {
    return resolveTargetMirror(dir, { cwd: baseDir })
  } catch (err) {
    if (!(err instanceof MirrorSpecError)) throw err
    throw new KovoDispatchUsageError(`${where} (${stream}): ${err.message}`)
  }
}

/** `--audit-branch` / "auditBranch": research/review only, a valid ref, never with a target mirror. */
function normalizeAuditBranch(raw, mode, where) {
  const problem = auditBranchProblem(raw.auditBranch)
  if (problem) throw new KovoDispatchUsageError(`${where}: auditBranch: ${problem}`)
  if (!AUDIT_BRANCH_MODES.includes(mode)) throw new KovoDispatchUsageError(`${where}: auditBranch only applies to research/review`)
  if (raw.targetMirror !== undefined) throw new KovoDispatchUsageError(`${where}: auditBranch cannot be combined with targetMirror`)
}

const SINGLE_FLAGS = { '--stream': 'stream', '--prompt-file': 'promptFile', '--model': 'model', '--mode': 'mode', '--out': 'out' }
Object.assign(SINGLE_FLAGS, { '--title': 'title', '--why': 'why' })
SINGLE_FLAGS[AUDIT_BRANCH_FLAG] = 'auditBranch'
Object.assign(SINGLE_FLAGS, { [ORIGIN_ROOM_FLAG]: 'originRoom', [MILESTONE_ID_FLAG]: 'milestoneId' })
Object.assign(SINGLE_FLAGS, REPEAT_PATCH_FLAG_KEYS)
SINGLE_FLAGS['--prove-flip'] = 'proveFlip' // <case-id-csv>: the Proof-GT replay gate before R3-05 / enqueue
Object.assign(SINGLE_FLAGS, { '--target-mirror': 'targetMirror', '--job-kind': 'jobKind', '--lane': 'lane', '--service-tier': 'serviceTier' })
const BOOL_FLAGS = { '--dry-run': 'dryRun', '--auto-merge': 'autoMerge', '--kernel-review': 'kernelReview', '--allow-kernel': 'allowKernel' }
Object.assign(BOOL_FLAGS, { '--promote-main': 'promoteMain', '--no-seam-preamble': 'noSeamPreamble', '--json': 'jsonPlan' }, PREMERGE_FLAGS)
BOOL_FLAGS['--no-pre-enqueue-check'] = 'noPreEnqueueCheck'
BOOL_FLAGS['--sync-kernel-review'] = 'syncKernelReview'
BOOL_FLAGS['--wait-leases'] = 'waitLeases'
BOOL_FLAGS['--allow-plan-doc'] = 'allowPlanDoc' // single job only: a Proof-GT / cutover branch may add plans/*.md
BOOL_FLAGS[HOLD_FLAG] = 'hold'
Object.assign(BOOL_FLAGS, GEMINI_OPT_IN_KEYS)
BOOL_FLAGS[NO_AUTO_ESCALATE_FLAG] = 'noAutoEscalate'
BOOL_FLAGS[ALLOW_PROACTIVE_CYBER_FLAG] = 'allowProactiveCyber'
BOOL_FLAGS[ALLOW_RAW_SECURITY_TERMS_FLAG] = 'allowRawSecurityTerms'
BOOL_FLAGS[AGY_MOVE_SESSION_FLAG] = 'agyMoveSession'
Object.assign(BOOL_FLAGS, TARGET_SYNC_BOOL_FLAGS)

function intFlag(flag, v, min, max) {
  if (!/^\d{1,7}$/.test(v) || Number(v) < min || Number(v) > max) {
    throw new KovoDispatchUsageError(`${flag} must be an integer ${min}..${max} (got ${JSON.stringify(v)})`)
  }
  return Number(v)
}

/** No published drum: parse-only callers (tests, the drainer's planner) never auto-tag from host state. */
const NO_PUBLISHED_DRUM = Object.freeze({ kind: 'unavailable', reason: 'missing' })

/**
 * Parse dispatcher argv. `notice` emits CLI deprecations (and DRUM_AUTOTAG lines) when provided; `activeDrum` is the
 * value-stream drum funnel jobs auto-tag against (merge-train-drum-autotag.mts; main passes the live one).
 */
export function parseDispatchArgs(
  argv,
  { readFile = (p) => readFileSync(p, 'utf8'), env = {}, cwd = process.cwd(), notice, activeDrum = NO_PUBLISHED_DRUM } = {},
) {
  const opts = {
    jobs: [], dag: null, pool: undefined, autoMerge: false, kernelReview: false, allowKernel: false, autoRepair: undefined,
    timeoutSec: undefined, redLockWaitSec: undefined, dryRun: false, help: false, targetBranch: null, promoteMain: false,
    hold: false,
  }
  const single = {}
  let manifestFlag, manifest
  for (let i = 0; i < argv.length; i++) {
    let flag = argv[i]
    let inline
    if (flag.startsWith('--') && flag.includes('=')) {
      inline = flag.slice(flag.indexOf('=') + 1)
      flag = flag.slice(0, flag.indexOf('='))
    }
    const take = () => {
      if (inline !== undefined) return inline
      if (i + 1 >= argv.length) throw new KovoDispatchUsageError(`${flag} requires a value`)
      return argv[++i]
    }
    if (flag === '-h' || flag === '--help') opts.help = true
    else if (BOOL_FLAGS[flag]) opts[BOOL_FLAGS[flag]] = true
    else if (flag === '--target-branch') opts.targetBranch = take()
    else if (flag === REPO_FLAG) opts.repo = expandRepoDir(take(), cwd)
    else if (flag === '--effort') opts.effort = take()
    else if (flag === '--review-effort') opts.reviewEffort = take()
    else if (flag === SYNC_KERNEL_REVIEW_REASON_FLAG) opts.syncKernelReviewReason = take()
    else if (flag === ALLOW_DEEP_DAG_FLAG) opts.allowDeepDagReason = take()
    else if (flag === '--review-model') opts.reviewModel = choice(flag, take(), REVIEW_MODEL_CHOICES)
    else if (flag === MERGE_PRIORITY_FLAG) opts.mergePriority = parseLane(take(), flag)
    else if (flag === CRITICAL_REASON_FLAG) opts.criticalReason = criticalReasonOf(take())
    else if (flag === '--priority') opts.priority = parseLane(take(), flag)
    else if (flag === '--drum') opts.drum = take() // validated below against the single job's merge lane
    else if (flag === '--wave-title') opts.waveTitle = normalizeLabels({ title: take() }, '--wave-title').title ?? ''
    else if (SINGLE_FLAGS[flag]) single[SINGLE_FLAGS[flag]] = take()
    else if (flag === '--extra-ref') (single.extraRef ??= []).push(take())
    else if (flag === '--lease') (single.lease ??= []).push(...take().split(',').map((g) => g.trim()).filter(Boolean))
    else if (flag === ATTACH_FLAG) (single.attach ??= []).push(take())
    else if (flag === SNIPER_VERIFY_FLAG) single.sniperVerify = parseSniperVerifyFlag(take(), KovoDispatchUsageError)
    else if (flag === '--dag' || flag === '--batch') {
      if (manifestFlag && flag !== manifestFlag) throw new KovoDispatchUsageError('--batch cannot be combined with --dag')
      if (flag === '--batch' && !manifestFlag) {
        notice?.('[kovo-dispatch] notice: --batch is deprecated; use --dag (same engine, immediate merge)')
        opts.jsonPlan = true
      }
      manifestFlag = flag
      manifest = take()
    } else if (flag === '--pool') opts.pool = choice('--pool', take(), POOL_CHOICES)
    else if (flag === '--post-job-pool') opts.postJobPool = choice(flag, take(), POOL_CHOICES)
    else if (flag === '--timeout-sec') opts.timeoutSec = intFlag('--timeout-sec', take(), 1, MAX_JOB_TIMEOUT_SEC)
    else if (flag === '--auto-repair') opts.autoRepair = intFlag('--auto-repair', take(), 0, MAX_AUTO_REPAIR)
    else if (flag === '--append-window-sec') opts.appendWindowSec = intFlag(flag, take(), 0, MAX_JOB_TIMEOUT_SEC)
    else if (flag === '--after-branch') (opts.afterBranches ??= []).push(...parseAfterBranches(take(), flag, KovoDispatchUsageError))
    else if (flag === '--queue-max-wait-sec') opts.queueMaxWaitSec = intFlag(flag, take(), 0, MAX_JOB_TIMEOUT_SEC)
    else if (flag === '--queue-poll-ms') opts.queuePollMs = intFlag(flag, take(), 10, 3_600_000)
    else if (flag === '--red-lock-wait-sec') opts.redLockWaitSec = intFlag('--red-lock-wait-sec', take(), 0, MAX_RED_LOCK_WAIT_SEC)
    else throw new KovoDispatchUsageError(flag.startsWith('-') ? `unknown option ${flag}` : `unexpected argument ${JSON.stringify(flag)}`)
  }
  if (opts.help) return opts
  if (opts.allowDeepDagReason !== undefined && manifest === undefined) {
    throw new KovoDispatchUsageError(`${ALLOW_DEEP_DAG_FLAG} only applies to --dag dispatches`)
  }
  const effortError = opts.effort === undefined ? null : effortChoiceError('--effort', opts.effort)
  const reviewEffortError = opts.reviewEffort === undefined ? null : effortChoiceError('--review-effort', opts.reviewEffort)
  if (effortError || reviewEffortError) throw new KovoDispatchUsageError(effortError ?? reviewEffortError)
  if (manifest !== undefined) {
    if (Object.keys(single).length) {
      const flags = Object.keys(single).map((k) => `--${k.replace(/[A-Z]/g, (c) => `-${c.toLowerCase()}`)}`)
      throw new KovoDispatchUsageError(`--dag cannot be combined with ${flags.join(', ')} (put them in the manifest)`)
    }
    if (opts.drum !== undefined) throw new KovoDispatchUsageError('--dag cannot be combined with --drum (put "drum" on the DAG job)')
    if (opts.allowPlanDoc) throw new KovoDispatchUsageError('--dag cannot be combined with --allow-plan-doc (DAG "allowPlanDoc")')
    const read = readDispatchManifest(manifest, { readFile, cwd, UsageError: KovoDispatchUsageError })
    const { path, list, waveTitle, allowDeepDagReason } = read
    opts.waveTitle ||= waveTitle
    opts.dag = parseDagManifest(list, { baseDir: dirname(path), normalizeJob, UsageError: KovoDispatchUsageError })
    applyDagSignoffOrigin(opts.dag, read.signoffOrigin, KovoDispatchUsageError) // manifest-wide originRoom/milestoneId
    opts.allowDeepDagReason ??= allowDeepDagReason // the CLI flag wins over the manifest's
    opts.dagCriticalPath = gateDagParallelism(opts, notice)
    opts.jobs = opts.dag.filter((n) => n.job).map((n) => n.job)
  } else {
    if (!single.stream || !single.promptFile) throw new KovoDispatchUsageError('need --stream <name> --prompt-file <path>, or --dag <file>')
    const { lease: globs, ...raw } = single
    const job = normalizeJob(opts.allowPlanDoc ? { ...raw, allowPlanDoc: true } : raw, { baseDir: cwd, where: 'job' })
    const drum = opts.drum === undefined ? undefined : drumIdOf(opts.drum, '--drum')
    const leased = globs === undefined ? {} : { lease: singleJobLease(job, globs) }
    opts.jobs.push({ ...job, ...leased, ...(drum === undefined ? {} : { drum }) }) // drum: forwarded to the merge-train ticket
  }
  const lanes = { mergePriority: opts.mergePriority, priority: opts.priority, waveTitle: opts.waveTitle || undefined }
  for (const line of applyDispatchDrumAutoTag(opts.jobs, { ...lanes, active: activeDrum })) notice?.(line)
  for (const job of opts.jobs) jobMergeLane(job, opts) // every drum vs its enqueued lane before any node runs
  // The one per-job validator --append also runs (agent-docs leases, sync-review reason + audit, repeat-patch tripwire, sign-off origin).
  validateDispatchJobs(opts.dag ?? opts.jobs.map((job) => ({ job, lease: job.lease })), {
    origin: { kind: 'launch', syncKernelReview: opts.syncKernelReview, syncKernelReviewReason: opts.syncKernelReviewReason },
    readFile, UsageError: KovoDispatchUsageError, notice: (line) => notice?.(line), repoDir: opts.repo ?? cwd, env,
  })
  if (opts.effort !== undefined && opts.jobs.length && opts.jobs.every((j) => isLocalCliModel(j.model))) {
    throw new KovoDispatchUsageError('--effort only applies to Claude jobs (every job here is codex/agy)')
  }
  const seatCli = { allowProactiveCyber: opts.allowProactiveCyber === true, allowKernel: opts.allowKernel, kernelReview: opts.kernelReview }
  const seatRefusal = opusCyber56SeatRefusal(opts.jobs, seatCli) // every entry point (--validate too), 1-job included
  if (seatRefusal) throw new KovoDispatchUsageError(seatRefusal)
  applyGeminiOptIns(opts) // --allow-gemini-* rides each agy job (the DAG repair redispatch reads it back)
  opts.pool ??= poolOffByEnv(env) ? 'local' : 'auto'
  // AUTO-MERGE-DEFAULT: implement jobs land unless --hold; ops conflicts only fire on an explicit --auto-merge.
  const explicitAutoMerge = opts.autoMerge
  opts.autoMerge = resolveCliAutoMerge(opts, KovoDispatchUsageError)
  validateTargetOpts(opts)
  const queueProblem = queueFlagProblem(opts)
  if (queueProblem) throw new KovoDispatchUsageError(queueProblem)
  const opsConflict = opsFlagConflict({ ...opts, autoMerge: explicitAutoMerge })
  if (opsConflict) throw new KovoDispatchUsageError(opsConflict)
  return opts
}

/** A single job's `--lease`, under the DAG manifest's own lease rules. */
function singleJobLease(job, globs) {
  if (job.mode !== 'implement') throw new KovoDispatchUsageError('--lease only applies to implement jobs')
  const refusal = autofixOwnedLeaseRefusal(job.stream, globs)
  if (refusal !== null) throw new KovoDispatchUsageError(refusal)
  return parseLease(globs, '--lease', KovoDispatchUsageError)
}

/** The leased jobs of a dispatch in DAG-node shape: the manifest's nodes, else the single `--lease` job. */
const jobNodes = (opts) => opts.dag?.filter((n) => n.job)
  ?? opts.jobs.filter((job) => job.lease).map((job) => ({ job, lease: job.lease, leaseOrigin: OWNER_LEASE_ORIGIN }))

/** ENCODE-ANTI-SEQUENCING a: a structurally serial DAG fails closed (exit 2) unless an audited override names why. */
function gateDagParallelism(opts, notice) {
  let analysis
  try {
    analysis = analyzeDagCriticalPath(opts.dag, opts.afterBranches ?? [])
  } catch (err) {
    throw new KovoDispatchUsageError(err instanceof Error ? err.message : String(err)) // a wait-edge cycle deadlocks
  }
  const verdict = dagParallelismGate(analysis, opts.allowDeepDagReason)
  if (verdict.kind === 'reject') throw Object.assign(new KovoDispatchUsageError(verdict.message), { code: DAG_PARALLELISM_VIOLATION })
  if (verdict.kind === 'override') notice?.(verdict.line)
  return analysis
}

function validateTargetOpts(opts) {
  const syncProblem = targetSyncFlagProblem(opts)
  if (syncProblem) throw new KovoDispatchUsageError(syncProblem)
  if (opts.promoteMain && !opts.targetBranch) throw new KovoDispatchUsageError('--promote-main requires --target-branch <ref>')
  if (opts.promoteMain && !opts.autoMerge) {
    throw new KovoDispatchUsageError(`--promote-main cannot be combined with ${HOLD_FLAG} (nothing would land on the target branch)`)
  }
  const nodeProblem = opts.dag ? dagNodeTargetProblem(opts, opts.dag, BRANCH_PREFIX) : null // per-node targets
  if (nodeProblem) throw new KovoDispatchUsageError(nodeProblem)
  if (opts.targetBranch === null) return
  const problem = targetBranchProblem(opts.targetBranch)
  if (problem) throw new KovoDispatchUsageError(`--target-branch: ${problem}`)
  const clash = opts.jobs.find((j) => `${BRANCH_PREFIX}${j.stream}` === opts.targetBranch)
  if (clash) throw new KovoDispatchUsageError(`--target-branch ${opts.targetBranch} is also job ${clash.stream}'s own branch`)
}

/** Effective --auto-repair budget for a job: explicit value, else 2 under auto-merge, else 0. */
const repairBudget = (opts, autoMerge) => (autoMerge ? opts.autoRepair ?? DEFAULT_AUTO_REPAIR : 0)

export function resolveModel(model, serviceTier) {
  const codex = resolveCodexModel(model, serviceTier, { UsageError: KovoDispatchUsageError })
  if (codex) return { alias: model, expectedModel: codex.model, backend: CODEX_BACKEND, serviceTier: codex.serviceTier }
  const agy = resolveAgyModel(model)
  if (agy) return { alias: model, expectedModel: agy.model, backend: AGY_BACKEND }
  // Tier 5: dispatch-worker runs opencode directly (claude never spawns, so the Opus spawn seam stays a no-op).
  if (model === OPENCODE_TIER) return { ...MODEL_MAP.opus, workerTierArgs: OPENCODE_WORKER_TIER_ARGS }
  const m = MODEL_MAP[model]
  if (!m) throw new KovoDispatchUsageError(`unknown model ${JSON.stringify(model)} (use ${Object.keys(MODEL_MAP).join('|')})`)
  return m
}

// ---------------------------------------------------------------------------------------------
// Repo context + plan (pure given the injected git runner)
// ---------------------------------------------------------------------------------------------

/** Map `refs/heads/<branch>` -> worktree dir from `git worktree list --porcelain`. */
export function parseWorktreeList(text) {
  const map = new Map()
  let cur = null
  for (const line of String(text ?? '').split('\n')) {
    if (line.startsWith('worktree ')) cur = line.slice('worktree '.length)
    else if (line.startsWith('branch ') && cur) map.set(line.slice('branch '.length).replace(/^refs\/heads\//, ''), cur)
  }
  return map
}

export function resolveRepoContext(cwd = process.cwd(), { git = defaultGit, env = process.env } = {}) {
  const top = git(cwd, ['rev-parse', '--show-toplevel'])
  if (top.code !== 0 || !top.stdout) throw new KovoDispatchUsageError(`not inside a git repository: ${cwd}`)
  const repoRoot = top.stdout
  const common = git(repoRoot, ['rev-parse', '--path-format=absolute', '--git-common-dir'])
  if (common.code !== 0 || !common.stdout) throw new KovoDispatchUsageError(`cannot resolve git common dir in ${repoRoot}`)
  const commonDir = common.stdout
  const head = git(repoRoot, ['rev-parse', '--verify', 'HEAD^{commit}'])
  if (head.code !== 0 || !SHA_RE.test(head.stdout)) throw new KovoDispatchUsageError(`cannot resolve HEAD in ${repoRoot}`)
  const mainRepo = dirname(commonDir)
  const worktreesDir = env.KOVO_WORKTREES_DIR?.trim() ? resolve(env.KOVO_WORKTREES_DIR.trim()) : join(dirname(mainRepo), 'worktrees')
  const wtList = git(repoRoot, ['worktree', 'list', '--porcelain'])
  const branchExists = (branch) => git(repoRoot, ['show-ref', '--verify', '--quiet', `refs/heads/${branch}`]).code === 0
  const selfInHead = git(repoRoot, ['cat-file', '-e', `${head.stdout}:${SELF_REL}`]).code === 0
  const branchTip = (branch) => {
    const r = git(repoRoot, ['rev-parse', '--verify', '--quiet', `refs/heads/${branch}^{commit}`])
    return r.code === 0 && SHA_RE.test(r.stdout) ? r.stdout : null
  }
  return {
    repoRoot,
    commonDir,
    mainRepo,
    worktreesDir,
    headSha: head.stdout,
    landingSha: mainLandingSha(git, repoRoot), // what an implement branch lands on (landing-base.mts); headSha = where it starts
    worktreeByBranch: parseWorktreeList(wtList.stdout),
    branchExists,
    branchTip,
    worktreeDirty: (wt) => worktreeIsDirty(wt, git),
    selfInHead,
    mergeLockDir: join(commonDir, MERGE_LOCK_NAME),
    agyNodes: openAgyNodeStore({ env }), // agy placement: node registry + session pins (read at plan time)
    poolConfig: () => loadPoolConfig({ env }), // codex placement: per-node codexAttested (read at plan time)
    env, // codex placement: post-job-remote-offload isLocalNodeDisabled reads the same registry
  }
}

/** Fail-closed dirtiness probe: uncommitted (staged, unstaged, or untracked) edits, or an unreadable status. */
export function worktreeIsDirty(wt, git = defaultGit) {
  const paths = worktreeDirtyPaths(wt, git)
  return paths === null || paths.length > 0
}

/** Porcelain paths of uncommitted edits ([] when clean); null when `git status` is unreadable. */
function worktreeDirtyPaths(wt, git) {
  const st = git(wt, ['status', '--porcelain'])
  return st.code !== 0 ? null : (st.stdout ?? '').split('\n').filter((l) => l.trim()).map((l) => l.slice(3))
}

/**
 * Re-attach a resume worktree that was detached for a remote run so it lands on agents/<stream>'s
 * (pulled-back) tip. Never clobbers: a dirty or foreign-branch worktree is refused with a reason.
 */
export function reattachResumeWorktree({ worktree, branch, git = defaultGit, exists = existsSync }) {
  if (!worktree || !exists(worktree)) return { ok: true, action: 'absent' }
  const sym = git(worktree, ['symbolic-ref', '-q', 'HEAD'])
  if (sym.code === 0) {
    if (sym.stdout === `refs/heads/${branch}`) return { ok: true, action: 'attached' }
    return { ok: false, reason: `worktree is on ${sym.stdout || 'another branch'}` }
  }
  if (worktreeIsDirty(worktree, git)) return { ok: false, reason: 'uncommitted edits in the detached worktree' }
  const co = git(worktree, ['checkout', '-q', branch])
  return co.code === 0 ? { ok: true, action: 'reattached' } : { ok: false, reason: gitFailure(`git checkout ${branch}`, co) }
}

/**
 * Detach a CLEAN resume worktree so the remote pull-back can update agents/<stream> (git refuses a checked-out ref):
 * checkout, stale-index.lock retry, else REMOTE_PULL (lib/kovo-dispatch-resume-placement.mts).
 */
export function detachResumeWorktree({ worktree, branchTipSha = null, git = defaultGit, say = () => {} }) {
  return detachForRemoteResume({ worktree, branchTipSha, git, say, isDirty: (wt) => worktreeIsDirty(wt, git) })
}

/** The dispatch-worker argv a node runs (the prompt file is materialized on that node). */
export function buildWorkerArgv({ mode, model, worktree, promptFile, labels, effort = null }) {
  const { expectedModel, workerTierArgs, workerModel } = resolveModel(model)
  // Opus-first ladder: exit 42 escalates tier by tier in kovo-dispatch (kovo-dispatch-escalation.mts), never straight to OpenCode.
  return [
    ...(workerTierArgs ?? ['--tier', 'standard', '--fallback', 'handoff', '--auto-fallback', 'none']),
    '--mode', mode,
    ...workerModelPinArgv(expectedModel, workerModel), // cyber tiers keep the pin (proxy-model-mismatch refusal)
    '--worktree', worktree,
    '--prompt-file', promptFile,
    ...(effort ? ['--effort', effort] : []),
    ...labelArgv(labels),
  ]
}

/**
 * The job's shell command (bash -c; cwd = repo root locally, the isolated worktree remotely).
 * Remote nodes source the Anthropic env + mise shims; KOVO_DISPATCH_CLAUDE_BIN resolves to claude on PATH.
 * TMPDIR / KOVO_TMPDIR default to `$HOME/.cache/kovo/tmp` on whichever node runs it.
 */
export function buildJobCommand({
  stream, mode, model, baseSha, localWorktree, promptB64, resumeTip = null, targetMirror = null, serviceTier = null, labels = {},
  effort = null, timeoutSec = null, external = false, auditBranch = null, attach = [], gateFailureLines = [],
  landingLines = [],
}) {
  const args = [
    'worker-exec',
    ...(external ? [EXTERNAL_WORKER_EXEC_FLAG] : []),
    '--stream', stream,
    '--mode', mode,
    '--model', model,
    ...(serviceTier ? ['--service-tier', serviceTier] : []),
    ...(effort ? ['--effort', effort] : []),
    '--base', baseSha,
    // Bound at run time on the executing node (pool-remote-worktree): never a coordinator path on a pool node.
    ...(localWorktree ? ['--local-worktree', JOB_WORKTREE_ARG] : []),
    ...(targetMirror ? ['--target-mirror', targetMirror] : []),
    ...(auditBranch ? [AUDIT_BRANCH_FLAG, auditBranch] : []),
    ...attach.flatMap((p) => [ATTACH_FLAG, p]), // worker-exec lists them in the prompt on the node
    '--prompt-b64', promptB64,
  ]
  if (resumeTip && !SHA_RE.test(resumeTip)) throw new KovoDispatchUsageError(`resume tip must be a commit sha: ${resumeTip}`)
  return [
    // Scratch on the executing node's $HOME (remote nodes too), never the inode-capped /tmp tmpfs.
    KOVO_TMPDIR_SHELL_PRELUDE,
    ...labelEnvShellLines(labels, shellQuote), // display-only title / why (ACT-TITLES); unset when absent
    `if [ "\${KOVO_POOL_REMOTE:-0}" = 1 ]; then PATH="${REMOTE_PATH_PREFIX}:$PATH"; export PATH; if [ -f "${ANTHROPIC_ENV_FILE}" ]; then . "${ANTHROPIC_ENV_FILE}"; fi; fi`,
    // The resume tip rides a local-only env var, never a CLI flag: a remote worktree is a fresh checkout of the
    // branch tip whose (possibly older) worker-exec rejects unknown flags, and it never needs re-attaching.
    ...(timeoutSec ? [deadlineEnvShellLine(timeoutSec)] : []), // dispatch-worker checkpoints WIP before the kill
    ...landingLines, // the landing base replaces the job script's session-start pin (landing-base.mts)
    ...gateFailureLines, // the train's failure history for the worker's self-check (worker-self-check-select.mts)
    ...(resumeTip ? [`if [ "\${KOVO_POOL_REMOTE:-0}" != 1 ]; then ${RESUME_TIP_ENV}=${resumeTip}; export ${RESUME_TIP_ENV}; fi`] : []),
    'if [ -z "${KOVO_DISPATCH_CLAUDE_BIN:-}" ]; then KOVO_DISPATCH_CLAUDE_BIN="$(command -v claude || echo claude)"; export KOVO_DISPATCH_CLAUDE_BIN; fi',
    ...(localWorktree ? [jobWorktreeShellLine(localWorktree)] : []),
    ...(external ? [dispatchSelfShellLine(SELF, SELF_REL)] : []), // a mirror node runs its own guardian checkout
    `exec node ${external ? `"$${DISPATCH_SELF_VAR}"` : SELF_REL} ${args.map((a) => (a === JOB_WORKTREE_ARG ? a : shellQuote(a)))
      .join(' ')}`,
  ].join('\n')
}

/**
 * Why an implement job must stay local (null = remote-eligible). An existing CLEAN agents/<stream>
 * resumes remotely from its branch tip; only uncommitted local edits (or an explicit `--pool local` /
 * KOVO_POOL_OFF=1, which parseDispatchArgs maps to `local`) pin it. Probes a ctx lacks fail closed.
 */
export function localPinReason(job, ctx, { pool } = {}) {
  if (ctx.external) {
    const ext = externalJobPlacement(ctx, { pool, localCli: isLocalCliModel(job.model) })
    if (ext.kind !== 'mirrored') return ext.reason // a mirrored job runs the node's guardian checkout, not HEAD's
  } else if (!ctx.selfInHead) return `${SELF_REL} is not committed in HEAD (remote worktrees would lack it)`
  if (job.targetMirror) return `target mirror ${job.targetMirror} is a local read-only directory`
  if (job.auditBranch) return `audit mirror of ${job.auditBranch} is a local worktree`
  if (job.mode === OPS_MODE) return opsLocalPin({ pool, localEnabled: (ctx.poolConfig ?? (() => loadPoolConfig()))().some((n) => n.local) })
  if (job.mode !== 'implement') return null
  const branch = `${BRANCH_PREFIX}${job.stream}`
  const wt = ctx.worktreeByBranch.get(branch)
  if (wt === undefined && !ctx.branchExists(branch)) return null
  if (pool === 'local') return `${branch} resumes locally (--pool local / KOVO_POOL_OFF=1)`
  if (typeof ctx.branchTip !== 'function' || !ctx.branchTip(branch)) return `${branch} tip cannot be resolved (resume locally)`
  if (wt !== undefined && (typeof ctx.worktreeDirty !== 'function' || ctx.worktreeDirty(wt))) {
    return `${branch} is checked out at ${wt} with uncommitted changes (resume locally; never clobbered by a remote pull-back)`
  }
  return null
}

/** Remote resume of an existing clean agents/<stream>: ship its tip, detach a checked-out worktree meanwhile. */
function resumeFor(branch, ctx, remoteEligible) {
  if (!branch || !remoteEligible) return null
  const wt = ctx.worktreeByBranch.get(branch)
  if (wt === undefined && !ctx.branchExists(branch)) return null
  const branchTipSha = ctx.branchTip(branch)
  return branchTipSha ? { branch, branchTipSha, worktree: wt ?? null, detachDuringRemote: wt !== undefined } : null
}

/** Job kind a codex job's Opus spill variant runs as (a Claude kind, so the usage-quota lanes meter it). */
const spillKindOf = (job) => job.jobKind ?? (job.targetMirror ? 'code-audit' : JOB_KIND)

/** Whether `job` runs on an R3-05 kernel lane (codex-headroom-spill never switches a kernel lane's model). */
const spillKernelLane = (job, { allowKernel, kernelReview }) =>
  Boolean(job.allowKernel ?? allowKernel) || Boolean(job.kernelReview ?? kernelReview)

/**
 * codex-headroom-spill SpillGate of `job`: its R3-05 kernel lane, and whether the current Claude usage-quota tier
 * admits the Opus spill's kind on the job's lane (the same quotaAdmission applyQuotaGate runs for Claude jobs).
 */
function spillGate(job, opts, env) {
  const lane = job.lane ?? defaultQuotaLane(job.mode)
  const claudeQuotaAdmitted = quotaAdmission({ jobKind: spillKindOf(job), lane, quota: readUsageQuota({ env }) }).ok
  return { kernel: spillKernelLane(job, opts), claudeQuotaAdmitted }
}

/**
 * Every model `job` may run as under this dispatch (brief lint input). The quota tier is a live input every later
 * buildJobPlan re-reads (DAG node start, timeout auto-resume, quota-gate / target-sync re-plans), so the lint assumes
 * the Claude lane admits the spill: it stays at least as strict as any later plan (fail closed on a tier recovery).
 */
function dispatchRunModels(job, opts, env) {
  const registry = () => loadPoolConfig({ env })
  const codexAt = placeCodexJob(job.model, { pool: opts.pool, registry, env })
  if (!codexAt) return [job.model]
  const gate = { kernel: spillKernelLane(job, opts), claudeQuotaAdmitted: true }
  return jobRunModels(job.model, codexAt, gate, excludeBrokerNodes(registry()))
}

/** A job's parent post-review closes: only an implement job in the sync R3-05 lane can close them (else refused). */
function closesPostReviewsPlan(job, { implement, kernelReview, opts }) {
  if (!job.closesPostReviews) return {}
  if (implement && kernelReview && (job.syncKernelReview ?? opts.syncKernelReview)) return { closesPostReviews: job.closesPostReviews }
  throw new KovoDispatchUsageError(`${job.stream}: closesPostReviews needs an implement job with --kernel-review --sync-kernel-review`)
}

/** Pure plan for one job. `prompt` is the brief text. */
export function buildJobPlan(job, ctx, opts = {}) {
  const { prompt, pool = 'auto', autoMerge = false, kernelReview = false, allowKernel = false, seamPreamble, timeoutSec = null } = opts
  // Per-job "effort" wins over the CLI --effort default; codex jobs never take a Claude effort.
  const effort = job.effort ?? (isLocalCliModel(job.model) ? null : opts.effort ?? null)
  const reviewEffort = job.reviewEffort ?? opts.reviewEffort ?? null // per-job wins; null = the reviewer's default
  const reviewModel = job.reviewModel ?? opts.reviewModel // per-job override wins; the review chain applies the default
  const priority = job.priority ?? opts.priority // fleet lane: pool admission + the default merge lane
  const mergePriority = jobMergeLane(job, opts) // undefined -> the merge train's default lane
  const { pathPreflight = [], fileSizeWarnings = [] } = opts
  const promptBytes = Buffer.byteLength(prompt, 'utf8')
  if (promptBytes === 0) throw new KovoDispatchUsageError(`${job.stream}: prompt file ${job.promptFile} is empty`)
  if (promptBytes > MAX_PROMPT_BYTES) throw new KovoDispatchUsageError(`${job.stream}: prompt is ${promptBytes} bytes (max ${MAX_PROMPT_BYTES}); trim the brief and point at files instead`)
  const { alias, expectedModel } = resolveModel(job.model, job.serviceTier)
  const implement = job.mode === 'implement'
  const branch = implement ? `${BRANCH_PREFIX}${job.stream}` : null
  const readOnlyDir = job.targetMirror ?? ctx.repoRoot
  const localWorktree = implement ? ctx.worktreeByBranch.get(branch) ?? join(ctx.worktreesDir, job.stream) : readOnlyDir
  // The Gemini guardrail runs BEFORE placement: identical refusals whichever node (local / kovo-worker-N) would run it.
  const geminiRefusal = geminiDispatchRefusal(job, localWorktree, opts.lease ?? null)
  if (geminiRefusal) throw new KovoDispatchUsageError(geminiRefusal)
  // codex: attested local > attested remote (CODEX_AUTH_MISSING otherwise); agy places through agy-node-registry
  // (session pin > Gemini quota > local). Claude keeps --pool.
  const statePin = () => localPinReason(job, ctx, { pool })
  const ext = ctx.external ? externalJobPlacement(ctx, { pool, localCli: isLocalCliModel(job.model) }) : null
  if (ext?.kind === 'refused') throw new KovoDispatchUsageError(`${job.stream}: ${ext.reason}`)
  // A hand-built ctx without poolConfig reads the same registry (KOVO_COMPUTE_POOL / compute-pool.json / DEFAULT_POOL).
  const env = ctx.env ?? process.env
  const codexAt = placeCodexJob(job.model, { pool, registry: ctx.poolConfig ?? (() => loadPoolConfig()), env })
  if (codexAt?.kind === 'refused') throw new KovoDispatchUsageError(`${job.stream}: ${codexAt.reason}`)
  const cli = codexAt?.kind === 'remote' ? { pool: 'remote', pin: statePin(), agy: null } : localCliPlacement(job, {
    pool, moveSession: opts.agyMoveSession === true, localPin: statePin, store: ctx.agyNodes ?? null, ErrorClass: KovoDispatchUsageError,
  })
  const pin = cli ? cli.pin : pool === 'local' ? null : statePin()
  const mirrorOnly = ext?.kind === 'mirrored' && !ext.localEnabled && !pin // `local` disabled: mirror nodes only
  const opsOffload = job.mode === OPS_MODE && !cli && pool !== 'local' && !pin // `local` disabled in the registry: ops runs on a remote node
  const jobPool = cli ? cli.pool : mirrorOnly || opsOffload ? 'remote' : pool
  if (jobPool === 'remote' && pin) throw new KovoDispatchUsageError(`${job.stream}: --pool remote impossible: ${pin}`)
  const kind = job.jobKind ?? (job.targetMirror ? 'code-audit' : cli ? 'codex-worker' : JOB_KIND)
  const remoteEligible = jobPool !== 'local' && !pin
  const mirror = ext?.kind === 'mirrored' && remoteEligible ? ext : null
  const resume = resumeFor(branch, ctx, remoteEligible)
  const remoteBaseRef = resume?.branchTipSha ?? ctx.headSha
  // The landing base rides the bundle, so its merge-base with the branch resolves on the node.
  const landingRef = implement && ctx.landingSha && ctx.landingSha !== remoteBaseRef ? [ctx.landingSha] : []
  const extraRefs = [...(job.extraRef ?? []), ...landingRef]
  const promptB64 = Buffer.from(prompt, 'utf8').toString('base64')
  const labels = normalizeLabels(job, job.stream, KovoDispatchUsageError)
  const cmdArgs = {
    stream: job.stream, mode: job.mode, model: job.model, baseSha: ctx.headSha, localWorktree: implement ? localWorktree : null, promptB64,
    resumeTip: resume?.branchTipSha ?? null, targetMirror: job.targetMirror ?? null, serviceTier: job.serviceTier ?? null, labels,
    effort, timeoutSec, external: Boolean(ctx.external), auditBranch: job.auditBranch ?? null, attach: job.attach ?? [],
    gateFailureLines: opts.gateFailureLines ?? [],
    landingLines: implement ? landingBaseShellLines(ctx.landingSha) : [],
  }
  const cmd = buildJobCommand(cmdArgs)
  // Remote codex: Opus-medium overflow variant on the non-attested workers (lib/codex-headroom-spill.mts), never built
  // when the Claude usage-quota lane excludes it (the spilled worker would spend the Claude subscription unmetered).
  const spillArgs = { ...cmdArgs, model: CODEX_SPILL_MODEL, effort: CODEX_SPILL_EFFORT, serviceTier: null }
  const spillCmd = codexAt?.kind === 'remote' ? buildJobCommand(spillArgs) : ''
  const gate = spillCmd ? spillGate(job, { allowKernel, kernelReview }, env) : { kernel: false, claudeQuotaAdmitted: false }
  const spillRegistry = spillCmd ? excludeBrokerNodes((ctx.poolConfig ?? (() => loadPoolConfig()))()) : []
  const spillFields = codexSpillFields(codexAt, { model: job.model, gate, spillCmd, spillKind: spillKindOf(job) }, spillRegistry)
  // run-batch launches `cmd` as ONE argv string (`bash -c` locally, `remote-exec --cmd`): check that final size here.
  const argOverflow = execArgOverflow(`${job.stream}: launch command`, cmd)
    ?? (spillFields.spill ? execArgOverflow(`${job.stream}: spill command`, spillCmd) : null)
  if (argOverflow) throw new KovoDispatchUsageError(argOverflow)
  return {
    stream: job.stream,
    mode: job.mode,
    model: job.model,
    claudeModel: alias,
    expectedModel,
    ...(effort ? { effort } : {}),
    ...(reviewEffort ? { reviewEffort } : {}),
    ...(reviewModel ? { reviewModel } : {}),
    ...labels,
    kind,
    lane: job.lane ?? defaultQuotaLane(job.mode),
    ...(job.targetMirror ? { targetMirror: job.targetMirror } : {}),
    ...(job.auditBranch ? { auditBranch: job.auditBranch } : {}),
    baseSha: ctx.headSha,
    branch,
    promptFile: job.promptFile,
    promptBytes,
    promptSha256: createHash('sha256').update(prompt).digest('hex'),
    ...(job.out ? { out: job.out } : {}),
    ...opsJobPlanFields(job, { offloaded: opsOffload }),
    placement: {
      scheduler: 'scripts/pool-scheduler.mjs selectNode (via run-batch runBatch)',
      pool: jobPool,
      candidates: jobPool === 'remote' ? ['remote'] : remoteEligible ? ['local', 'remote'] : ['local'],
      pinnedLocal: pin,
      ...(cli?.agy ? { agy: cli.agy } : {}),
      ...(codexAt?.kind === 'remote' ? { codex: codexAt } : {}),
      ...(resume ? { remoteEligible: true, branchTipSha: resume.branchTipSha } : {}),
      ...(mirror ? { externalMirror: { repo: mirror.repo, remoteRepoDir: mirror.remoteRepoDir, nodes: mirror.nodes } } : {}),
    },
    resume,
    local: {
      worktree: localWorktree,
      setup: implement ? ['bash', ...wtNewArgs(Boolean(ctx.external)), '--reuse', branch, localWorktree, ctx.headSha] : null,
      readOnly: !implement,
    },
    remote: remoteEligible
      ? {
          transport: 'scripts/pool-scheduler.mjs remote-exec (git bundle + scp, BatchMode ssh)',
          ship: {
            from: resume ? branch : 'HEAD', sha: remoteBaseRef, into: 'isolated remote worktree at that sha (remote branches untouched)',
            ...(extraRefs.length ? { extraRefs } : {}),
            ...(job.attach ? { attach: job.attach.map((p) => `$REMOTE_TMP/attachments/${basename(p)}`) } : {}),
          },
          symlinks: ['node_modules', 'worker/node_modules'],
          env: [ANTHROPIC_ENV_FILE, REMOTE_PATH_PREFIX, 'KOVO_DISPATCH_CLAUDE_BIN'],
          pullBack: implement
            ? {
                refspec: `+HEAD:refs/heads/${branch}`, forced: true, rescueOnFailure: true,
                ...(resume ? { from: resume.branchTipSha, syncLocalWorktree: resume.worktree, refuseIfDirty: true } : {}),
              }
            : null,
          relayResult: !implement,
        }
      : null,
    worker: {
      script: 'scripts/dispatch-worker.mjs',
      argv: buildWorkerArgv({
        mode: job.mode, model: job.model, worktree: implement ? localWorktree : '<node repo dir>',
        promptFile: '<node temp prompt file>', labels, effort,
      }),
      claudeArgs: ['-p', '--model', alias],
      memoryMax: 'dispatch-worker default (12G scope)',
    },
    ...codexJobPlanFields(job, { cwd: implement ? localWorktree : readOnlyDir }),
    ...agyJobPlanFields(job),
    ...(job.allowGeminiImplement ? { allowGeminiImplement: true } : {}),
    autoMerge: implement && autoMerge ? { cmd: buildMergeCommand(branch), lock: ctx.mergeLockDir } : null,
    ...(implement && autoMerge && mergePriority ? { mergePriority } : {}),
    // Only a named reason rides on the ticket: without one admitTicketLane lands a critical job at `high`.
    ...(implement && autoMerge && mergePriority === 'critical' ? { criticalReason: namedCriticalReason(job, opts) } : {}),
    ...(implement && autoMerge && job.drum ? { drum: job.drum } : {}),
    ...(implement && autoMerge && job.resliceOf ? { resliceOf: job.resliceOf } : {}),
    ...(implement && autoMerge ? proofGtJobCtx(job) : {}), // proveFlip / allowPlanDoc gates (job-done, before R3-05)
    kernelReview: implement && Boolean(job.kernelReview ?? kernelReview),
    ...(implement && (job.syncKernelReview ?? opts.syncKernelReview) ? { syncKernelReview: true } : {}),
    ...closesPostReviewsPlan(job, { implement, kernelReview: Boolean(job.kernelReview ?? kernelReview), opts }),
    allowKernel: implement && Boolean(job.allowKernel ?? allowKernel),
    ...(implement && job.sniperVerify ? { sniperVerify: job.sniperVerify } : {}),
    ...(pathPreflight.length ? { pathPreflight } : {}),
    ...(fileSizeWarnings.length ? { fileSizeWarnings } : {}),
    ...(seamPreamble && implement ? { seamPreamble: seamPreamble.applied ? 'applied' : `skipped:${seamPreamble.reason}` } : {}),
    runBatchJob: {
      name: job.stream,
      cmd,
      cwd: ctx.repoRoot,
      kind,
      repoDir: ctx.repoRoot,
      remoteBaseRef,
      remoteBundle: remoteEligible,
      ...(extraRefs.length && remoteEligible ? { remoteExtraRefs: extraRefs } : {}),
      ...(job.attach && remoteEligible ? { remoteAttach: job.attach } : {}), // remote-exec --attach
      ...(mirror ? { remoteRepoDir: mirror.remoteRepoDir } : {}), // remote-exec maps it to the node's mirror path
      ...(implement && remoteEligible ? { remoteBranch: branch } : {}), ...(job.mode === OPS_MODE ? { lightweight: true } : {}),
      ...(priority ? { priority } : {}),
      ...spillFields,
    },
  }
}

/**
 * Re-base a repo context on integration branch `ref`: jobs branch from its current tip (from main when the
 * branch does not exist yet, e.g. in --dry-run before ensureTargetBranch). `selfInHead` is re-probed at that sha.
 */
export function targetContext(ctx, ref, git = defaultGit) {
  const tip = ctx.branchTip(ref)
  const base = tip ?? ctx.branchTip('main')
  if (!base) throw new KovoDispatchUsageError(`--target-branch ${ref}: neither ${ref} nor main resolves to a commit`)
  const selfInHead = git(ctx.repoRoot, ['cat-file', '-e', `${base}:${SELF_REL}`]).code === 0
  return { ...ctx, headSha: base, landingSha: base, selfInHead, targetFrom: tip ? ref : 'main' }
}

/** Add path and file-size notes within the space left after selecting rules. */
function preflightPrompt(prompt, tracked, lineCount, maxBytes) {
  const pre = applyPathPreflight(prompt, tracked)
  const withPaths = Buffer.byteLength(pre.prompt, 'utf8') <= maxBytes ? pre : { prompt, notes: [] }
  const size = applyFileSizePreflight(withPaths.prompt, { tracked, lineCount })
  const sized = Buffer.byteLength(size.prompt, 'utf8') <= maxBytes ? size : { prompt: withPaths.prompt, tight: [] }
  return { prompt: sized.prompt, pathPreflight: withPaths.notes, fileSizeWarnings: sized.tight }
}

export function buildDispatchPlan(opts, ctx, { readFile = (p) => readFileSync(p, 'utf8'), trackedFiles, lineCount } = {}) {
  let tracked = trackedFiles
  const countLines = lineCount ?? repoLineCounter(ctx.repoRoot)
  const target = opts.targetBranch ?? null
  const autoMergeByJob = new Map(opts.dag?.map((n) => [n.job, n.autoMerge]))
  const nodes = jobNodes(opts)
  const leaseByStream = new Map(nodes.map((n) => [n.job.stream, n.lease]))
  const allowLedgersByStream = new Map(nodes.map((n) => [n.job.stream, n.allowLedgers !== false]))
  const originByStream = new Map(nodes.map((n) => [n.job.stream, n.leaseOrigin])) // owner / derived
  const jobs = opts.jobs.map((job) => {
    let prompt
    try {
      prompt = readFile(job.promptFile)
    } catch (err) {
      throw new KovoDispatchUsageError(`${job.stream}: cannot read prompt file ${job.promptFile}: ${err?.code ?? err?.message ?? err}`)
    }
    tracked ??= indexTrackedFiles(listTrackedFiles(ctx.repoRoot))
    const { pool, kernelReview, allowKernel } = opts
    const kernel = { kernelReview: job.kernelReview ?? kernelReview, allowKernel: job.allowKernel ?? allowKernel }
    const rules = selectMatchingRuleFiles(ctx.repoRoot, { ...kernel, mode: job.mode, lease: leaseByStream.get(job.stream) })
    const injectedRules = rules.map((r) => r.relPath)
    const briefBytes = Buffer.byteLength(prompt)
    const audit = job.auditBranch ? `\n\n${auditBriefSection(job.auditBranch)}` : ''
    const room = MAX_PROMPT_BYTES - briefBytes - Buffer.byteLength(audit) - 2
    const section = briefBytes ? formatInjectedRulesSection(rules, room) : ''
    const suffix = (section && `\n\n${section}`) + audit
    if (injectedRules.length && !section && briefBytes > 0 && briefBytes <= MAX_PROMPT_BYTES) {
      process.stderr.write(
        `[kovo-dispatch] RULE_POINTERS_OMITTED job=${job.stream} reason=max-prompt-bytes files=${injectedRules.join(',')}\n`,
      )
    }
    const wideLease = wideLeaseWarning({ mode: job.mode, audit: Boolean(job.targetMirror) || job.jobKind === 'code-audit', prompt })
    if (wideLease) process.stderr.write(`${formatWideLeaseWarning(job.stream, wideLease)}\n`)
    const pre = preflightPrompt(prompt, tracked, countLines, MAX_PROMPT_BYTES - Buffer.byteLength(suffix))
    const seamOff = opts.noSeamPreamble || Boolean(ctx.external)
    // DAG lease -> host lease section + Turn-0 neighborhood, budgeted behind rule pointers and the seam preamble.
    const leaseGlobs = leaseByStream.get(job.stream)
    if (leaseGlobs) {
      const seamBytes = job.mode === 'implement' && !seamOff ? Buffer.byteLength(SEAM_CONTRACT_PREAMBLE) + 3 : 0
      const leased = injectLeaseWithTurn0Neighborhood({
        promptText: pre.prompt, lease: leaseGlobs, allowKernel: kernel.allowKernel === true, repoDir: ctx.repoRoot,
        cacheDir: defaultSymbolMapCacheDir(), maxBytes: MAX_PROMPT_BYTES - Buffer.byteLength(suffix) - seamBytes,
      })
      process.stderr.write(`${formatLeaseBriefTelemetry(job.stream, leased)}\n`)
      pre.prompt = leased.injection.promptText
    }
    const seam = withSeamContractPreamble(pre.prompt + suffix, {
      mode: job.mode, disabled: seamOff, maxBytes: MAX_PROMPT_BYTES,
    })
    const autoMerge = autoMergeByJob.get(job) ?? opts.autoMerge
    const jobOpts = { ...pre, prompt: seam.prompt, pool, autoMerge: !target && autoMerge, ...kernel, seamPreamble: seam }
    jobOpts.mergePriority = opts.mergePriority
    jobOpts.priority = opts.priority
    jobOpts.criticalReason = opts.criticalReason ?? null
    jobOpts.agyMoveSession = opts.agyMoveSession === true
    jobOpts.lease = leaseByStream.get(job.stream) ?? null // the Gemini agent-docs-only implement opt-in reads it
    jobOpts.reviewEffort = opts.reviewEffort // R3-05 reviewer --effort default (a per-job "reviewEffort" wins)
    jobOpts.reviewModel = opts.reviewModel // R3-05 reviewer --review-model default (a per-job "reviewModel" wins)
    jobOpts.syncKernelReview = opts.syncKernelReview === true // a per-job "syncKernelReview" wins in buildJobPlan
    if (job.mode === 'implement' && !ctx.external) {
      const branch = `${BRANCH_PREFIX}${job.stream}`
      const tip = ctx.branchExists(branch) ? ctx.branchTip(branch) : null
      const at = { repoRoot: ctx.repoRoot, env: ctx.env ?? process.env, branch, main: ctx.headSha, tip, git: defaultGit }
      jobOpts.gateFailureLines = jobGateFailureLines(at)
    }
    const built = buildJobPlan(job, ctx, { ...jobOpts, effort: opts.effort, timeoutSec: opts.timeoutSec ?? null })
    const lease = leaseByStream.get(job.stream) // S-P1-01: gated again before landing (landWithLeaseGate)
    const leased = lease
      ? { ...built, lease, allowLedgers: allowLedgersByStream.get(job.stream), leaseOrigin: originByStream.get(job.stream) } : built
    const jp = wideLease ? { ...leased, wideLease } : leased
    const lock = target ? targetLockDir(ctx.commonDir, target) : null
    if (!target || !autoMerge || jp.mode !== 'implement') return { ...jp, injectedRules }
    return { ...jp, injectedRules, targetMerge: { into: target, lock, gate: 'none (promotion gates)' } }
  })
  // --target-branch: no per-job main merge; green implement jobs fast-merge onto the target instead.
  const mainMerge = !target && jobs.some((j) => j.autoMerge)
  return {
    dryRun: Boolean(opts.dryRun),
    repoRoot: ctx.repoRoot,
    ...(ctx.external ? { external: true } : {}),
    baseSha: ctx.headSha,
    ...(opts.waveTitle ? { waveTitle: opts.waveTitle } : {}),
    pool: opts.pool,
    autoMerge: mainMerge,
    ...(planIsHeld(jobs) ? { hold: true } : {}),
    autoRepair: repairBudget(opts, mainMerge),
    premerge: premergePlan(opts),
    targetBranch: target
      ? {
          ref: target, from: ctx.targetFrom ?? target, baseSha: ctx.headSha, intMerge: Boolean(opts.autoMerge),
          lock: targetLockDir(ctx.commonDir, target), promoteMain: opts.promoteMain ? buildPromoteCommand(target) : null,
        }
      : null,
    timeoutSec: opts.timeoutSec ?? null,
    mergeLock: ctx.mergeLockDir,
    jobs,
  }
}

/** run-batch opts for a plan (constructed directly; jobs were validated by normalizeJob/buildJobPlan). */
export function buildRunBatchOptions(plan, { hookCmd, logDir } = {}) {
  return {
    jobs: plan.jobs.map((j) => ({ ...j.runBatchJob })),
    maxParallel: Infinity,
    failFast: false,
    keepRunning: false,
    logDir,
    onJobDone: hookCmd,
    jobTimeoutSec: plan.timeoutSec ?? undefined,
    // An all-codex plan (a --dag codex node) runs as a local batch: run-batch's `remote` mode has no local node.
    // An external plan whose jobs are all mirror-only (`local` disabled) runs remote: no implicit local node.
    pool: plan.jobs.every((j) => j.placement.pool === 'local') && plan.pool === 'remote' ? 'local'
      : plan.external && plan.jobs.every((j) => j.placement.pool === 'remote') ? 'remote' : plan.pool,
    jobKind: JOB_KIND,
  }
}

// ---------------------------------------------------------------------------------------------
// worker-exec (runs on the placed node)
// ---------------------------------------------------------------------------------------------

/** Swap ONLY the claude `--model` value (dispatch-worker pins `opus`); every other arg is untouched. */
export function rewriteClaudeModelArgs(args, alias) {
  if (!Array.isArray(args) || alias === 'opus') return args
  const isClaude = args.includes('-p') && args.includes('--output-format') && args.includes('stream-json')
  if (!isClaude) return args
  const i = args.findIndex((a, k) => a === '--model' && args[k + 1] === 'opus')
  if (i < 0) return args
  const next = [...args]
  next[i + 1] = alias
  return next
}

export function createModelSpawn(alias, spawnImpl = nodeSpawn) {
  if (alias === 'opus') return spawnImpl
  return (command, args, options) => spawnImpl(command, rewriteClaudeModelArgs(args, alias), options)
}

function parseWorkerExecArgs(argv) {
  const o = {}
  for (let i = 0; i < argv.length; i++) {
    const flag = argv[i]
    const val = () => {
      if (i + 1 >= argv.length) throw new KovoDispatchUsageError(`worker-exec: ${flag} requires a value`)
      return argv[++i]
    }
    if (flag === '--stream') o.stream = val()
    else if (flag === '--mode') o.mode = choice('worker-exec --mode', val(), DISPATCH_MODES)
    else if (flag === '--model') o.model = modelChoice('worker-exec --model', val())
    else if (flag === '--service-tier') o.serviceTier = val()
    else if (flag === '--effort') o.effort = val()
    else if (flag === '--base') o.base = val()
    else if (flag === '--local-worktree') o.localWorktree = val()
    else if (flag === '--prompt-b64') o.promptB64 = val()
    else if (flag === '--resume-tip') o.resumeTip = val()
    else if (flag === '--target-mirror') o.targetMirror = val()
    else if (flag === AUDIT_BRANCH_FLAG) o.auditBranch = val()
    else if (flag === ATTACH_FLAG) (o.attach ??= []).push(val())
    else if (flag === EXTERNAL_WORKER_EXEC_FLAG) o.externalRepo = true
    else throw new KovoDispatchUsageError(`worker-exec: unknown option ${flag}`)
  }
  if (!o.stream || !STREAM_RE.test(o.stream) || !o.mode || !o.model || !SHA_RE.test(o.base ?? '') || !o.promptB64) {
    throw new KovoDispatchUsageError('worker-exec needs --stream --mode --model --base <sha> --prompt-b64')
  }
  if (o.mode === 'implement' && !o.localWorktree) throw new KovoDispatchUsageError('worker-exec: implement needs --local-worktree')
  if (o.resumeTip !== undefined && !SHA_RE.test(o.resumeTip)) throw new KovoDispatchUsageError('worker-exec: --resume-tip needs a commit sha')
  const effortError = o.effort === undefined ? null : effortChoiceError('worker-exec --effort', o.effort)
  if (effortError || (o.effort !== undefined && isLocalCliModel(o.model))) {
    throw new KovoDispatchUsageError(effortError ?? 'worker-exec: --effort only applies to Claude models')
  }
  const mirrorAt = { baseDir: '/', where: 'worker-exec', stream: o.stream }
  if (o.targetMirror !== undefined) o.targetMirror = normalizeTargetMirror(o.targetMirror, o.mode, mirrorAt)
  if (o.auditBranch !== undefined) normalizeAuditBranch(o, o.mode, 'worker-exec')
  return o
}

/** Local resume tip: legacy `--resume-tip` flag, else the local-only env var buildJobCommand sets (sha-validated). */
function resolveResumeTip(o, env) {
  if (o.resumeTip) return o.resumeTip
  const v = env[RESUME_TIP_ENV]
  if (v === undefined || v === '') return null
  if (!SHA_RE.test(v)) throw new KovoDispatchUsageError(`worker-exec: ${RESUME_TIP_ENV} needs a commit sha`)
  return v
}

const CHECKPOINT_EXCLUDES = WORKTREE_CHECKPOINT_EXCLUDES

/** Commit whatever a failed / timed-out implement worker left (never the handoff file / module symlinks). */
function rescueRemoteWorktree(wt, { stream, exitCode, git = defaultGit }) {
  // A SIGTERM'd (timed-out) worker aborts with ABORT_EXIT_CODE: checkpoint it like any other failure.
  const subject = exitCode === ABORT_EXIT_CODE ? timeoutCheckpointSubject(stream) : rescueWipSubject(stream, exitCode)
  const { committed } = checkpointWorktree(wt, { subject, git, excludes: CHECKPOINT_EXCLUDES })
  let handoffB64 = '-'
  const hp = join(wt, HANDOFF_FILENAME)
  if (existsSync(hp)) handoffB64 = Buffer.from(readFileSync(hp, 'utf8'), 'utf8').toString('base64')
  return `${RESCUE_MARKER}exit=${exitCode} committed=${committed ? 1 : 0} handoff_b64=${handoffB64}`
}

/**
 * Zero-LLM PRE_GATE_OXFMT inside worker-exec, right after a clean implement exit 0 and BEFORE remote-exec
 * bundles the branch back: identical on local and remote nodes, so a remote branch (no local worktree at
 * job-done) never reaches the merge gate with format-only drift. Never throws, never fails the job.
 */
export function runWorkerExecOxfmt(worktree, { stream, base, env, say, git = defaultGit, spawnSync: spawnImpl = spawnSync }) {
  try {
    const branch = git(worktree, ['rev-parse', '--abbrev-ref', 'HEAD']).stdout
    const job = { stream, mode: 'implement', branch: branch && branch !== 'HEAD' ? branch : null, localWorktree: worktree }
    return runPreGateOxfmtAll(job, { env, say, git, base, spawnSync: spawnImpl })
  } catch (err) {
    say(`[kovo-dispatch] PRE_GATE_OXFMT job=${stream} fixed=0 reason=error:${String(err?.message ?? err).split('\n')[0]}`)
    return { fixed: false, reason: 'error' }
  }
}

/**
 * job-done PRE_GATE_OXFMT safety net: with no local worktree (a remote branch pulled back, or a resumed
 * branch from an older worker-exec), check `job.branch` out in a throwaway worktree (node_modules
 * symlinked), run the same pre-gate there, and always remove it in `finally`.
 */
export function preGateOxfmtWithScratch(job, deps = {}) {
  const exists = deps.exists ?? existsSync
  const say = deps.say ?? (() => {})
  if (job.mode !== 'implement' || !job.branch || (job.localWorktree && exists(job.localWorktree)) || !deps.repoRoot) {
    return runPreGateOxfmtAll(job, deps)
  }
  const git = deps.git ?? defaultGit
  const dir = mkdtempSync(join(resolveKovoTmpDir(deps.env ?? process.env), 'kovo-pregate-oxfmt-'))
  const wt = join(dir, 'wt')
  try {
    if (git(deps.repoRoot, ['worktree', 'add', '--quiet', wt, job.branch]).code !== 0) {
      say(`[kovo-dispatch] PRE_GATE_OXFMT job=${job.stream} fixed=0 reason=scratch-worktree-failed`)
      return { fixed: false, reason: 'scratch-worktree-failed' }
    }
    for (const nm of ['node_modules', join('worker', 'node_modules')]) {
      const src = join(deps.repoRoot, nm)
      if (existsSync(src) && existsSync(dirname(join(wt, nm))) && !existsSync(join(wt, nm))) symlinkSync(src, join(wt, nm))
    }
    return runPreGateOxfmtAll({ ...job, localWorktree: wt }, { ...deps, git })
  } finally {
    git(deps.repoRoot, ['worktree', 'remove', '--force', wt])
    rmSync(dir, { recursive: true, force: true })
    git(deps.repoRoot, ['worktree', 'prune'])
  }
}

export async function runWorkerExec(argv, deps = {}) {
  const env = ensureKovoTmpEnv(deps.env ?? process.env) // worker + tsx/test children stay off /tmp tmpfs
  const stdout = deps.stdout ?? process.stdout
  const stderr = deps.stderr ?? process.stderr
  const cwd = deps.cwd ?? process.cwd()
  const o = parseWorkerExecArgs(argv)
  const labels = labelsFromEnv(env) // display-only title / why exported by buildJobCommand
  const remote = env.KOVO_POOL_REMOTE === '1'
  const node = env.KOVO_POOL_NODE || (remote ? env.KOVO_POOL_HOST || 'remote' : 'local')
  const { alias, expectedModel, backend, workerModel } = resolveModel(o.model, o.serviceTier)
  // opus-cyber / fable-cyber pin their model inside dispatch-worker (`--model`); the claude spawn keeps the plain Opus seam.
  const spawnAlias = workerModel ? 'opus' : alias // dispatch-worker spawns `claude --model <expectedModel>`

  // One Node-pin preflight for every backend (claude, fable seam, codex, agy): a host without the pinned Node gets the
  // typed exit-78 refusal here, before any worker-env build (resolveWorkerEnv throws NODE_RUNTIME_MISMATCH).
  const nodeBin = resolveWorkerNodeBin(env, deps.nodeRuntime ?? process)
  if (nodeBin.kind === 'missing') {
    stderr.write(`[kovo-dispatch] ${nodeBin.line}\n`)
    stdout.write(`${DONE_PREFIX} status=failed exit=${NODE_RUNTIME_MISMATCH_EXIT} stream=${o.stream} mode=${o.mode} model=${expectedModel} node=${node} reason=node-runtime-mismatch\n`)
    return NODE_RUNTIME_MISMATCH_EXIT
  }

  // Fail fast if dispatch-worker stops pinning `--model opus` (the fable seam would silently no-op).
  if (spawnAlias !== 'opus' && !backend) {
    const probe = buildClaudeInvocation({ mode: o.mode, worktree: cwd, prompt: '', baseEnv: env }).args
    if (rewriteClaudeModelArgs(probe, alias) === probe) {
      stderr.write(`[kovo-dispatch] error: dispatch-worker claude args no longer carry --model opus; cannot pin ${alias}\n`)
      return USAGE_EXIT_CODE
    }
  }

  let worktree = o.targetMirror ?? cwd // read-only audits run inside the external repo mirror
  if (o.mode === 'implement' && !remote) {
    worktree = o.localWorktree
    if (resolveResumeTip(o, env)) {
      // A remote-eligible resume placed (or fallen back) local: re-attach the worktree detached for the pull-back.
      const re = reattachResumeWorktree({ worktree, branch: `${BRANCH_PREFIX}${o.stream}`, git: deps.git })
      if (!re.ok) {
        stderr.write(`[kovo-dispatch] RESUME_SYNC_REFUSED job=${o.stream} worktree=${worktree} reason=${re.reason}\n`)
        stdout.write(`${DONE_PREFIX} status=failed exit=1 stream=${o.stream} mode=${o.mode} model=${expectedModel} node=${node} reason=resume-sync\n`)
        return 1
      }
    }
    const wtArgs = [...wtNewArgs(Boolean(o.externalRepo)), '--reuse', `${BRANCH_PREFIX}${o.stream}`, worktree, o.base]
    const setup = spawnSync('bash', wtArgs, { cwd, env, encoding: 'utf8' })
    if (setup.status !== 0) {
      stderr.write(`[kovo-dispatch] error: worktree setup failed for ${o.stream}: ${(setup.stderr || setup.stdout || '').trim().split('\n').slice(-3).join(' | ')}\n`)
      stdout.write(`${DONE_PREFIX} status=failed exit=1 stream=${o.stream} mode=${o.mode} model=${expectedModel} node=${node} reason=worktree-setup\n`)
      return 1
    }
  }

  // --audit-branch: the read-only worker runs inside a detached worktree of <ref> (+ <ref>.diff), removed below.
  const mirrorOf = (ref) => openAuditMirror({ repoRoot: cwd, ref, git: deps.git ?? defaultGit, scratchRoot: resolveKovoTmpDir(env) })
  const audit = o.auditBranch ? mirrorOf(o.auditBranch) : null
  if (audit && !audit.ok) {
    stderr.write(`[kovo-dispatch] AUDIT_MIRROR_FAILED job=${o.stream} ref=${o.auditBranch} reason=${audit.reason}\n`)
    const done = `status=failed exit=1 stream=${o.stream} mode=${o.mode} model=${expectedModel} node=${node}`
    stdout.write(`${DONE_PREFIX} ${done} reason=audit-mirror\n`)
    return 1
  }
  if (audit) {
    worktree = audit.dir
    stderr.write(`[kovo-dispatch] AUDIT_MIRROR job=${o.stream} ref=${o.auditBranch} base=${audit.base} dir=${audit.dir}\n`)
  }
  // Same-conversation resume (kovo-dispatch-worker-session.mts): a Claude implement worker runs the dispatcher's session.
  const session = openWorkerExecSession({ implement: o.mode === 'implement', remote, claude: !backend, env, node, worktree,
    stream: o.stream, say: (l) => stderr.write(`${l}\n`), nowMs: Date.now() })
  // WORKER-STEER-3: git-exclude + announce the operator inbox (a live job-log marker kovo-steer.mts resolves). The inbox
  // lives in the worktree, so only a job that owns its checkout gets one: an implement worktree or a per-job audit
  // mirror. A shared repo root / node repo dir or a read-only target mirror would hand one inbox to every concurrent
  // job (a steer, even --terminate, reaching the wrong stream), so those jobs announce none and kovo-steer fails closed.
  const ownsWorktree = o.mode === 'implement' || audit !== null
  const opensInbox = ownsWorktree && (backend || claudeWorkerLoadsHooks(o.mode))
  const inbox = opensInbox ? openWorkerInbox({ stream: o.stream, backend: backend ?? 'claude', node,
    host: env.KOVO_POOL_HOST || null, worktree, sessionId: null, announce: (l) => stderr.write(`${l}\n`) }) : null
  const prompt = withAttachedFiles(Buffer.from(o.promptB64, 'base64').toString('utf8'), o.attach ?? [], env)
  const tmp = mkdtempSync(join(resolveKovoTmpDir(env), 'kovo-dispatch-prompt-'))
  const promptFile = join(tmp, 'prompt.md')
  writeGeneratedBrief(promptFile, prompt)
  const controller = new AbortController()
  const onSignal = () => controller.abort()
  process.once('SIGINT', onSignal)
  process.once('SIGTERM', onSignal)
  const capture = createProgressPassthrough(stdout) // PROGRESS heartbeats stream live; the rest prints at exit
  // Per-job KOVO_JOB_* vars stay readable in-process; every worker child spawn drops them (dispatch-job-env.mts).
  // KOVO_WORKER_BRIEF + KOVO_WORKER_STREAM: scripts/worker-self-check.sh runs the brief's `## Deliverable Check`
  // manifest against the worktree (a cutover-shaped stream requires one); both survive the KOVO_JOB_* strip.
  const workerEnv = { ...env, KOVO_WORKER_BRIEF: promptFile, [WORKER_SELF_CHECK_STREAM_ENV]: o.stream, ...workerGateFailuresEnv(env) }
  let handle = null
  let res = { exitCode: 1 }
  try {
    if (backend) {
      const cliOpts = { ...o, worktree, prompt: readFileSync(promptFile, 'utf8'), env: workerEnv, signal: controller.signal }
      const agy = backend === AGY_BACKEND
      const runCodex = deps.runCodexWorker ?? runCodexWorker
      res = agy ? await runAgyWorker(cliOpts) : await runCodex({ ...cliOpts, spawnImpl: deps.codexSpawnImpl })
      for (const w of res.warnings ?? []) stderr.write(`[dispatch-${backend}] WARN ${w}\n`)
      capture.write(`${agy ? formatAgyDone(res, { mode: o.mode }) : formatCodexDone(res, { mode: o.mode })}\n`)
    } else res = await (deps.runDispatch ?? runDispatch)(buildWorkerArgv({ ...o, worktree, promptFile, labels }), {
      env: { ...workerEnv, [WORKER_STREAM_ENV]: o.stream }, // shared-checkout registry key + log name (labels ride argv)
      stdout: capture,
      stderr,
      signal: controller.signal,
      spawnImpl: session.wrap(createModelSpawn(spawnAlias, deps.spawnImpl)),
      onWorkerStart: (info) => {
        handle = (deps.registerWorkerStart ?? registerWorkerStart)(info)
      },
    })
  } finally {
    ;(deps.registerWorkerExit ?? registerWorkerExit)(handle, res.exitCode, { oom: Boolean(res.oom) })
    inbox?.settle(res.threadId ?? null) // a codex thread id routes a late steer to `codex queue`
    session.settle() // a pool node stashes the transcript in its stream-keyed store before remote-exec tears $WT down
    process.off('SIGINT', onSignal)
    process.off('SIGTERM', onSignal)
    rmSync(tmp, { recursive: true, force: true })
    audit?.close()
  }

  let exitCode = res.exitCode
  const lines = [session.marker()].filter(Boolean) // WORKER_SESSION: the dispatcher ledgers (sessionId, node, worktree)
  // Every mode relays its untruncated final result (the summary block is clipped): research/review `--out` files and
  // the post-merge P0 supervisor's `LEASE_WIDEN:` lines (post-merge-p0-widen.mts) both read this marker, local or remote.
  // An unreadable worker log is a host fault (INFRA_FAULT_EXIT: retried, never blamed), not a missing result.
  const result = exitCode === 0 ? readWorkerResult(res, extractFinalResult) : { kind: 'none' }
  if (result.kind === 'text') lines.push(`${RESULT_MARKER}${Buffer.from(result.text, 'utf8').toString('base64')}`)
  if (result.kind === 'infra_fault') {
    stderr.write(`[kovo-dispatch] ${RESULT_LOG_UNREADABLE} job=${o.stream} ${result.detail}\n`)
    exitCode = INFRA_FAULT_EXIT
  }
  // handoff_override receipt (gate-override.mts): relayed before a remote node tears $WT down (job-done settles it).
  const gateOverride = o.mode === 'implement' ? gateOverrideMarkerLine(worktree) : null
  if (gateOverride) lines.push(gateOverride)
  if (exitCode === 0 && o.mode === 'implement' && o.externalRepo) {
    stderr.write(`[kovo-dispatch] PRE_GATE_OXFMT job=${o.stream} fixed=0 reason=external-repo\n`)
  } else if (exitCode === 0 && o.mode === 'implement') {
    const say = (l) => stderr.write(`${l}\n`)
    const oxfmtDeps = { stream: o.stream, base: o.base, env, say, git: deps.git ?? defaultGit, spawnSync: deps.spawnSync }
    const formatted = (deps.workerExecOxfmt ?? runWorkerExecOxfmt)(worktree, oxfmtDeps)
    const bound = preGateOxfmtShaLine(formatted, worktree, oxfmtDeps.git) // job-done skips its re-run on this head
    if (bound) lines.push(bound)
  }
  let transportExit = exitCode
  if (o.mode === 'implement' && exitCode !== 0 && (remote || exitCode === ABORT_EXIT_CODE)) {
    lines.push(rescueRemoteWorktree(worktree, { stream: o.stream, exitCode, git: deps.git }))
    if (remote) transportExit = 0 // the RESCUE marker carries the real code
  }
  // Research handoffs live outside the repo (on whichever node ran): relay the record for the <synthetic> retry.
  const outOfRepoHandoff = OUT_OF_REPO_HANDOFF_MODES.includes(o.mode) && exitCode === HANDOFF_EXIT_CODE
  const researchHandoff = outOfRepoHandoff ? readOr(res.handoffPath, null) : null
  if (researchHandoff) stdout.write(`${RESEARCH_HANDOFF_MARKER}${Buffer.from(researchHandoff, 'utf8').toString('base64')}\n`)
  stdout.write(capture.text())
  for (const l of lines) stdout.write(`${l}\n`)
  const rescued = lines.some((l) => l.startsWith(RESCUE_MARKER)) ? ' rescued=1' : ''
  const where = `stream=${o.stream} mode=${o.mode} model=${expectedModel} node=${node}`
  stdout.write(`${DONE_PREFIX} status=${statusForExit(exitCode)} exit=${exitCode} ${where}${rescued}${doneReason(res)}\n`)
  return transportExit
}

/** Typed DONE `reason=` the escalation walker reads (the cyber-tier custody miss / proxy model mismatch). */
const doneReason = (res) => (CYBER_REFUSAL_REASONS.includes(res.reason) ? ` reason=${res.reason}` : '')

// ---------------------------------------------------------------------------------------------
// Dispatcher main
// ---------------------------------------------------------------------------------------------

/** Pool registry for ladder / cooldown lookups (deps.poolNodes overrides the config, as in run-batch); never a brokerNode. */
const poolRegistry = (deps, env) =>
  excludeBrokerNodes([deps.poolNodes ?? (deps.loadPoolConfig ?? loadPoolConfig)({ env })].flat().filter((n) => n?.name))

function poolConfigOk(env, deps, stderr) {
  try {
    ;(deps.loadPoolConfig ?? loadPoolConfig)({ env }) // fail fast on a malformed pool registry
    return true
  } catch (err) {
    if (!(err instanceof PoolConfigError)) throw err
    stderr.write(`[kovo-dispatch] error: ${err.message}\n`)
    return false
  }
}

/**
 * Before dispatch: a clean checked-out resume worktree is detached so remote-exec's forced pull-back
 * can update agents/<stream>. If it turned dirty since planning, the job is pinned local (fail closed).
 */
export function prepareResume(job, { git = defaultGit, say = () => {} } = {}) {
  if (!job.resume?.detachDuringRemote) return job
  const d = detachResumeWorktree({ worktree: job.resume.worktree, branchTipSha: job.resume.branchTipSha, git, say })
  if (d.ok && d.via === 'remote_pull') {
    say(`[kovo-dispatch] RESUME_REMOTE_PULL job=${job.stream} worktree=${job.resume.worktree} reason=${d.reason}`)
  }
  if (d.ok) return job
  say(`[kovo-dispatch] RESUME_PINNED_LOCAL job=${job.stream} worktree=${job.resume.worktree} reason=${d.reason}`)
  job.resume = null
  job.placement = { ...job.placement, candidates: ['local'], pinnedLocal: d.reason, remoteEligible: false }
  job.remote = null
  const { remoteBranch: _drop, ...rb } = job.runBatchJob
  job.runBatchJob = { ...rb, remoteBundle: false, remoteBaseRef: job.baseSha } // a resume tip on an attached worktree is a no-op
  return job
}

/** Re-attach a detached resume worktree; a refusal leaves edits untouched and prints a diagnostic. */
export function syncResumeWorktree(stream, resume, { git = defaultGit, say = () => {}, exists } = {}) {
  const r = reattachResumeWorktree({ worktree: resume.worktree, branch: resume.branch ?? `${BRANCH_PREFIX}${stream}`, git, exists })
  if (!r.ok) {
    say(
      `[kovo-dispatch] RESUME_SYNC_REFUSED job=${stream} worktree=${resume.worktree} reason=${r.reason} ` +
        `(commits are on ${resume.branch ?? `${BRANCH_PREFIX}${stream}`}; save your edits, then git checkout it there)`,
    )
  }
  return r
}

/** `job-done` hook: re-attach the resume worktree onto the pulled-back tip first, then the shared hook. */
export async function runJobDoneWithResume(argv, deps = {}) {
  const env = deps.env ?? process.env
  const stderr = deps.stderr ?? process.stderr
  const i = argv.indexOf('--ctx')
  let external = false
  if (i >= 0 && argv[i + 1]) {
    let job = null
    try {
      const ctx = JSON.parse(readFileSync(argv[i + 1], 'utf8'))
      job = ctx.jobs?.[env.JOB_NAME] ?? null
      external = ctx.external === true
    } catch {
      job = null // runJobDone reports the unreadable ctx itself
    }
    if (job?.resume) syncResumeWorktree(job.stream, job.resume, { git: deps.git, say: (l) => stderr.write(`${l}\n`) })
  }
  const runKernelReview = (job, gateDeps) =>
    checkAgentDocsDispatch(job, { ...gateDeps, isDocsAuthor: isGeminiAgentDocsAuthor }) ??
    runKernelGuardedPreMerge(job, gateDeps, (j, d) => preMergeSeamResult(runPreMergeChain(j, d)))
  const salvage = external ? { salvageHandoff: externalSalvageSkip } : {} // guardian tsc + sim-gate never verify it
  return runJobDone(argv, { preGateOxfmt: preGateOxfmtWithScratch, runKernelReview, ...salvage, ...deps })
}

const labelFieldsOf = (j) => labelLogFields({ title: j.title, why: j.why })

function logDispatchStart(plan, say, labelsLogged = false) {
  const jobsLine = plan.jobs.map((j) => `${j.stream}:${j.mode}/${j.model}${j.placement.pinnedLocal ? '@local' : ''}`).join(' ')
  const target = `${plan.hold ? ' hold=1' : ''}${plan.targetBranch ? ` target=${plan.targetBranch.ref}` : ''}`
  const head = `jobs=${plan.jobs.length} pool=${plan.pool} base=${plan.baseSha.slice(0, 8)} auto_merge=${plan.autoMerge ? 1 : 0}${target}`
  const labels = plan.jobs.length === 1 && !labelsLogged ? labelFieldsOf(plan.jobs[0]) : ''
  say(`[kovo-dispatch] start ${head}${waveTitleLogField(plan.waveTitle)} ${jobsLine}${labels}`)
  if (plan.jobs.length > 1) {
    for (const j of plan.jobs) if (j.title || j.why) say(`[kovo-dispatch] spawn job=${j.stream}${labelFieldsOf(j)}`)
  }
}

/** Run the plan and its per-job hooks, then apply cooldowns and eligible merge repairs. */
async function executePlan(plan, opts, deps) {
  const env = ensureKovoTmpEnv(deps.env ?? process.env) // run-batch, hooks, remote-exec stay off /tmp tmpfs
  const stderr = deps.stderr ?? process.stderr
  const say = (l) => stderr.write(`${l}\n`)
  const parts = splitCodexRemotePlan(plan, splitLocalCliPlan) // one pool mode + node set per run-batch (remote CLI jobs alone)
  if (parts.length > 1 || parts[0] !== plan) return executePlanParts(plan, parts, opts, deps)
  const probe = deps.probePool ?? ((nodes) => probePool({ nodes })) // agy quota ties: live headroom at job start
  const registry = () => poolRegistry(deps, env) // (the settle loop below keeps its own lazily loaded copy)
  const agyBatch = await startAgyBatch(plan.jobs, { env, say, poolNodes: deps.poolNodes, registry, probePool: probe, computeHeadroom })
  if (!agyBatch.ok) { // every placed agy node offline at job start: infra exit 75, re-placed once (agy-node-lost-retry)
    const exit = agyBatch.kind === 'nodes-offline' ? REMOTE_UNREACHABLE_EXIT_CODE : 1
    return { exitCode: exit, rows: plan.jobs.map((j) => ({ ...unplacedRow(j), exit, detail: 'agy-session-start' })) }
  }
  // remote agy / codex: own node(s) only, plus a remote codex job's spill nodes (its `nodes` scope holds it until it spills)
  const cliNodes = withSpillPoolNodes(plan.jobs, codexBatchPoolNodes(plan.jobs, agyBatch.poolNodes, registry), registry)
  const poolNodes = cliNodes === null ? null : externalBatchPoolNodes(plan, cliNodes, registry) // external: mirrors only
  if (poolNodes === null) return { exitCode: 1, rows: plan.jobs.map((j) => ({ ...unplacedRow(j), detail: CODEX_AUTH_MISSING })) }
  const tmp = mkdtempSync(join(resolveKovoTmpDir(env), 'kovo-dispatch-run-'))
  const resultsDir = join(tmp, 'results')
  mkdirSync(resultsDir)
  const ctxFile = join(tmp, 'ctx.json')
  const git = deps.git ?? defaultGit
  for (const j of plan.jobs) prepareResume(j, { git, say })
  deps.sessions.arm(plan) // ledger `running` + the local-only worker session env line
  const jobLogDir = resolveLogDir({}, env) // WORKER-STEER-3 pointer: kovo-steer.mts finds each job's live log here
  for (const j of plan.jobs) publishDispatchedStream({ stream: j.stream, backend: resolveModel(j.model, j.serviceTier).backend ?? 'claude',
    jobLogDir, worktreeDir: j.local.worktree }, env)
  const oversize = plan.jobs.filter((j) => j.seamPreamble === 'skipped:max-prompt-bytes')
  for (const j of oversize) stderr.write(`[kovo-dispatch] SEAM_PREAMBLE_SKIPPED job=${j.stream} reason=max-prompt-bytes\n`)
  const jobCtx = Object.fromEntries(
    plan.jobs.map((j) => [
      j.stream,
      { stream: j.stream, mode: j.mode, branch: j.branch, baseSha: j.baseSha, localWorktree: j.local.worktree, out: j.out ?? null,
        promptFile: j.promptFile ?? null, // the brief's `## Deliverable Check` (no-commits-outcome.mts already-on-main)
        lease: j.lease ?? null, // already-on-main evidence: the landed commits must touch the stream's lease
        autoMerge: Boolean(j.autoMerge), postJobPool: opts.postJobPool ?? 'auto', // decoupled from --pool (local-only CLIs)
        landsOnTarget: Boolean(j.targetMerge), // B-05: --target-branch landings need the R3-05 lane for kernel diffs too
        deferMerge: Boolean(j.autoMerge && deps.mergeTrain), noPreEnqueueCheck: Boolean(opts.noPreEnqueueCheck),
        ...(plan.external ? EXTERNAL_JOB_GATES : kernelGuardJobCtx(j, premergeJobCtx(j, plan.premerge, opts))),
        placementLane: j.runBatchJob.priority ?? j.mergePriority ?? null, // the job-done picks (pre-enqueue check)
        mergePriority: j.mergePriority ?? null, model: j.model, // checkAgentDocsDispatch: Neon agent-docs authors pass
        ...(j.resliceOf ? { resliceOf: j.resliceOf } : {}), // merge-train ticket lineage (declaredSlice)
        ...proofGtJobCtx(j), // drum / proveFlip / allowPlanDoc: the Proof-GT enqueue gates (proof-gt-enqueue-gates.mts)
        ...(j.reviewEffort ? { reviewEffort: j.reviewEffort } : {}), // R3-05 reviewer --effort (kovo-dispatch-kernel-review)
        ...(j.reviewModel ? { reviewModel: j.reviewModel } : {}), // R3-05 reviewer override
        ...(j.closesPostReviews ? { closesPostReviews: j.closesPostReviews } : {}), // sync R3-05 host commit closes
        ...(j.sniperVerify ? { sniperVerify: j.sniperVerify } : {}), // job-done warm-farm gate before R3-05
        startTip: j.branch ? branchStartTip(plan.repoRoot, j.branch, git) : null,
        ...(j.resume?.detachDuringRemote ? { resume: { branch: j.branch, worktree: j.resume.worktree } } : {}) },
    ]),
  )
  const external = plan.external ? { external: true } : {} // job-done skips the guardian salvage verify
  const ctxJson = { repoRoot: plan.repoRoot, ...external, mergeLockDir: plan.mergeLock, resultsDir, jobs: jobCtx }
  writeFileSync(ctxFile, JSON.stringify(ctxJson), { mode: 0o600 })
  const hookCmd = `${shellQuote(process.execPath)} ${shellQuote(SELF)} job-done --ctx ${shellQuote(ctxFile)}`
  logDispatchStart(plan, say, deps.labelsLogged)
  // Proof-GT jobs: the pool workers (and the prove-flip gate's node) get the coordinator's cassette bundles first.
  await (deps.syncProofGtCassettes ?? syncProofGtCassettesForJobs)(plan.jobs, needsProofGtCassettes, { env, say })
  const nodeStart = opts.nodeStart ?? null // --dag only (kovo-dispatch-dag-early-start.mts)
  const deferred = nodeStart?.defersJobDone() === true // an early start: job-done runs once the upstreams landed
  try {
    const sink = { write: () => true } // run-batch's own table is replaced by the summary below
    const { inflightLedger, poolProbeCache, signalTarget } = deps // --dag: shared ledger + probe cache, per-run signal fan-out
    const batchDeps = { env, stdout: sink, stderr, hookDrainMs: HOOK_DRAIN_MS, inflightLedger, poolProbeCache, poolNodes, signalTarget }
    let jobs
    try {
      ;({ jobs } = await (deps.runBatch ?? runBatch)(buildRunBatchOptions(plan, { hookCmd: deferred ? undefined : hookCmd }), batchDeps))
    } finally {
      // Idempotent: the job-done hook normally re-attached already; this covers killed / hook-less jobs.
      for (const j of plan.jobs) if (j.resume?.detachDuringRemote) syncResumeWorktree(j.stream, j.resume, { git, say })
    }
    if (deferred) await nodeStart.finishJob({ plan, jobs, ctxFile, ctxJson, resultsDir, self: SELF, env, stderr })
    let registry
    const landingGate = { say, env, touchedFiles: deps.leaseTouchedFiles, overrun: deps.overrun }
    const settle = async (bj) => {
      const p = plan.jobs.find((j) => j.stream === bj.name) ?? { mode: '-', model: '-', unplanned: true } // fail closed
      deps.sessions.observe(bj)
      const claudeSessionId = parseSessionMarker(readOr(bj.logPath, ''))?.sessionId ?? null
      if (!p.unplanned) settleDispatchedStream({ stream: bj.name, jobLog: bj.logPath ?? null, claudeSessionId }, env)
      // Post-job cooldown: the node run-batch placed this job on stays briefly leased while it cleans up.
      registry ??= bj.node ? poolRegistry(deps, env) : undefined
      const cool = bj.node ? recordCooldownLease({ node: bj.node, jobKind: p.kind, registry, env, stderr }) : null
      if (cool) stderr.write(`[kovo-dispatch] POOL_COOLDOWN node=${bj.node} ttl_ms=${cool.ttlMs}\n`)
      // Missing / torn / off-contract (non-JobDoneResultV1) result file == the hook never finished.
      const hook = p.unplanned ? null : parseJobDoneResultV1(readOr(join(resultsDir, `${bj.name}.json`), '')).value
      const ended = () => hook ?? resolveJobExit(bj.exit ?? 1, readJobLog(bj.logPath))
      let { exit, detail } = p.unplanned ? { exit: 1, detail: 'unplanned-job' } : ended()
      let recoveredHead = null // a recovered tip's re-run R3-05 post-merge lane head (recovered-attest.mts)
      // A missing hook result means the post-job checks or --out could not be verified.
      if (!hook && exit === 0 && (p.branch || p.out)) {
        exit = 1
        detail = 'job-done-hook-failed'
        const what = p.autoMerge || p.targetMerge ? 'merge' : p.out ? '--out' : 'post-job checks'
        stderr.write(`[kovo-dispatch] JOB_DONE_HOOK_FAILED job=${bj.name} (no result; ${what} did not run)\n`)
        const failed = { stream: bj.name, branch: p.branch ?? null, node: bj.node ?? null, skipped: what }
        recordJobDoneHookFailure(failed, { repoRoot: plan.repoRoot, git, env, say }) // `--status` silent failure
        // Safety net: a committed tip still goes to the merge train (its gate always runs; ledger row kept).
        const rec = { ...jobCtx[bj.name], node: bj.node ?? null }
        if (recoverJobDoneHookFailure(rec, { repoRoot: plan.repoRoot, git, say })) {
          const guarded = recoveredHookGuard(rec, { repoRoot: plan.repoRoot, say, env, git, ...deps.recoveryGates })
          ;({ exit, detail, attestedHead: recoveredHead } = guarded)
        }
      }
      const row = {
        stream: bj.name, mode: p.mode, model: p.model, branch: p.branch,
        node: bj.node ?? hook?.node, exit, detail, merge: hook?.merge ?? null, out: hook?.out ?? null,
        worktree: hook?.worktree ?? null, log: bj.logPath, tail: bj.tail ?? '', opusFindings: hook?.merge?.opusFindings ?? null,
        sha: p.branch ? branchStartTip(plan.repoRoot, p.branch, git) : null, // compact summary: branch head
        attestedHead: hook?.attestedHead ?? recoveredHead, // the head every pre-merge lane ran on; landings merge exactly it
        gateOverride: hook?.gateOverride ?? null, // handoff_override receipt facts (summary row)
      }
      const job = jobCtx[bj.name]
      if (exit !== 0 || !job?.deferMerge || detail === ALREADY_ON_MAIN_DETAIL) return row // already there: no merge
      if (detail === HANDOFF_OVERRIDE_DETAIL) return row // handoff_override: preserved for review, never enqueued
      if (hook && !hook.mergePending) return { ...row, exit: 1, detail: 'merge-not-deferred' } // no hook = recovered
      const dirty = existsSync(job.localWorktree) ? worktreeDirtyPaths(job.localWorktree, git) : []
      if (dirty === null || dirty.length > 0) { // refuse, never auto-clean; say why in the dispatch log
        const paths = dirty === null ? '<git-status-failed>' : dirty.slice(0, 5).join(',') + (dirty.length > 5 ? ',...' : '')
        stderr.write(`[kovo-dispatch] MERGE_REFUSED_DIRTY job=${row.stream} paths=${paths}\n`)
        return { ...row, exit: 1, detail: 'dirty-worktree' }
      }
      const preflightVerified = Boolean(hook) && job.preflightReview // a recovered (hook-less) ticket re-runs preflight
      const ticket = { ...nodeTicketFacts(p), preflightVerified } // the lease rides the ticket (orphan repair)
      return landWithLeaseGate(row, p, plan, landingGate, async ({ widened }) => { // S-P1-01: fenced commits never land
        // R3-05 lane (oxfmt ran before the review): enqueue only the exact head the kernel + preflight lanes passed on.
        // A tip past the attested head only by Post-review bookkeeping (identical tree) carries the attestation.
        const admit = job.kernelLane ? admitKernelLaneHead(row, { repoRoot: plan.repoRoot, git }) : null
        if (admit && !admit.ok) {
          const why = `head=${row.sha} attested=${row.attestedHead} reason="${admit.reason}"`
          stderr.write(`[kovo-dispatch] MERGE_REFUSED_UNATTESTED job=${row.stream} ${why}\n`)
          return { ...row, exit: 1, detail: PREMERGE_HEAD_UNATTESTED } // the tip is not the head R3-05 / preflight ran on
        }
        if (admit?.carried.length) {
          const carried = admit.carried.map((c) => c.slice(0, 12)).join(',')
          say(`[kovo-dispatch] ATTESTATION_CARRIED job=${row.stream} attested=${row.attestedHead} bookkeeping=${carried}`)
        }
        const enqueue = () => deps.mergeTrain.enqueue(row.branch, widenTicketLease(ticket, widened)) // soft-hint widening
        const merge = await (nodeStart ? nodeStart.land(row, plan, enqueue) : enqueue())
        if (merge.exit && merge.logPath) merge.summary = extractMergeErrorSummary(`${merge.line}\n${readOr(merge.logPath, '')}`)
        return { ...row, merge, exit: merge.exit, detail: merge.exit ? mergeFailureDetail(merge) : null }
      })
    }
    const attempts = repairBudget(opts, plan.autoMerge)
    const repair = {
      plan, attempts, env, say, git,
      rebaseStream: nodeStart ? nodeStart.repairRebase(deps.rebaseStream ?? rebaseStreamOntoMain) : deps.rebaseStream,
      landingGate,
      mergeDeps: { spawn: deps.mergeSpawn, exists: deps.mergeScriptExists }, mergeTrain: deps.mergeTrain,
      // Same session pinned to its node (local, or remote node N), else REPAIR_RESUME_FALLBACK + a fresh worker.
      dispatchRepair: (o) => deps.sessions.runRepair(o, (resumed, session, pinNode) => {
        const ctx = resolveRepoContext(plan.repoRoot, { env, git: deps.git })
        const repairOpts = { ...resumed, dag: deps.overrun?.dag, noPreEnqueueCheck: opts.noPreEnqueueCheck, nodeStart }
        const repairPlan = deps.sessions.pin(buildDispatchPlan(repairOpts, ctx), session)
        const poolNodes = pinNode === null ? deps.poolNodes : poolRegistry(deps, env).filter((n) => n.name === pinNode)
        return executePlan(repairPlan, repairOpts, { ...deps, poolNodes, overrun: deps.overrun })
      }),
    }
    // Per-row pipelining: a row's repair starts when ITS merge bounces, under the stream's single repair claim.
    // A branch that already landed on main (another ticket) is settled as landed, never repaired.
    // A closed / deferred P0 fix-forward (fix-p0-<id>) settles SUPERSEDED before any repair round.
    const repairRow = async (r) =>
      supersededP0Row(r, { say, env }) ?? landedRepairSkip(r, { repoRoot: plan.repoRoot, git, say }) ?? repairMergeFailedRow(r, repair)
    const settleRows = (bjs) => settleAndRepairRows(bjs, { settle, attempts, repairRow, env, say })
    const resume = { tmp, ctxFile, ctxJson, resultsDir, repoRoot: plan.repoRoot, self: SELF, env, stderr,
      settleRow: async (bj) => (await settleRows([bj]))[0], // a DAG deliverable-fault retry reruns this chain
      // ...plus the integration-branch landing executeDispatch runs after executePlan (target jobs never deferMerge)
      landRow: async (row) => (await landRowsOnTarget({ exitCode: row.exit, rows: [row] }, plan, deps, { env, say })).rows[0] }
    const rows = attachDeliverableResume(await settleRows(jobs), jobs, resume)
    deps.sessions.settled(rows)
    fileLeaseRebaseRows(rows, plan.jobs, { env, say }) // DAG_LEASE_VIOLATION (preserved) -> lease-rebase backlog row
    const order = [...rows].sort((a, b) => (jobs.find((j) => j.name === a.stream)?.endedAt ?? 0) - (jobs.find((j) => j.name === b.stream)?.endedAt ?? 0))
    return { exitCode: finalExitCode(order.map((r) => r.exit)), rows }
  } finally {
    rmSync(tmp, { recursive: true, force: true })
  }
}

/**
 * Where a job's exit 42 leaves its handoff locally. Research writes a unique record OUTSIDE the repo on the node
 * that ran it; worker-exec relays it on RESEARCH_HANDOFF_MARKER and it is materialized here, so research keeps its
 * handoff path (and its one transient `<synthetic>` retry) on local and remote nodes alike.
 */
export function handoffPathFor(job, row, env = process.env) {
  if (!OUT_OF_REPO_HANDOFF_MODES.includes(job.mode)) return join(job.local.worktree, HANDOFF_FILENAME)
  const line = readOr(row?.log, '').split('\n').findLast((l) => l.startsWith(RESEARCH_HANDOFF_MARKER))
  if (!line) return null
  const dir = join(resolveKovoTmpDir(env), RESEARCH_HANDOFF_DIRNAME)
  mkdirSync(dir, { recursive: true, mode: 0o700 })
  const path = join(dir, `${job.stream}-${process.pid}-dispatch${HANDOFF_FILENAME}`)
  writeFileSync(path, Buffer.from(line.slice(RESEARCH_HANDOFF_MARKER.length).trim(), 'base64').toString('utf8'), { mode: 0o600 })
  return path
}

/**
 * Re-run ONCE every exit-42 row whose fresh handoff is a transient gateway `<synthetic>` frame with
 * safetyStops 0 (genuine safety stops keep the Opus -> Gemini Neon -> OpenCode ladder). The one retry walks
 * retryPlacementLadder: a `remote` step runs with run-batch restricted (deps.poolNodes) to exactly that step's
 * nodes; the next step runs only when a step had no eligible node (POOL_UNAVAILABLE_EXIT_CODE) or cannot be planned.
 */
async function retryTransientSynthetic(res, plan, opts, deps, { planFor, startedAt, say, env }) {
  if (opts.noSyntheticRetry || !plan) return res
  let registry
  let changed = false
  for (const [i, row] of res.rows.entries()) {
    const pj = plan.jobs.find((j) => j.stream === row.stream)
    const job = opts.jobs.find((j) => j.stream === row.stream)
    if (row.exit !== HANDOFF_EXIT_CODE || !pj || !job) continue
    const path = handoffPathFor(pj, row, env)
    const record = readFreshHandoff(path, { notBefore: startedAt })
    const { retry, verdict } = classifySyntheticHandoff(record)
    say(`[kovo-dispatch] SYNTHETIC_CHECK job=${row.stream} verdict=${verdict} safety_stops=${record?.safetyStops ?? '-'}`)
    if (!retry) continue
    registry ??= poolRegistry(deps, env)
    const ladder = retryPlacementLadder({ node: row.node, pool: opts.pool, registry, localDisabled: isLocalNodeDisabled(undefined, env) })
    if (ladder.length === 0) say(`[kovo-dispatch] SYNTHETIC_RETRY_SKIPPED job=${row.stream} reason=no-eligible-pool-node`)
    let next
    for (const [k, step] of ladder.entries()) {
      const o = { ...opts, jobs: [job], pool: step.pool, noSyntheticRetry: true }
      const nodes = step.pool === 'remote' ? registry.filter((n) => step.nodes.includes(n.name)) : undefined
      try {
        const p = planFor(o)
        if (next === undefined) rmSync(path, { force: true }) // the retry writes a fresh record if it hands off again
        const from = next === undefined ? `from_node=${row.node ?? '-'} pool=${o.pool} (1/1)` : `pool=${o.pool} (after pool-unavailable)`
        say(`[kovo-dispatch] SYNTHETIC_RETRY job=${row.stream} ${from} nodes=${step.nodes.join(',')}`)
        next = (await executePlan(p, o, nodes ? { ...deps, poolNodes: nodes } : deps)).rows[0] ?? null
      } catch (err) {
        if (!(err instanceof KovoDispatchUsageError)) throw err
        if (k < ladder.length - 1) continue // e.g. a dirty resume worktree pins the retry local
        say(`[kovo-dispatch] SYNTHETIC_RETRY_SKIPPED job=${row.stream} reason=${err.message}`)
        break
      }
      if (next?.exit !== POOL_UNAVAILABLE_EXIT_CODE) break
    }
    if (!next) continue
    say(`[kovo-dispatch] SYNTHETIC_RETRY_DONE job=${row.stream} exit=${next.exit}`)
    res.rows[i] = { ...next, retried: 'synthetic' }
    changed = true
  }
  return changed ? { exitCode: finalExitCode(res.rows.map((r) => r.exit)), rows: res.rows } : res
}

/** One lease-widened retry of each typed `blocked_lease` row whose worker asked `LEASE_WIDEN:` (any stream; kovo-dispatch-lease-widen). */
async function retryWidenedLeases(res, plan, opts, deps, { planFor, say, env }) {
  if (!plan) return res
  const rerun = async (o) => {
    try {
      const row = (await executePlan(planFor(o), o, deps)).rows[0]
      return row ? { kind: 'row', row } : { kind: 'refused', reason: 'retry settled no row' }
    } catch (err) {
      if (!(err instanceof KovoDispatchUsageError)) throw err
      return { kind: 'refused', reason: err.message }
    }
  }
  const lintBrief = (job) => lintDispatchJobs([job], { allowAll: opts.allowRawSecurityTerms }).ok
  const briefDir = join(resolveKovoTmpDir(env), 'lease-widen')
  const widenDeps = { repo: plan.repoRoot, readResult: readJobResult, inLease: fileInLease, readPrompt: (f) => readFileSync(f, 'utf8') }
  const r = await retryLeaseWiden(res.rows, opts, { ...widenDeps, briefDir, lintBrief, rerun, say })
  return r.changed ? { exitCode: finalExitCode(r.rows.map((x) => x.exit)), rows: r.rows } : res
}

/** One re-placement of each remote agy row lost to its node (infra exit 75; lib/agy-node-lost-retry.mts). */
async function retryAgyNodeLostRows(res, plan, opts, deps, { planFor, say, env }) {
  if (!plan) return res
  const rerun = async (o) => {
    try {
      const row = (await executePlan(planFor(o), o, deps)).rows[0]
      return row ? { kind: 'row', row } : { kind: 'refused', reason: 'retry settled no row' }
    } catch (err) {
      if (!(err instanceof KovoDispatchUsageError)) throw err
      return { kind: 'refused', reason: err.message }
    }
  }
  const refreshOffline = (nodes) => refreshOfflineAgyNodes({ env, nodes, say })
  const r = await retryAgyNodeLost(res.rows, plan.jobs, opts, { rerun, refreshOffline, say })
  return r.changed ? { exitCode: finalExitCode(r.rows.map((x) => x.exit)), rows: r.rows } : res
}

/** --target-branch (auto-merge default, not --hold): fast-merge each green implement row onto the integration branch (per-target lock). */
async function landRowsOnTarget(res, plan, deps, { env, say }) {
  const t = plan.targetBranch
  if (!t?.intMerge) return res
  const git = deps.git ?? defaultGit
  let changed = false
  let landings = 0
  for (const row of res.rows) {
    if (row.exit !== 0 || row.mode !== 'implement' || !row.branch || row.detail === ALREADY_ON_MAIN_DETAIL) continue
    if (row.detail === HANDOFF_OVERRIDE_DETAIL) continue // handoff_override: never landed
    const planJob = plan.jobs.find((j) => j.stream === row.stream)
    const onWait = () => say(`[kovo-dispatch] INT_MERGE_WAIT job=${row.stream} lock=${t.lock}`)
    const isDirty = (wt) => worktreeIsDirty(wt, git)
    const gate = { say, env, touchedFiles: deps.leaseTouchedFiles, overrun: deps.overrun }
    const landed = await landWithLeaseGate(row, planJob, plan, gate, async () => {
      if (!row.attestedHead) { // no pre-merge lane attested a head (hook-less recovery / legacy seam): never land
        say(`[kovo-dispatch] INT_MERGE_REFUSED_UNATTESTED job=${row.stream} branch=${row.branch}`)
        return { exit: 1, detail: PREMERGE_HEAD_UNATTESTED }
      }
      const intMerge = await withMergeLock(t.lock, () => {
        const targetWorktree = resolveRepoContext(plan.repoRoot, { env, git }).worktreeByBranch.get(t.ref) ?? null
        const src = { branch: row.branch, head: row.attestedHead }
        return fastMergeOntoTarget({ repoRoot: plan.repoRoot, target: t.ref, ...src, git, targetWorktree, isDirty })
      }, { onWait })
      return { intMerge }
    })
    if (!landed.intMerge) {
      Object.assign(row, landed) // the refused row (lease violation; branch preserved, not landed)
      fileLeaseRebaseRows([row], plan.jobs, { env, say }) // executePlan's hook never sees target-path refusals
      changed = true
      continue
    }
    const merge = landed.intMerge
    say(`[kovo-dispatch] INT_MERGE_DONE job=${row.stream} into=${t.ref} exit=${merge.exit} ${merge.line}`)
    row.merge = merge
    if (merge.exit !== 0) {
      row.exit = 1
      const details = { conflict: 'int-merge-conflict', 'not-ff': TARGET_REF_NOT_FF_DETAIL, 'head-moved': PREMERGE_HEAD_UNATTESTED }
      row.detail = details[merge.status] ?? 'int-merge-failed'
      changed = true
    } else landings++
  }
  if (landings) await deps.syncTargetEarly?.(t.ref) // before the rows release their dependents
  return changed ? { exitCode: finalExitCode(res.rows.map((r) => r.exit)), rows: res.rows } : res
}

/**
 * Usage-quota lane gate: Claude jobs whose lane the current tier excludes are never spawned and surface as
 * `quota-gated:<tier>` rows (exit WAIT_EXIT_CODE); the admitted jobs are re-planned and run. Non-Claude kinds pass.
 */
export function applyQuotaGate(plan, opts, { env, say, planFor, readQuota = readUsageQuota }) {
  const quota = readQuota({ env })
  // Codex / agy jobs spend no Claude quota: never gated by the Claude usage lanes.
  // cyber tiers spend the cyber proxy key, never the Claude subscription windows these lanes meter.
  const unmetered = [OPENCODE_TIER, OPUS_CYBER_MODEL, FABLE_CYBER_MODEL, OPUS_CYBER_56_MODEL]
  const claudeQuota = (j) => !LOCAL_CLI_BACKENDS.includes(j.backend) && !unmetered.includes(j.model)
  const refused = plan.jobs.filter((j) => claudeQuota(j) && !quotaAdmission({ jobKind: j.kind, lane: j.lane, quota }).ok)
  if (refused.length === 0) return { plan, opts, rows: [] }
  const pct = (v) => (v == null ? '-' : `${v}%`)
  const rows = refused.map((j) => {
    say(`[kovo-dispatch] QUOTA_GATED job=${j.stream} kind=${j.kind} lane=${j.lane} tier=${quota.tier} weekly=${pct(quota.weeklyPct)}`)
    return { ...unplacedRow(j), exit: WAIT_EXIT_CODE, detail: `quota-gated:${quota.tier}` }
  })
  const keep = { ...opts, jobs: opts.jobs.filter((j) => !refused.some((r) => r.stream === j.stream)) }
  return { plan: keep.jobs.length ? planFor(keep) : null, opts: keep, rows }
}

/** Summary row of a plan job that never reached run-batch. */
const unplacedRow = (j) => ({ stream: j.stream, mode: j.mode, model: j.model, branch: j.branch, node: null, exit: 1,
  detail: null, merge: null, out: null, worktree: null, log: null, tail: '' })

/** codex / agy placement: log each local-CLI job's node, then run the plan (executePlan splits it). */
async function executeLocalOnlySplit(plan, opts, deps, say) {
  for (const j of plan.jobs) {
    const line = codexPlacementLine(j, plan.pool) ?? localCliPlacementLine(j, plan.pool)
    if (line) say(line)
  }
  return executePlan(plan, opts, deps)
}

/** Run splitLocalCliPlan parts concurrently; rows keep plan order. */
async function executePlanParts(plan, parts, opts, deps) {
  const order = new Map(plan.jobs.map((j, i) => [j.stream, i]))
  const rows = (await Promise.all(parts.map((p) => executePlan(p, opts, deps)))).flatMap((r) => r.rows)
  rows.sort((a, b) => (order.get(a.stream) ?? 0) - (order.get(b.stream) ?? 0))
  return { exitCode: finalExitCode(rows.map((r) => r.exit)), rows }
}

/** Quota gate + executePlan + the single `<synthetic>` / lease-widened retries + integration-branch landings. */
async function executeDispatch(plan, opts, deps, planFor) {
  const env = ensureKovoTmpEnv(deps.env ?? process.env)
  const stderr = deps.stderr ?? process.stderr
  const say = (l) => stderr.write(`${l}\n`)
  const startedAt = Date.now()
  const quota = applyQuotaGate(plan, opts, { env, say, planFor, readQuota: deps.readUsageQuota })
  // Single owner per stream: every implement dispatch (fresh, resume, repair) runs only under that stream's claim.
  const gate = quota.plan ? claimStreamJobs(quota.plan, quota.opts, { planFor, env, say }) : { ...quota, rows: [] }
  let res
  try {
    res = gate.plan ? await executeLocalOnlySplit(gate.plan, gate.opts, deps, say) : { exitCode: 0, rows: [] }
    res = await retryTransientSynthetic(res, gate.plan, gate.opts, deps, { planFor, startedAt, say, env })
    res = await retryWidenedLeases(res, gate.plan, gate.opts, deps, { planFor, say, env })
    res = await retryAgyNodeLostRows(res, gate.plan, gate.opts, deps, { planFor, say, env })
    res = gate.plan ? await landRowsOnTarget(res, gate.plan, deps, { env, say }) : res
  } finally {
    gate.release?.()
  }
  const rows = [...res.rows, ...gate.rows, ...quota.rows]
  return rows.length > res.rows.length ? { exitCode: finalExitCode(rows.map((r) => r.exit)), rows } : res
}

/** --promote-main: ONE authoritative merge-stream.sh of the fully wired integration branch, only when all jobs are green. */
async function promoteTargetToMain(opts, exitCode, { repoRoot, env, deps, say }) {
  if (!opts.promoteMain) return exitCode
  const ref = opts.targetBranch
  if (exitCode !== 0) {
    say(`[kovo-dispatch] PROMOTE_MAIN_SKIPPED target=${ref} reason=not-all-jobs-green exit=${exitCode}`)
    return exitCode
  }
  if (!(await syncTarget(ref, repoRoot, { git: deps.git ?? defaultGit, env, say })).ok) {
    say(`[kovo-dispatch] PROMOTE_MAIN_SKIPPED target=${ref} reason=target-sync-failed`)
    return 1
  }
  const m = runMergeStream(ref, { repoRoot, env, spawnSync: deps.mergeSpawnSync, say, label: `promote-main target=${ref}` })
  const detail = m.exit === 0 ? '' : ` detail=${mergeFailureDetail(m)}` // no verdict: merge-unsettled, never merge-failed
  say(`[kovo-dispatch] PROMOTE_MAIN_DONE target=${ref} exit=${m.exit}${detail} ${m.line ?? ''}`)
  return m.exit
}

/**
 * Create the integration branch from main when absent (never for --dry-run), then TARGET_SYNC it with upstream.
 * `{ ok: true, moved }`, or `{ ok: false, detail }` (the jobs' result-line detail) on a creation or sync failure.
 */
async function ensureTarget(opts, repoRoot, deps, say, env, external) {
  if (!opts.targetBranch) return { ok: true, moved: false }
  const git = deps.git ?? defaultGit
  const r = ensureTargetBranch({ repoRoot, ref: opts.targetBranch, git })
  say(`[kovo-dispatch] ${r.ok ? 'TARGET_BRANCH' : 'TARGET_BRANCH_FAILED'} ${r.note}`)
  if (!r.ok) return { ok: false, detail: `target-branch ${r.note}` }
  if (opts.noTargetSync) {
    say(`[kovo-dispatch] TARGET_SYNC_SKIPPED target=${opts.targetBranch} reason=${NO_TARGET_SYNC_FLAG}`)
    return { ok: true, moved: false }
  }
  const resync = () => syncTarget(opts.targetBranch, repoRoot, { git, env, say })
  let s = await resync()
  if (s.status === 'conflict') {
    const write = (c) => (deps.stderr ?? process.stderr).write(c)
    const run = deps.targetSyncResolver ?? spawnResolverDispatch({ cwd: repoRoot, env, write })
    const at = { ref: opts.targetBranch, repoRoot, repo: opts.repo, script: SELF, scratchRoot: resolveKovoTmpDir(env), pool: opts.pool }
    const resolve = (conflict) => resolveTargetSyncConflict({ ...at, conflict, run, resync, say })
    s = await settleTargetSyncConflict({ conflict: s, ref: opts.targetBranch, external, resolve, env, say })
  }
  return s.ok ? { ok: true, moved: s.status !== 'up-to-date' } : { ok: false, detail: targetSyncJobDetail(s) }
}

/** Merge origin/main / main into the integration branch under its per-target lock (kovo-dispatch-target-branch.mts). */
async function syncTarget(ref, repoRoot, { git, env, say }) {
  const ctx = resolveRepoContext(repoRoot, { env, git })
  const input = { repoRoot, ref, git, scratchRoot: resolveKovoTmpDir(env), isDirty: (wt) => worktreeIsDirty(wt, git) }
  input.targetWorktree = ctx.worktreeByBranch.get(ref) ?? null
  const s = await withMergeLock(targetLockDir(ctx.commonDir, ref), () => syncTargetBranch(input))
  say(`[kovo-dispatch] ${s.ok ? 'TARGET_SYNC' : 'TARGET_SYNC_FAILED'} status=${s.status} ${s.line}`)
  return s
}

export async function runKovoDispatch(argv, deps = {}) {
  const env = deps.env ?? process.env
  const stdout = deps.stdout ?? process.stdout
  const stderr = deps.stderr ?? process.stderr
  const say = (l) => stderr.write(`${l}\n`)
  const cwd = deps.cwd ?? process.cwd()
  let repoDir = cwd // --repo <dir> retargets every git op; omitted keeps the cwd's checkout
  let repoExternal = false // an external --repo always holds: its TARGET_SYNC conflict is ledgered, never resolved
  if (argv.some((a) => a === APPEND_FLAG || a.startsWith(`${APPEND_FLAG}=`))) {
    const repoCtx = (dir) => resolveRepoContext(dir, { env, git: deps.git })
    const host = { env, cwd, stdout, stderr, normalizeJob, resolveRepoContext: repoCtx, UsageError: KovoDispatchUsageError }
    // The live runner's --pool / kernel flags are unknown here: lint for the models of every pool placement (fail closed).
    const runModels = (job) => [...new Set(POOL_CHOICES.flatMap((pool) => dispatchRunModels(job, { pool }, env)))]
    return runDagAppend(argv, { ...host, branchPrefix: BRANCH_PREFIX, runModels })
  }
  // KILL-USELESS-WAKEUPS c-wire: the pre-spawn validator runs before any lease / lock / worker (--validate: only it).
  const ports = { parseArgs: (a, o) => parseDispatchArgs([...a], { ...o, activeDrum: readActiveDrum(env) }), lintJobs: lintDispatchJobs,
    isUsageError: (err) => err instanceof KovoDispatchUsageError, readFile: (p) => readFileSync(p, 'utf8'),
    runModels: (job, parsed) => dispatchRunModels(job, parsed, env), localPoolLocked: () => readLocalPoolLock(env).kind === 'locked' }
  const pre = runDispatchValidate(argv, { cwd, env, ports, stdout, stderr, usageExitCode: USAGE_EXIT_CODE })
  if (pre.kind === 'exit') return pre.code
  argv = [...pre.argv]
  let planFor = planForCwd(cwd, env, deps)
  let opts
  let plan
  let briefLint
  // Pre-spawn rejections land in the dispatch-rejections ledger (main() injects the recorder for the real CLI);
  // a --dry-run is a pre-check that never meant to spawn, so it only reports through its exit code.
  const rejected = (reason, { jobs = opts?.jobs ?? [], ruleIds = [], message = null } = {}) => {
    if (opts?.dryRun || argv.includes('--dry-run')) return USAGE_EXIT_CODE
    const streams = jobs.length ? jobs.map((j) => j.stream) : streamsFromArgv(argv)
    const promptFiles = jobs.map((j) => j.promptFile)
    const input = { reason, streams, promptFiles, ruleIds, message, argv, preflight: null }
    deps.recordRejection?.(input, { env, cwd, stderr, now: () => new Date() })
    return USAGE_EXIT_CODE
  }
  try {
    opts = parseDispatchArgs(argv, { env, cwd, notice: say, activeDrum: readActiveDrum(env) })
    if (opts.help) {
      stdout.write(USAGE)
      return 0
    }
    const dagPath = opts.dagCriticalPath ?? null // gated fail-closed in parseDispatchArgs (DAG_PARALLELISM_VIOLATION)
    const lintOpts = { targetBranch: opts.targetBranch, loadImportGraph: headImportGraph(resolve(cwd, opts.repo ?? '.')) }
    const dagHints = dagPath ? [...lintDagParallelism(opts.dag, lintOpts), ...dagPath.warnings] : []
    for (const h of dagHints) say(formatDagParallelismHint(h))
    if (dagPath && opts.dryRun) say(formatCriticalPathSummary(dagPath))
    opts.dagParallelismHints = dagHints
    if (opts.repo !== undefined) {
      const repo = resolveDispatchRepo(opts, argv, { git: deps.git ?? defaultGit, UsageError: KovoDispatchUsageError })
      say(externalRepoLine(repo))
      repoDir = repo.root
      repoExternal = repo.external
      planFor = planForCwd(repoDir, env, deps, repo.external)
    }
    const cyberRefusal = proactiveCyberRefusal(opts.jobs, opts.allowProactiveCyber === true) // before any plan/spawn
    if (cyberRefusal) {
      stderr.write(`[kovo-dispatch] error: ${cyberRefusal}\n`)
      return rejected(PROACTIVE_CYBER_OPT_IN_REQUIRED, { message: cyberRefusal })
    }
    // SAFE-PROMPT-ENCODING: lint every brief before any Opus/Fable worker spawns (dry-run reports only).
    // Lint for the model(s) that actually run: a codex job carrying an Opus spill variant gets the Claude rules too.
    const isClaudeJob = (job) => dispatchRunModels(job, opts, env).some((m) => !isLocalCliModel(m))
    briefLint = lintDispatchJobs(opts.jobs, { allowAll: opts.allowRawSecurityTerms, isClaudeJob, leaseOf: dagLeaseOf(jobNodes(opts)) })
    // A stale agy-nodes.json (> 45 min) is re-probed once (single flight, 15 min cooldown) before Gemini placement.
    const placesAgy = !opts.dryRun && briefLint.ok && opts.jobs.some((j) => isAgyModel(j.model))
    await refreshStaleAgyNodesForDispatch({ env, placesAgy, say })
    if (!opts.dag || (opts.dryRun && opts.jsonPlan)) plan = planFor(opts)
  } catch (err) {
    if (err instanceof KovoDispatchUsageError) {
      stderr.write(`[kovo-dispatch] error: ${err.message}\n\n${USAGE}`)
      return rejected(opts ? 'plan_rejected' : 'usage', { message: err.message })
    }
    throw err
  }
  const lintFailed = briefLint.jobs.filter((r) => r.status === 'fail')
  if (!briefLint.ok && !opts.dryRun) {
    for (const j of lintFailed) stderr.write(formatBriefLintFailure(j))
    return rejected('brief_lint', { jobs: lintFailed, ruleIds: lintFailed.flatMap((j) => j.findings.map((f) => f.id)) })
  }
  const dryRunExit = briefLint.ok ? 0 : USAGE_EXIT_CODE // a dry run is a faithful brief-lint pre-check
  if (opts.dryRun && plan) {
    // Keep the existing JSON plan schema for consumers of --dry-run.
    const { dag, dagParallelismHints } = opts
    const edges = dag ? { dag: dagPlanEdges(dag), dagParallelismHints, earlyStart: earlyStartPlan(dag, opts) } : {}
    stdout.write(`${JSON.stringify({ ...plan, ...edges, briefLint }, null, 2)}\n`)
    return dryRunExit
  }
  // DEVEX-FRICTION-FIX d: worktree / branch GC + log rotation, detached at most every 6h (never blocks this dispatch).
  if (!repoExternal && !opts.dryRun) scheduleHousekeeping({ env, repo: repoDir, now: Date.now(), say })
  const sessions = createWorkerSessionTracker({ env, git: deps.git ?? defaultGit, say, isLocalCliModel, abortExit: ABORT_EXIT_CODE,
    localDisabled: () => isLocalNodeDisabled(undefined, env), remote: remoteSessionPorts({ registry: () => poolRegistry(deps, env), env }),
    unavailableExit: POOL_UNAVAILABLE_EXIT_CODE, isPlacementRefusal: (err) => err instanceof KovoDispatchUsageError })
  // The run's integration-branch primitives, serialized per ref: a node's sync, its promotion, a landing's early sync.
  let targets = null
  const openTargets = (repoRoot) => {
    const ensure = (o) => ensureTarget(o, repoRoot, deps, say, env, repoExternal)
    const syncEarly = createEarlyTargetSync({ git: deps.git ?? defaultGit, repoRoot, ensure, say })
    const promote = (o, code) => promoteTargetToMain(o, code, { repoRoot, env, deps, say })
    return (targets = serializedNodeTargets({ ensure, promote, syncEarly }))
  }
  const syncTargetEarly = (ref) => targets?.syncEarly({ ...opts, targetBranch: ref })
  /** Every job of a dispatch whose integration branch is unusable gets its own result line naming why. */
  const targetRefused = (detail) => {
    stdout.write(formatSummary(opts.jobs.map((j) => ({ ...unplacedRow(j), detail })), USAGE_EXIT_CODE))
    return rejected('target_branch', { message: detail })
  }
  const execute = async (p, o, d) => {
    const res = await executeDispatch(p, o, { ...d, sessions, syncTargetEarly }, planFor)
    recordAuditDeliveries(res.rows, { env, say }) // read-only Opus 5.6 audits (single job + every DAG node)
    const unplaced = res.rows.filter((r) => r.exit === POOL_UNAVAILABLE_EXIT_CODE)
    if (unplaced.length) rejected('pool_unavailable', { jobs: o.jobs.filter((j) => unplaced.some((r) => r.stream === j.stream)) })
    return res
  }
  // 5-tier auto-escalation (single job + every DAG node); one AUTH_MISSING node cooldown set per dispatch run.
  const registry = () => poolRegistry(deps, env)
  const handoffPath = (pj, row) => handoffPathFor(pj, row, env)
  const cyberReady = () => cyberEnvPresent(env) // stat only: the coordinator never reads the cyber credentials
  // BACKPRESSURE-2 a: every job is admitted (or parked at $0) by merge-train-pressure right before it is placed.
  const escalating = createAutoEscalation({ execute, planFor, registry, handoffPath, cyberReady, say })
  const executeRecorded = withMergeTrainPressure(escalating, { env, say, abortExitCode: ABORT_EXIT_CODE, replan: (o) => planFor(o) })
  const queueCtx = { repoDir, stateDir: dagRunsDir(env), say }
  // AFTER_BRANCH_PRODUCER_FAILED: one watch re-judges the producers for the whole park (dispatch-wide and per node)
  const producers = { env, repoDir, stateDir: queueCtx.stateDir, say, pollMs: opts.queuePollMs ?? QUEUE_POLL_MS }
  const park = (signal) => awaitDispatchQueue(opts, queueCtx, signal) // --after-branch / --wait-leases ($0 park)
  const failedExit = QUEUE_WAIT_TIMEOUT_EXIT_CODE
  const queued = opts.dryRun ? 0 : await failFastDispatchQueue(opts.afterBranches ?? [], { ...producers, failedExit }, park)
  // QUEUE_WAIT_TIMEOUT: a failed park / node wait never spawns a worker; its ledger row surfaces in --status silent_failures
  const recordQueueWait = (jobs, message) => rejected(QUEUE_WAIT_TIMEOUT_REASON, { jobs, message })
  if (queued === QUEUE_WAIT_TIMEOUT_EXIT_CODE) recordDispatchParkFailure(opts.jobs, opts.afterBranches ?? [], queued, recordQueueWait)
  if (queued !== 0) return queued
  // The single-job plan was cut before the park: its baseSha is the pre-landing HEAD (DAG nodes plan after it).
  const queueGated = Boolean(opts.afterBranches?.length) || opts.waitLeases === true
  if (opts.dag) {
    // BH7-03: every eager DAG node shares ONE inflight ledger (cross-node load + a single POOL_FLOOR token) and ONE
    // pool probe cache (simultaneous node launches reuse one fresh / in-flight SSH probe instead of N probe storms).
    const poolProbeCache = deps.poolProbeCache ?? createPoolProbeCache()
    const dagDeps = { ...deps, inflightLedger: deps.inflightLedger ?? createInflightLedger({ env, stderr }), poolProbeCache }
    const executor = (p, o, nodeDeps) => executeRecorded(p, o, { ...dagDeps, ...nodeDeps })
    const poolOk = () => poolConfigOk(env, deps, stderr)
    const host = { planFor, executePlan: executor, poolOk, env, stdout, stderr, cmdSpawn: deps.cmdSpawn }
    host.queueWait = failFastQueueWaiter(nodeQueueWaiter(opts, queueCtx), producers) // per-node "afterBranches"
    host.exclusiveWait = nodeExclusiveWaiter(opts, queueCtx) // per-node "exclusive" claim (released at terminal state)
    ledgerNodeWaitFailures(host, opts.dag, recordQueueWait)
    if (opts.jobs.length > 1) host.onPlan = (p) => logDispatchStart(p, say)
    dagDeps.labelsLogged = opts.jobs.length > 1 // per-node start lines skip the title/why already printed
    for (const k of ['signalTarget', 'redLockFile', 'redLockPollMs', 'sleep', 'now', 'exists', 'leaseTouchedFiles']) if (deps[k] !== undefined) host[k] = deps[k]
    if (opts.dryRun) {
      say(`[kovo-dispatch] BRIEF_LINT ${briefLint.jobs.map((j) => `${j.stream}=${j.status}`).join(' ')}`)
      for (const j of lintFailed) stderr.write(formatBriefLintFailure(j))
      const code = await runDagDispatch(opts, host)
      if (opts.targetBranch) {
        const t = { ref: opts.targetBranch, autoMerge: opts.autoMerge, promoteMain: opts.promoteMain, jobCount: opts.dag.length }
        stdout.write(formatTargetBranchPlan(t))
      }
      return code || dryRunExit
    }
    deps.compactOutput?.arm()
    let repoRoot, mainRepo
    try {
      ;({ repoRoot, mainRepo } = resolveRepoContext(repoDir, { env, git: deps.git }))
    } catch (err) {
      if (!(err instanceof KovoDispatchUsageError)) throw err
      stderr.write(`[kovo-dispatch] error: ${err.message}\n`)
      return rejected('repo_context', { message: err.message })
    }
    host.nodeTarget = openTargets(repoRoot) // per-node "targetBranch" / "promoteMain" too
    const target = await host.nodeTarget.ensure(opts)
    if (!target.ok) return targetRefused(target.detail)
    const appendWindowSec = opts.appendWindowSec ?? APPEND_WINDOW_SEC
    const live = { env, repo: mainRepo, waveTitle: opts.waveTitle ?? '', appendWindowSec, normalizeJob, say }
    live.UsageError = KovoDispatchUsageError
    const signoffs = createDispatchSignoffs(opts.jobs, { env, say })
    host.openLiveRun = (p) => {
      const run = openDagRun({ ...live, baseRef: p.baseSha, signoffs })
      signoffs.launch({ runId: run?.runId ?? null, baseSha: p.baseSha }) // before any node spawns
      return run
    }
    dagDeps.mergeTrain = mainMergeTrain(opts, repoRoot, deps, say)
    // Tip-keyed train re-merge; --target-branch has no train, so merge-stream.sh is then the only lander (an async
    // child: a blocking spawnSync here froze lease heartbeats and SIGTERM for the whole red-main wait).
    host.remerge = (branch, { abort, node }) => dagDeps.mergeTrain
      ? dagDeps.mergeTrain.remerge(branch, node) : runMergeStreamOffLoop(branch, { repoRoot, env, say, abort })
    let exitCode
    try {
      exitCode = await runDagDispatch(opts, host)
    } finally {
      sessions.close() // terminal: every ledgered stream's transcript (+ a landed job's clean worktree) is removed
    }
    const dagCode = await promoteTargetToMain(opts, exitCode, { repoRoot, env, deps, say })
    signoffs.settle({ repoRoot }) // SIGNOFF_DUE once every implement branch of a milestone is on the mainline
    return dagCode
  }
  deps.compactOutput?.arm()
  if (!poolConfigOk(env, deps, stderr)) return rejected('pool_config')
  const target = await openTargets(plan.repoRoot).ensure(opts)
  if (!target.ok) return targetRefused(target.detail)
  if (target.moved || queueGated) plan = planFor(opts) // the job branches from the synced / post-park tip
  const mergeTrain = mainMergeTrain(opts, plan.repoRoot, deps, say)
  const signoffs = createDispatchSignoffs(opts.jobs, { env, say })
  signoffs.launch({ runId: null, baseSha: plan.baseSha })
  let res
  try {
    res = await executeRecorded(plan, opts, { ...deps, mergeTrain })
  } finally {
    sessions.close()
  }
  const { exitCode, rows } = res
  stdout.write(formatSummary(rows, exitCode))
  const code = await promoteTargetToMain(opts, exitCode, { repoRoot: plan.repoRoot, env, deps, say })
  signoffs.settle({ repoRoot: plan.repoRoot })
  return code
}

/**
 * The ONE main-landing path for auto-merge (the implement default; single job and DAG alike): the coalescing merge train. Lone tickets
 * gate at once unless pre-enqueue-check leases are live (coalesceSingleTicket). --target-branch lands elsewhere.
 */
function mainMergeTrain(opts, repo, deps, say) {
  if (opts.targetBranch) return undefined
  return deps.mergeTrain ?? createDagMergeTrain({
    repo, env: deps.env ?? process.env, say, lockTimeoutMs: MERGE_LOCK_TIMEOUT_MS, lockPollMs: MERGE_LOCK_POLL_MS,
  })
}

/** Plan builder at the CURRENT repo state (re-based on the integration branch tip under --target-branch). */
function planForCwd(cwd, env, deps, external = false) {
  return (o) => {
    const base = resolveRepoContext(cwd, { env, git: deps.git })
    const ctx = external ? externalRepoContext(base, { env }) : base
    const say = (l) => (deps.stderr ?? process.stderr).write(`${l}\n`)
    const claim = (stream) => probeRepairClaim(stream, { env })
    const git = deps.git ?? defaultGit
    const isDocsAuthor = isGeminiAgentDocsAuthor
    checkpointDirtyResumes(o, ctx, { branchPrefix: BRANCH_PREFIX, git, excludes: CHECKPOINT_EXCLUDES, claim, isDocsAuthor, say })
    const early = { branchPrefix: BRANCH_PREFIX, env, git, claim, say, UsageError: KovoDispatchUsageError }
    resolveBeforeDispatch(o, ctx.repoRoot, early) // a branch started on unlanded upstream code: only its own change stays
    const mainCtx = o.nodeStart?.context(ctx) ?? ctx // an early-started DAG node branches from its upstreams' checked heads
    const plan = buildDispatchPlan(o, o.targetBranch ? targetContext(ctx, o.targetBranch, deps.git ?? defaultGit) : mainCtx)
    return assertLocalPlacementAllowed(plan, o, env, say)
  }
}

/** NO-DEVBOX-WORK a: a plan placing any job on a parked `local` fails closed (LOCAL_POOL_DISABLED, exit 2). */
function assertLocalPlacementAllowed(plan, o, env, say) {
  const pinned = localOnlyJobs(plan.jobs)
  if (o.pool !== 'local' && pinned.length === 0) return plan
  const what = o.pool === 'local' ? 'pool local (--pool local / KOVO_POOL_OFF=1 / CI)' : `local-only job(s) ${pinned.join(', ')}`
  const lock = readLocalPoolLock(env)
  if (lock.kind === 'emergency') say(localEmergencyLine(what))
  if (lock.kind !== 'locked') return plan
  throw Object.assign(new KovoDispatchUsageError(localPoolDisabledMessage(what)), { code: LOCAL_POOL_DISABLED })
}

/** The process seams the CLI reads: the real process at the entry, an in-memory host for in-process tests. */
const processHost = () => ({ env: process.env, cwd: process.cwd(), stdout: process.stdout, stderr: process.stderr })

/** The CLI: `node scripts/kovo-dispatch.mjs <argv>` resolves to this exit code (usage errors -> 2). */
export async function main(argv, host = processHost()) {
  const [sub, ...rest] = argv
  try {
    if (sub === 'worker-exec') return await runWorkerExec(rest, host)
    if (sub === 'job-done') return await runJobDoneWithResume(rest, host)
    if (shouldRelayDispatchToHost(host.env)) return await relayDispatchToHost(argv, host) // node -> coordinator gateway
    return await runCompactDispatch(argv, host)
  } catch (err) {
    if (!(err instanceof KovoDispatchUsageError)) throw err
    host.stderr.write(`[kovo-dispatch] error: ${err.message}\n`)
    return USAGE_EXIT_CODE
  }
}

/** Coordinator run: <= 2 KB on the terminal, the full transcript in a worker-logs dispatch log (GEMINI-CHATTER d). */
async function runCompactDispatch(argv, host) {
  const { env, stderr } = host
  const openLog = () => createLogSink(resolveWorkerLogPath({ worktree: SELF, branch: 'kovo-dispatch', env }))
  const compact = installCompactDispatchOutput(argv, { env, proc: host, openLog })
  try {
    return await runKovoDispatch(compact.argv, { ...host, recordRejection: recordDispatchRejection, compactOutput: compact })
  } catch (err) {
    if (err instanceof KovoDispatchUsageError) throw err
    stderr.write(`[kovo-dispatch] fatal: ${err?.stack ?? err}\n`) // first line on the terminal, stack in the log
    return 1
  } finally {
    compact.finish()
  }
}

/** Entry check by realpath, so a symlinked scripts/ dir (or worktree link) still runs main(). */
function invokedDirectly() {
  if (!process.argv[1]) return false
  try {
    return realpathSync(resolve(process.argv[1])) === realpathSync(SELF)
  } catch {
    return pathToFileURL(resolve(process.argv[1])).href === import.meta.url
  }
}

if (invokedDirectly()) {
  installHangupAsTerm() // a closed terminal reaps every job group through the SIGTERM teardown (no orphans)
  main(process.argv.slice(2)).then((code) => { process.exitCode = code }, (err) => {
    process.stderr.write(`[kovo-dispatch] fatal: ${err?.stack ?? err}\n`)
    process.exitCode = 1
  })
}

