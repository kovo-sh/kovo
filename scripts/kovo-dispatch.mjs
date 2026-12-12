#!/usr/bin/env node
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
 * Models: `--model opus` -> `--expected-model claude-opus-5-5` (dispatch-worker's own `--model opus`);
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
 *   - ops: always local, in the repo root (Bash,Read,Grep,Glob; no worktree / bundle / commits / merge);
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
import { ensureKovoTmpEnv, KOVO_TMPDIR_SHELL_PRELUDE, resolveKovoTmpDir } from './lib/kovo-tmpdir.mjs'
import { JOB_WORKTREE_ARG, jobWorktreeShellLine } from './lib/pool-remote-worktree.mts'
import { ANTHROPIC_ENV_FILE, POST_JOB_KIND } from './lib/post-job-placement.mts'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { buildClaudeInvocation, HANDOFF_EXIT_CODE, HANDOFF_FILENAME, RESEARCH_HANDOFF_DIRNAME } from './dispatch-worker.mjs'
import { createLogSink, registerWorkerExit, registerWorkerStart, resolveWorkerLogPath, runDispatch } from './dispatch-worker.mjs'
import { installCompactDispatchOutput } from './lib/kovo-dispatch-compact-output.mts'
import { CYBER_ENV_MISSING_REASON, FABLE_CYBER_MODEL, OPUS_CYBER_MODEL, cyberEnvPresent } from './dispatch-worker.mjs'
import { CLAUDE_EFFORT_LEVELS, effortChoiceError } from './lib/dispatch-velocity-preamble.mts'
import { WORKER_STREAM_ENV } from './lib/worker-registry.mjs'
import { labelArgv, labelEnvShellLines, labelLogFields, labelsFromEnv, normalizeLabels } from './lib/dispatch-title-why.mjs'
import { formatInjectedRulesSection, selectMatchingRuleFiles } from './lib/dispatch-lease-rules.mts'
import { readDispatchManifest, waveTitleLogField, withoutLabelEnv } from './lib/dispatch-title-why.mjs'
import { DEFAULT_AUTO_REPAIR, MAX_AUTO_REPAIR, parseDagManifest, repairMergeFailedRow, runDagDispatch } from './lib/kovo-dispatch-dag.mjs'
import { APPEND_FLAG, APPEND_WINDOW_SEC, openDagRun, runDagAppend } from './lib/kovo-dispatch-dag-inbox.mts'
import { claimStreamJobs, probeRepairClaim, settleAndRepairRows } from './lib/kovo-dispatch-repair-claim.mts'
import { detachForRemoteResume, gitFailure, landedRepairSkip } from './lib/kovo-dispatch-resume-placement.mts'
import { assertAgentDocsDispatchLeases, checkAgentDocsDispatch } from './check-agent-docs-author.mts'
import { leaseGlobsOverlap } from './lib/kovo-dispatch-greening.mjs'
import { PREFLIGHT_REVIEW_USAGE, PREMERGE_FLAGS, premergeJobCtx, premergePlan } from './lib/kovo-dispatch-preflight-review.mjs'
import { runPreMergeChain } from './lib/kovo-dispatch-preflight-review.mjs'
import { kernelGuardJobCtx, runKernelGuardedPreMerge } from './lib/kovo-dispatch-kernel-guard.mjs'
import { HOLD_FLAG, MERGE_PRIORITY_FLAG, parseMergePriority, planIsHeld, resolveCliAutoMerge } from './lib/kovo-dispatch-auto-merge.mts'
import { normalizeTicketPriority } from './lib/merge-train-priority.mts'
import { DEFAULT_RED_LOCK_WAIT_SEC, MAX_RED_LOCK_WAIT_SEC } from './lib/kovo-dispatch-dag.mjs'
import { landWithLeaseGate, landingOverrun, leasePolicy, supersededP0Row } from './lib/kovo-dispatch-dag-lease.mjs'
import { createDagLeaseLedger } from './lib/dispatch-lease-overrun.mts'
import { MERGE_LOCK_NAME, MERGE_LOCK_TIMEOUT_MS, MERGE_REMOTE_GATE, MERGE_LOCK_POLL_MS } from './lib/kovo-dispatch-results.mjs'
import { buildMergeCommand, extractMergeErrorSummary, mergeFailureDetail } from './lib/kovo-dispatch-results.mjs'
import { createDagMergeTrain } from './lib/merge-train-queue.mjs'
import { ABORT_EXIT_CODE, DONE_PREFIX, KovoDispatchUsageError, RESCUE_MARKER, RESULT_MARKER } from './lib/kovo-dispatch-results.mjs'
import { defaultGit, extractFinalResult, finalExitCode, formatSummary, parseJobLog, readOr } from './lib/kovo-dispatch-results.mjs'
import { resolveJobExit, runJobDone, statusForExit } from './lib/kovo-dispatch-results.mjs'
import { runMergeStream, runPreGateOxfmtAll, withMergeLock } from './lib/kovo-dispatch-results.mjs'
import { parseJobDoneResultV1 } from './lib/harness-contracts.mts'
import { branchStartTip, rescueWipSubject, withSeamContractPreamble } from './lib/kovo-dispatch-velocity.mjs'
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
import { ALLOW_RAW_SECURITY_TERMS_FLAG, formatBriefLintFailure, lintDispatchJobs } from './check-worker-brief.mjs'
import { JOB_PROFILES, PoolConfigError, REMOTE_PATH_PREFIX, WAIT_EXIT_CODE, loadPoolConfig, shellQuote, validateBranchName } from './pool-scheduler.mjs'
import { QUOTA_LANES, defaultQuotaLane, quotaAdmission, readUsageQuota } from './lib/pool-disk-quota.mjs'
import { MirrorSpecError, resolveTargetMirror } from './lib/oss-mirror-cache.mjs'
import { OPS_LOCAL_PIN_REASON, OPS_MODE, OPS_TOOLS, OUT_OF_REPO_HANDOFF_MODES, opsFlagConflict, opsJobPlanFields } from './lib/dispatch-ops-mode.mjs'
import { CODEX_BACKEND, CODEX_MODEL_ALIASES, codexJobPlanFields, isCodexModel } from './lib/dispatch-codex.mjs'
import { AGY_BACKEND, AGY_MODEL_ALIASES, GEMINI_OPT_IN_KEYS, agyJobPlanFields, formatAgyDone } from './lib/dispatch-agy.mts'
import { applyGeminiOptIns, geminiDispatchRefusal, isGeminiAgentDocsAuthor, pickGeminiOptIns } from './lib/dispatch-agy.mts'
import { isLocalCliModel, LOCAL_CLI_BACKENDS, localCliModeError, localCliPlacement, localCliPlacementLine } from './lib/dispatch-agy.mts'
import { AGY_MOVE_SESSION_FLAG, openAgyNodeStore, startAgyBatch } from './lib/agy-node-registry.mts'
import { computeHeadroom, probePool } from './pool-scheduler.mjs'
import { resolveAgyModel, runAgyWorker, splitLocalCliPlan } from './lib/dispatch-agy.mts'
import { WORKTREE_CHECKPOINT_EXCLUDES } from './lib/dispatch-codex.mjs'
import { deadlineEnvShellLine, formatWideLeaseWarning, wideLeaseWarning } from './lib/dispatch-safeguards.mts'
import { formatCodexDone, resolveCodexModel, runCodexWorker } from './lib/dispatch-codex.mjs'
import { MAX_JOB_TIMEOUT_SEC, TIMEOUT_EXIT_CODE, createInflightLedger, poolOffByEnv, runBatch } from './run-batch.mjs'
import { POOL_UNAVAILABLE_EXIT_CODE } from './run-batch.mjs'
import { recordDispatchRejection, streamsFromArgv } from './lib/dispatch-rejections.mts'
import { recordJobDoneHookFailure, recoverJobDoneHookFailure } from './lib/merge-queue-silent-failures.mts'
import { NO_AUTO_ESCALATE_FLAG, OPENCODE_TIER, OPENCODE_WORKER_TIER_ARGS, createAutoEscalation, opencodeModeError } from './lib/kovo-dispatch-escalation.mts'
import { ALLOW_PROACTIVE_CYBER_FLAG, ALLOW_PROACTIVE_CYBER_KEY, PROACTIVE_CYBER_OPT_IN_REQUIRED } from './lib/dispatch-proactive-cyber.mts'
import { proactiveCyberRefusal } from './lib/dispatch-proactive-cyber.mts'
import { EXTERNAL_JOB_GATES, EXTERNAL_WORKER_EXEC_FLAG, REPO_FLAG, expandRepoDir, externalPinReason } from './lib/kovo-dispatch-repo.mts'
import { externalRepoContext, externalRepoLine, externalSalvageSkip, resolveDispatchRepo, wtNewArgs } from './lib/kovo-dispatch-repo.mts'
import { relayDispatchToHost, shouldRelayDispatchToHost } from './lib/dispatch-from-node.mts'
import { AUDIT_BRANCH_FLAG, AUDIT_BRANCH_MODES, auditBranchProblem, auditBriefSection } from './lib/kovo-dispatch-target-branch.mts'
import { openAuditMirror, syncTargetBranch } from './lib/kovo-dispatch-target-branch.mts'
import { EXTERNAL_RESOLVE_REFUSAL, NO_TARGET_SYNC_FLAG, TARGET_SYNC_BOOL_FLAGS, targetSyncFlagProblem } from './lib/kovo-dispatch-target-branch.mts'
import { resolveTargetSyncConflict, spawnResolverDispatch } from './lib/kovo-dispatch-target-branch.mts'

export const SELF = fileURLToPath(import.meta.url)
export const SELF_REL = 'scripts/kovo-dispatch.mjs'
export const USAGE_EXIT_CODE = 2

export const MODEL_MAP = Object.freeze({
  opus: Object.freeze({ alias: 'opus', expectedModel: 'claude-opus-5-5' }),
  fable: Object.freeze({ alias: 'fable', expectedModel: 'claude-fable-5-2' }),
  // Tier 1.5: dispatch-worker `--model opus-cyber|fable-cyber` loads the cyber env file on the node
  // (KOVO_CYBER_OPUS_MODEL / KOVO_CYBER_FABLE_MODEL pin it); plain opus / fable never read that file.
  [OPUS_CYBER_MODEL]: Object.freeze({ alias: OPUS_CYBER_MODEL, expectedModel: 'claude-opus-5-5', workerModel: OPUS_CYBER_MODEL }),
  [FABLE_CYBER_MODEL]: Object.freeze({ alias: FABLE_CYBER_MODEL, expectedModel: 'claude-fable-5-2', workerModel: FABLE_CYBER_MODEL }),
})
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
export const BRANCH_PREFIX = 'agents/'
/** Prompts travel inside the job command (one SSH argv string; Linux MAX_ARG_STRLEN = 128 KiB). */
export const MAX_PROMPT_BYTES = 48 * 1024
/** run-batch waits this long for job-done hooks (serialized merges) before printing the batch summary. */
export const HOOK_DRAIN_MS = MERGE_LOCK_TIMEOUT_MS
export { withMergeLock } from './lib/kovo-dispatch-results.mjs'
export { KovoDispatchUsageError, RESCUE_MARKER, RESULT_MARKER, extractFinalResult, finalExitCode } from './lib/kovo-dispatch-results.mjs'
export { parseJobLog, resolveJobExit, runJobDone } from './lib/kovo-dispatch-results.mjs'

const STREAM_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/
const SHA_RE = /^[0-9a-f]{40}$/
/** Local-only resume tip handoff (older worker-exec versions ignore unknown env, unlike unknown flags). */
const RESUME_TIP_ENV = 'KOVO_RESUME_TIP'
const JOB_KEYS = new Set(['stream', 'promptFile', 'model', 'mode', 'out', 'kernelReview', 'allowKernel', 'targetMirror', 'jobKind', 'lane'])
JOB_KEYS.add('allowRawSecurityTerms').add('serviceTier').add('title').add('why').add('effort').add('mergePriority').add('autoEscalate')
JOB_KEYS.add('priority')
/** Fleet lane: `critical|high|normal|low` or a case-insensitive `p0..p3` alias, normalized to the canonical lane. */
const parseLane = (raw, where) => parseMergePriority(normalizeTicketPriority(raw), where, KovoDispatchUsageError)
JOB_KEYS.add(ALLOW_PROACTIVE_CYBER_KEY).add('auditBranch')
for (const key of Object.values(GEMINI_OPT_IN_KEYS)) JOB_KEYS.add(key)

export const USAGE = `Usage:
  node scripts/kovo-dispatch.mjs --stream <name> --prompt-file <path> [--model opus|fable|<codex>|<agy>] [--service-tier <t>]
      [--mode implement|research|review|ops] [--out <path>] [--pool auto|local|remote] [--hold]
      [--kernel-review] [--preflight-review] [--timeout-sec <n>] [--dry-run] [--target-mirror <dir>] [--job-kind <kind>]
      [--lane <lane>] [--no-seam-preamble] [--allow-raw-security-terms] [--title <str>] [--why <str>] [--effort <level>]
      [--repo <dir>] [${AUDIT_BRANCH_FLAG} <ref>]
  node scripts/kovo-dispatch.mjs --dag <dag.json> [--pool auto|local|remote] [--effort <level>]
      [--hold] [--kernel-review] [--auto-repair <n>] [--timeout-sec <n>] [--red-lock-wait-sec <n>] [--dry-run [--json]]
      [--target-branch <ref> [--promote-main | ${NO_TARGET_SYNC_FLAG}] [--auto-resolve-target-sync]] [--preflight-review]
      [--wave-title <str>] [${NO_AUTO_ESCALATE_FLAG}]
      [--append-window-sec <n>]   (prints run_id=<id>; --append accepted for n s, default ${APPEND_WINDOW_SEC}, 0 = off)
  node scripts/kovo-dispatch.mjs ${APPEND_FLAG} <run-id|latest> (--stream <s> --prompt-file <f> [--title|--why|--model|--effort|
      --mode ...] [--lease <globs>] [--depends-on <ids>] | --dag <extra.json>) [--no-auto-chain] [--dry-run]
      [${ALLOW_PROACTIVE_CYBER_FLAG}] [--repo <dir>] [--any-room]   (latest = newest live run of this repo + room)

One declarative Claude Code dispatcher for the compute pool (local + the headless workers). Every job (a
single job too) is placed by scripts/pool-scheduler.mjs on the node with the most headroom and runs
scripts/dispatch-worker.mjs (pinned-model watchdog, 12G MemoryMax, exit-42 handoff) there.

  --stream <name>        Stream name ([A-Za-z0-9._-], max 64). implement writes branch agents/<name>.
  --prompt-file <path>   UTF-8 brief (max ${MAX_PROMPT_BYTES} bytes).
  --model opus|fable     opus -> claude-opus-5-5 (default); fable -> claude-fable-5-2; ${OPENCODE_TIER}: Tier-5 implement fallback;
                         ${OPUS_CYBER_MODEL} / ${FABLE_CYBER_MODEL}: Tier-1.5 cyber-verified Opus / Fable proxy (the node's
                         anthropic-cyber.env custody file).
  --model sol|sol-fast|sol-6|sol-61|astra  Codex backend (scripts/lib/dispatch-codex.mjs; LOCAL machine only, even --pool auto|remote):
                         sol -> gpt-6.2-sol ultrafast (rush Tier 1); sol-fast -> gpt-6.2-sol fast (Tier 2); sol-6 -> gpt-6-sol
                         fast + daybreak (Tier 3); sol-61 -> gpt-6.1-sol; astra -> gpt-6.2-astra; never --mode review (R3-05 Opus).
  --model neon[-xhigh|-medium|-low]|carbon  AgY/Gemini (scripts/lib/dispatch-agy.mts): gemini-4-neon high|xhigh|medium|low,
                         gemini-4-carbon high (or a gemini-* id); research/ops need --allow-gemini-research|ops (DAG allowGemini*);
                         implement needs failed sol-fast + sol-6 codexAttempts in an exit-42 .kovo-handoff.json, or a Neon
                         agent-docs-only DAG lease + --allow-gemini-implement (scripts/lib/dispatch-agy.mts); never --mode review.
                         Placement (scripts/lib/agy-node-registry.mts): the stream's session pin, else the signed-in remote
                         node whose masked account has the most Gemini quota, else local. ${AGY_MOVE_SESSION_FLAG} re-places a
                         pinned session whose node is unavailable (otherwise AGY_PINNED_NODE_UNAVAILABLE).
  --service-tier <t>     Codex only: override the default tier (fast|ultrafast|priority; always passed as -c service_tier).
  --effort <level>       Claude only: ${CLAUDE_EFFORT_LEVELS.join('|')} reasoning effort forwarded as dispatch-worker --effort
                         (omitted: dispatch-worker's per-mode default). With --dag it is the default for Claude jobs;
                         a per-job "effort" wins. Codex jobs keep their own effort (a codex "effort" is a usage error).
  --mode <m>             implement (default): own worktree + branch agents/<stream>;
                         research | review: read-only (Read,Grep,Glob), no commits;
                         ops: live SSH/Docker/SQLite/VM ops (${OPS_TOOLS}, never Edit/Write) in the repo root,
                         always local (even --pool auto), no worktree/bundle/commits; never merges; not with
                         --auto-merge, --kernel-review.
  --out <path>           research/review/ops: write the worker's final result text here (local path).
  --target-mirror <dir>  research/review: run the read-only worker INSIDE this external repo mirror (e.g. a
                         $HOME/.cache/kovo/oss-mirrors/<slug>/<sha> checkout); pins the job local. Default kind code-audit.
  ${AUDIT_BRANCH_FLAG} <ref>   research/review (DAG "auditBranch"): run the worker inside a detached read-only worktree of
                         <ref> holding <ref>.diff (three-dot vs the newest of origin/main / main); removed on exit. Local only.
  --job-kind <kind>      Pool job kind for placement + quota (${DISPATCH_JOB_KINDS.join(' | ')}; default ${JOB_KIND}).
  --lane <lane>          Usage-quota lane: ${Object.keys(QUOTA_LANES).join(' | ')} (default: review -> r305-review,
                         else standard). ~/.config/kovo/usage-quota.json tiers: full (weekly > 25% and 5h > 20%) runs
                         every lane; priority_and_r305 (weekly 10-25%) runs r305-review + priority; r305_only (< 10%)
                         runs only r305-review. A gated job is not spawned: STATUS quota-gated:<tier>, exit ${WAIT_EXIT_CODE}.
  --title / --why <str>  Display-only label (<= 8 words) + 1-line purpose (<= 15 words) for Pino's Activity panel;
                         echoed JSON-quoted on start lines and stored in worker-registry.json. --wave-title labels a DAG.
  --dag <dag.json>       JSON array or {"title"?: "<wave title>", "jobs": [...]}; paths are relative to the manifest.
                         Worker entries take "stream", "promptFile", and optional per-job settings such as "model",
                         "mode", "out", "effort", and "lease" (repo-relative globs). DAG fields include "id"? (default stream),
                         "dependsOn"?: [ids], "hold"?: true (per-job opt-out of the auto-merge default; "autoMerge":
                         false is the same, "autoMerge": true a no-op). Supports local {"id", "cmd"} jobs.
                         Validated up front (missing ref / cycle). Each job starts the moment its upstreams
                         succeed (and merge, when auto-merge applies); a failure skips only its transitive
                         dependents (skipped-upstream-failed). --dry-run prints the topological wave plan.
  --batch <jobs.json>    Deprecated alias for --dag. Dry runs retain the JSON worker plan.
  --pool <mode>          auto (default; local under CI / KOVO_POOL_OFF=1) | local | remote.
  --repo <dir>           Target git repo (default: the cwd's checkout; \`~/\` expands). An external repo (not this guardian
                         checkout) always holds, runs local only, and refuses guardian-only flags (--auto-merge,
                         --kernel-review, --allow-kernel, --preflight-review, --promote-main, --merge-priority,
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
                         Before any merge, a clean branch failing check-oxfmt-changed on formatting only gets
                         a "style: auto-oxfmt before merge gate" commit (PRE_GATE_OXFMT, zero LLM), then a
                         PRE_ENQUEUE_CHECK (tsc + graph-selected tests on the branch merged with main; a failure
                         goes straight to --auto-repair and never enters the merge train).
  --no-pre-enqueue-check Skip the PRE_ENQUEUE_CHECK (debugging / tests).
  --auto-repair <n>      Mechanical merge bounces (oxfmt, check-unwired, ratchets, function growth, tsc,
                         fast tests, conflict / moved main) rebase agents/<stream> onto main and re-dispatch a
                         focused repair worker on the same local worktree, then re-merge, up to n times
                         (default ${DEFAULT_AUTO_REPAIR} under auto-merge; 0 disables). Red main / R3-05 kernel review never repair.
                         BLOCKED_OPUS_REVIEW with structured P0 findings repairs at most once (else it stops).
  --no-seam-preamble     Do not append the 8-Rule seam-contract checklist to implement briefs.
  --allow-raw-security-terms  Do not block on scripts/check-worker-brief.mjs findings (per job:
                         "allowRawSecurityTerms": true). Default: BRIEF_LINT_FAIL exits ${USAGE_EXIT_CODE} before any spawn.
  --kernel-review        implement jobs that exit 0 and touch scripts/kernel-manifest.json files: a fresh
                         independent claude-opus-5-5 session runs the R3-05 review on agents/<stream>, then
                         check-kernel-review.ts (--base main and --fail-on-pending) must pass, else the job
                         fails closed and never merges. Per job: "kernelReview": true|false.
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
                         --no-edit merge in a temporary worktree; a conflict aborts).
                         ${NO_TARGET_SYNC_FLAG}: held experiments launch on <ref> as-is (never with --promote-main).
                         --auto-resolve-target-sync: a sync conflict runs ONE opus resolver job onto <ref> (conflicted
                         files in its brief, --allow-kernel when <ref>'s diff has kernel files; landing gated by the
                         preflight typecheck), then TARGET_SYNC must come back clean, else TARGET_SYNC_FAILED.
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
  --json                 With --dag --dry-run, print worker argv, placement, and merge wiring as JSON.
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
  for (const key of ['kernelReview', 'allowKernel', ...Object.values(GEMINI_OPT_IN_KEYS), 'autoEscalate', ALLOW_PROACTIVE_CYBER_KEY]) {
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
  const mergePriority = raw.mergePriority === undefined ? undefined : parseLane(raw.mergePriority, `${where} (${stream}) mergePriority`)
  const priority = raw.priority === undefined ? undefined : parseLane(raw.priority, `${where} (${stream}) priority`)
  if (raw.jobKind !== undefined) choice(`${where} (${stream}) jobKind`, raw.jobKind, DISPATCH_JOB_KINDS)
  if (raw.lane !== undefined) choice(`${where} (${stream}) lane`, raw.lane, Object.keys(QUOTA_LANES))
  const mirrorAt = { baseDir, where, stream }
  const targetMirror = raw.targetMirror === undefined ? undefined : normalizeTargetMirror(raw.targetMirror, mode, mirrorAt)
  if (raw.auditBranch !== undefined) normalizeAuditBranch(raw, mode, `${where} (${stream})`)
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
    ...(raw.allowKernel !== undefined ? { allowKernel: raw.allowKernel } : {}),
    ...pickGeminiOptIns(raw),
    ...(raw.autoEscalate !== undefined ? { autoEscalate: raw.autoEscalate } : {}),
    ...(raw.allowProactiveCyber !== undefined ? { allowProactiveCyber: raw.allowProactiveCyber } : {}),
    ...(allowRaw !== undefined ? { allowRawSecurityTerms: allowRaw } : {}),
    ...(raw.serviceTier !== undefined ? { serviceTier: raw.serviceTier } : {}),
    ...(raw.effort !== undefined ? { effort: raw.effort } : {}),
    ...(mergePriority !== undefined ? { mergePriority } : {}),
    ...(priority !== undefined ? { priority } : {}),
    ...normalizeLabels(raw, `${where} (${stream})`, KovoDispatchUsageError),
  }
}

/** Claude alias (MODEL_MAP), a codex alias / gpt-6.* id, or an agy alias / gemini-* id (scripts/lib/dispatch-agy.mts). */
function modelChoice(flag, value) {
  const models = [...Object.keys(MODEL_MAP), ...CODEX_MODEL_ALIASES, ...AGY_MODEL_ALIASES, OPENCODE_TIER]
  return isLocalCliModel(value) ? value : choice(flag, value, models)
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
Object.assign(SINGLE_FLAGS, { '--target-mirror': 'targetMirror', '--job-kind': 'jobKind', '--lane': 'lane', '--service-tier': 'serviceTier' })
const BOOL_FLAGS = { '--dry-run': 'dryRun', '--auto-merge': 'autoMerge', '--kernel-review': 'kernelReview', '--allow-kernel': 'allowKernel' }
Object.assign(BOOL_FLAGS, { '--promote-main': 'promoteMain', '--no-seam-preamble': 'noSeamPreamble', '--json': 'jsonPlan' }, PREMERGE_FLAGS)
BOOL_FLAGS['--no-pre-enqueue-check'] = 'noPreEnqueueCheck'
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

/** Parse dispatcher argv. `notice` emits CLI deprecations when provided. */
export function parseDispatchArgs(
  argv, { readFile = (p) => readFileSync(p, 'utf8'), env = {}, cwd = process.cwd(), notice } = {},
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
    else if (flag === MERGE_PRIORITY_FLAG) opts.mergePriority = parseLane(take(), flag)
    else if (flag === '--priority') opts.priority = parseLane(take(), flag)
    else if (flag === '--wave-title') opts.waveTitle = normalizeLabels({ title: take() }, '--wave-title').title ?? ''
    else if (SINGLE_FLAGS[flag]) single[SINGLE_FLAGS[flag]] = take()
    else if (flag === '--dag' || flag === '--batch') {
      if (manifestFlag && flag !== manifestFlag) throw new KovoDispatchUsageError('--batch cannot be combined with --dag')
      if (flag === '--batch' && !manifestFlag) {
        notice?.('[kovo-dispatch] notice: --batch is deprecated; use --dag (same engine, immediate merge)')
        opts.jsonPlan = true
      }
      manifestFlag = flag
      manifest = take()
    } else if (flag === '--pool') opts.pool = choice('--pool', take(), POOL_CHOICES)
    else if (flag === '--timeout-sec') opts.timeoutSec = intFlag('--timeout-sec', take(), 1, MAX_JOB_TIMEOUT_SEC)
    else if (flag === '--auto-repair') opts.autoRepair = intFlag('--auto-repair', take(), 0, MAX_AUTO_REPAIR)
    else if (flag === '--append-window-sec') opts.appendWindowSec = intFlag(flag, take(), 0, MAX_JOB_TIMEOUT_SEC)
    else if (flag === '--red-lock-wait-sec') opts.redLockWaitSec = intFlag('--red-lock-wait-sec', take(), 0, MAX_RED_LOCK_WAIT_SEC)
    else throw new KovoDispatchUsageError(flag.startsWith('-') ? `unknown option ${flag}` : `unexpected argument ${JSON.stringify(flag)}`)
  }
  if (opts.help) return opts
  const effortError = opts.effort === undefined ? null : effortChoiceError('--effort', opts.effort)
  if (effortError) throw new KovoDispatchUsageError(effortError)
  if (manifest !== undefined) {
    if (Object.keys(single).length) {
      const flags = Object.keys(single).map((k) => `--${k.replace(/[A-Z]/g, (c) => `-${c.toLowerCase()}`)}`)
      throw new KovoDispatchUsageError(`--dag cannot be combined with ${flags.join(', ')} (put them in the manifest)`)
    }
    const { path, list, waveTitle } = readDispatchManifest(manifest, { readFile, cwd, UsageError: KovoDispatchUsageError })
    opts.waveTitle ||= waveTitle
    opts.dag = parseDagManifest(list, { baseDir: dirname(path), normalizeJob, UsageError: KovoDispatchUsageError })
    assertAgentDocsDispatchLeases(opts.dag, leaseGlobsOverlap, KovoDispatchUsageError, isGeminiAgentDocsAuthor)
    opts.jobs = opts.dag.filter((n) => n.job).map((n) => n.job)
  } else {
    if (!single.stream || !single.promptFile) throw new KovoDispatchUsageError('need --stream <name> --prompt-file <path>, or --dag <file>')
    opts.jobs.push(normalizeJob(single, { baseDir: cwd, where: 'job' }))
  }
  if (opts.effort !== undefined && opts.jobs.length && opts.jobs.every((j) => isLocalCliModel(j.model))) {
    throw new KovoDispatchUsageError('--effort only applies to Claude jobs (every job here is codex/agy)')
  }
  applyGeminiOptIns(opts) // --allow-gemini-* rides each agy job (the DAG repair redispatch reads it back)
  opts.pool ??= poolOffByEnv(env) ? 'local' : 'auto'
  // AUTO-MERGE-DEFAULT: implement jobs land unless --hold; ops conflicts only fire on an explicit --auto-merge.
  const explicitAutoMerge = opts.autoMerge
  opts.autoMerge = resolveCliAutoMerge(opts, KovoDispatchUsageError)
  validateTargetOpts(opts)
  const opsConflict = opsFlagConflict({ ...opts, autoMerge: explicitAutoMerge })
  if (opsConflict) throw new KovoDispatchUsageError(opsConflict)
  return opts
}

function validateTargetOpts(opts) {
  const syncProblem = targetSyncFlagProblem(opts)
  if (syncProblem) throw new KovoDispatchUsageError(syncProblem)
  if (opts.promoteMain && !opts.targetBranch) throw new KovoDispatchUsageError('--promote-main requires --target-branch <ref>')
  if (opts.promoteMain && !opts.autoMerge) {
    throw new KovoDispatchUsageError(`--promote-main cannot be combined with ${HOLD_FLAG} (nothing would land on the target branch)`)
  }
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
    worktreeByBranch: parseWorktreeList(wtList.stdout),
    branchExists,
    branchTip,
    worktreeDirty: (wt) => worktreeIsDirty(wt, git),
    selfInHead,
    mergeLockDir: join(commonDir, MERGE_LOCK_NAME),
    agyNodes: openAgyNodeStore({ env }), // agy placement: node registry + session pins (read at plan time)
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
    ...(workerModel ? ['--model', workerModel] : ['--expected-model', expectedModel]),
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
  effort = null, timeoutSec = null, external = false, auditBranch = null,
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
    ...(resumeTip ? [`if [ "\${KOVO_POOL_REMOTE:-0}" != 1 ]; then ${RESUME_TIP_ENV}=${resumeTip}; export ${RESUME_TIP_ENV}; fi`] : []),
    'if [ -z "${KOVO_DISPATCH_CLAUDE_BIN:-}" ]; then KOVO_DISPATCH_CLAUDE_BIN="$(command -v claude || echo claude)"; export KOVO_DISPATCH_CLAUDE_BIN; fi',
    ...(localWorktree ? [jobWorktreeShellLine(localWorktree)] : []),
    `exec node ${external ? shellQuote(SELF) : SELF_REL} ${args.map((a) => (a === JOB_WORKTREE_ARG ? a : shellQuote(a))).join(' ')}`,
  ].join('\n')
}

/**
 * Why an implement job must stay local (null = remote-eligible). An existing CLEAN agents/<stream>
 * resumes remotely from its branch tip; only uncommitted local edits (or an explicit `--pool local` /
 * KOVO_POOL_OFF=1, which parseDispatchArgs maps to `local`) pin it. Probes a ctx lacks fail closed.
 */
export function localPinReason(job, ctx, { pool } = {}) {
  if (ctx.external) return externalPinReason(ctx.repoRoot)
  if (!ctx.selfInHead) return `${SELF_REL} is not committed in HEAD (remote worktrees would lack it)`
  if (job.targetMirror) return `target mirror ${job.targetMirror} is a local read-only directory`
  if (job.auditBranch) return `audit mirror of ${job.auditBranch} is a local worktree`
  if (job.mode === OPS_MODE) return OPS_LOCAL_PIN_REASON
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

/** Pure plan for one job. `prompt` is the brief text. */
export function buildJobPlan(job, ctx, opts = {}) {
  const { prompt, pool = 'auto', autoMerge = false, kernelReview = false, allowKernel = false, seamPreamble, timeoutSec = null } = opts
  // Per-job "effort" wins over the CLI --effort default; codex jobs never take a Claude effort.
  const effort = job.effort ?? (isLocalCliModel(job.model) ? null : opts.effort ?? null)
  const priority = job.priority ?? opts.priority // fleet lane: pool admission + the default merge lane
  const mergePriority = job.mergePriority ?? opts.mergePriority ?? priority // undefined -> the merge train's default lane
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
  // CODEX-LOCAL-ONLY; agy places through agy-node-registry (session pin > Gemini quota > local). Claude keeps --pool.
  const statePin = () => localPinReason(job, ctx, { pool })
  const cli = localCliPlacement(job, {
    pool, moveSession: opts.agyMoveSession === true, localPin: statePin, store: ctx.agyNodes ?? null, ErrorClass: KovoDispatchUsageError,
  })
  const jobPool = cli ? cli.pool : pool
  const pin = cli ? cli.pin : pool === 'local' ? null : statePin()
  if (jobPool === 'remote' && pin) throw new KovoDispatchUsageError(`${job.stream}: --pool remote impossible: ${pin}`)
  const kind = job.jobKind ?? (job.targetMirror ? 'code-audit' : cli ? 'codex-worker' : JOB_KIND)
  const remoteEligible = jobPool !== 'local' && !pin
  const resume = resumeFor(branch, ctx, remoteEligible)
  const remoteBaseRef = resume?.branchTipSha ?? ctx.headSha
  const promptB64 = Buffer.from(prompt, 'utf8').toString('base64')
  const labels = normalizeLabels(job, job.stream, KovoDispatchUsageError)
  const cmd = buildJobCommand({
    stream: job.stream, mode: job.mode, model: job.model, baseSha: ctx.headSha, localWorktree: implement ? localWorktree : null, promptB64,
    resumeTip: resume?.branchTipSha ?? null, targetMirror: job.targetMirror ?? null, serviceTier: job.serviceTier ?? null, labels,
    effort, timeoutSec, external: Boolean(ctx.external), auditBranch: job.auditBranch ?? null,
  })
  return {
    stream: job.stream,
    mode: job.mode,
    model: job.model,
    claudeModel: alias,
    expectedModel,
    ...(effort ? { effort } : {}),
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
    ...opsJobPlanFields(job),
    placement: {
      scheduler: 'scripts/pool-scheduler.mjs selectNode (via run-batch runBatch)',
      pool: jobPool,
      candidates: jobPool === 'remote' ? ['remote'] : remoteEligible ? ['local', 'remote'] : ['local'],
      pinnedLocal: pin,
      ...(cli?.agy ? { agy: cli.agy } : {}),
      ...(resume ? { remoteEligible: true, branchTipSha: resume.branchTipSha } : {}),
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
          ship: { from: resume ? branch : 'HEAD', sha: remoteBaseRef, into: 'isolated remote worktree at that sha (remote branches untouched)' },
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
    kernelReview: implement && Boolean(job.kernelReview ?? kernelReview),
    allowKernel: implement && Boolean(job.allowKernel ?? allowKernel),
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
      ...(implement && remoteEligible ? { remoteBranch: branch } : {}), ...(job.mode === OPS_MODE ? { lightweight: true } : {}),
      ...(priority ? { priority } : {}),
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
  return { ...ctx, headSha: base, selfInHead, targetFrom: tip ? ref : 'main' }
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
  const leaseByStream = new Map(opts.dag?.filter((n) => n.job).map((n) => [n.job.stream, n.lease]))
  const allowLedgersByStream = new Map(opts.dag?.filter((n) => n.job).map((n) => [n.job.stream, n.allowLedgers !== false]))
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
    const seam = withSeamContractPreamble(pre.prompt + suffix, {
      mode: job.mode, disabled: opts.noSeamPreamble || Boolean(ctx.external), maxBytes: MAX_PROMPT_BYTES,
    })
    const autoMerge = autoMergeByJob.get(job) ?? opts.autoMerge
    const jobOpts = { ...pre, prompt: seam.prompt, pool, autoMerge: !target && autoMerge, ...kernel, seamPreamble: seam }
    jobOpts.mergePriority = opts.mergePriority
    jobOpts.priority = opts.priority
    jobOpts.agyMoveSession = opts.agyMoveSession === true
    jobOpts.lease = leaseByStream.get(job.stream) ?? null // the Gemini agent-docs-only implement opt-in reads it
    const built = buildJobPlan(job, ctx, { ...jobOpts, effort: opts.effort, timeoutSec: opts.timeoutSec ?? null })
    const lease = leaseByStream.get(job.stream) // S-P1-01: gated again before landing (landWithLeaseGate)
    const leased = lease ? { ...built, lease, allowLedgers: allowLedgersByStream.get(job.stream) } : built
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
    pool: plan.jobs.every((j) => j.placement.pool === 'local') && plan.pool === 'remote' ? 'local' : plan.pool,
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
  const spawnAlias = workerModel ? 'opus' : alias

  // Fail fast if dispatch-worker stops pinning `--model opus` (the fable seam would silently no-op).
  if (spawnAlias !== 'opus' && !backend) {
    const probe = buildClaudeInvocation({ mode: o.mode, worktree: cwd, prompt: '', baseEnv: {} }).args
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
  const tmp = mkdtempSync(join(resolveKovoTmpDir(env), 'kovo-dispatch-prompt-'))
  const promptFile = join(tmp, 'prompt.md')
  writeFileSync(promptFile, Buffer.from(o.promptB64, 'base64').toString('utf8'), { mode: 0o600 })
  const controller = new AbortController()
  const onSignal = () => controller.abort()
  process.once('SIGINT', onSignal)
  process.once('SIGTERM', onSignal)
  const capture = createProgressPassthrough(stdout) // PROGRESS heartbeats stream live; the rest prints at exit
  let handle = null
  let res = { exitCode: 1 }
  try {
    if (backend) {
      const cliOpts = { ...o, worktree, prompt: readFileSync(promptFile, 'utf8'), env, signal: controller.signal }
      const agy = backend === AGY_BACKEND
      const runCodex = deps.runCodexWorker ?? runCodexWorker
      res = agy ? await runAgyWorker(cliOpts) : await runCodex({ ...cliOpts, spawnImpl: deps.codexSpawnImpl })
      for (const w of res.warnings ?? []) stderr.write(`[dispatch-${backend}] WARN ${w}\n`)
      capture.write(`${agy ? formatAgyDone(res, { mode: o.mode }) : formatCodexDone(res, { mode: o.mode })}\n`)
    } else res = await (deps.runDispatch ?? runDispatch)(buildWorkerArgv({ ...o, worktree, promptFile, labels }), {
      // Labels ride explicit worker argv; the env copies are dropped so nested dispatches never inherit them.
      env: { ...withoutLabelEnv(env), [WORKER_STREAM_ENV]: o.stream }, // shared-checkout registry key + log name
      stdout: capture,
      stderr,
      signal: controller.signal,
      spawnImpl: createModelSpawn(spawnAlias, deps.spawnImpl),
      onWorkerStart: (info) => {
        handle = (deps.registerWorkerStart ?? registerWorkerStart)(info)
      },
    })
  } finally {
    ;(deps.registerWorkerExit ?? registerWorkerExit)(handle, res.exitCode, { oom: Boolean(res.oom) })
    process.off('SIGINT', onSignal)
    process.off('SIGTERM', onSignal)
    rmSync(tmp, { recursive: true, force: true })
    audit?.close()
  }

  const exitCode = res.exitCode
  const lines = []
  if (exitCode === 0 && READ_ONLY_MODES.includes(o.mode) && (res.text || res.logPath)) {
    let text = res.text ?? null // codex workers return their final agent_message directly
    try {
      text ??= extractFinalResult(readFileSync(res.logPath, 'utf8'))
    } catch {
      text = null
    }
    if (text) lines.push(`${RESULT_MARKER}${Buffer.from(text, 'utf8').toString('base64')}`)
  }
  if (exitCode === 0 && o.mode === 'implement' && o.externalRepo) {
    stderr.write(`[kovo-dispatch] PRE_GATE_OXFMT job=${o.stream} fixed=0 reason=external-repo\n`)
  } else if (exitCode === 0 && o.mode === 'implement') {
    const say = (l) => stderr.write(`${l}\n`)
    const oxfmtDeps = { stream: o.stream, base: o.base, env, say, git: deps.git ?? defaultGit, spawnSync: deps.spawnSync }
    ;(deps.workerExecOxfmt ?? runWorkerExecOxfmt)(worktree, oxfmtDeps)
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

/** Typed DONE `reason=` the escalation walker reads (only the cyber-tier custody miss today). */
const doneReason = (res) => (res.reason === CYBER_ENV_MISSING_REASON ? ` reason=${CYBER_ENV_MISSING_REASON}` : '')

// ---------------------------------------------------------------------------------------------
// Dispatcher main
// ---------------------------------------------------------------------------------------------

/** Pool registry for ladder / cooldown lookups (deps.poolNodes overrides the config, as in run-batch). */
const poolRegistry = (deps, env) => [deps.poolNodes ?? (deps.loadPoolConfig ?? loadPoolConfig)({ env })].flat().filter((n) => n?.name)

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
    runKernelGuardedPreMerge(job, gateDeps, runPreMergeChain)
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
  const parts = splitLocalCliPlan(plan) // one pool mode + node set per run-batch (remote agy jobs run alone)
  if (parts.length > 1 || parts[0] !== plan) return executePlanParts(plan, parts, opts, deps)
  const probe = deps.probePool ?? ((nodes) => probePool({ nodes })) // agy quota ties: live headroom at job start
  const registry = () => poolRegistry(deps, env) // (the settle loop below keeps its own lazily loaded copy)
  const agyBatch = await startAgyBatch(plan.jobs, { env, say, poolNodes: deps.poolNodes, registry, probePool: probe, computeHeadroom })
  if (!agyBatch.ok) return { exitCode: 1, rows: plan.jobs.map((j) => ({ ...unplacedRow(j), detail: 'agy-session-start' })) }
  const { poolNodes } = agyBatch // a remote agy batch runs on its pinned node only
  const tmp = mkdtempSync(join(resolveKovoTmpDir(env), 'kovo-dispatch-run-'))
  const resultsDir = join(tmp, 'results')
  mkdirSync(resultsDir)
  const ctxFile = join(tmp, 'ctx.json')
  const git = deps.git ?? defaultGit
  for (const j of plan.jobs) prepareResume(j, { git, say })
  const oversize = plan.jobs.filter((j) => j.seamPreamble === 'skipped:max-prompt-bytes')
  for (const j of oversize) stderr.write(`[kovo-dispatch] SEAM_PREAMBLE_SKIPPED job=${j.stream} reason=max-prompt-bytes\n`)
  const jobCtx = Object.fromEntries(
    plan.jobs.map((j) => [
      j.stream,
      { stream: j.stream, mode: j.mode, branch: j.branch, baseSha: j.baseSha, localWorktree: j.local.worktree, out: j.out ?? null,
        autoMerge: Boolean(j.autoMerge), postJobPool: plan.pool, // post-job review / gate placement (--pool local pins)
        landsOnTarget: Boolean(j.targetMerge), // B-05: --target-branch landings need the R3-05 lane for kernel diffs too
        deferMerge: Boolean(j.autoMerge && deps.mergeTrain), noPreEnqueueCheck: Boolean(opts.noPreEnqueueCheck),
        ...(plan.external ? EXTERNAL_JOB_GATES : kernelGuardJobCtx(j, premergeJobCtx(j, plan.premerge))),
        mergePriority: j.mergePriority ?? null, model: j.model, // checkAgentDocsDispatch: Neon agent-docs authors pass
        startTip: j.branch ? branchStartTip(plan.repoRoot, j.branch, git) : null,
        ...(j.resume?.detachDuringRemote ? { resume: { branch: j.branch, worktree: j.resume.worktree } } : {}) },
    ]),
  )
  const external = plan.external ? { external: true } : {} // job-done skips the guardian salvage verify
  const ctxJson = { repoRoot: plan.repoRoot, ...external, mergeLockDir: plan.mergeLock, resultsDir, jobs: jobCtx }
  writeFileSync(ctxFile, JSON.stringify(ctxJson), { mode: 0o600 })
  const hookCmd = `${shellQuote(process.execPath)} ${shellQuote(SELF)} job-done --ctx ${shellQuote(ctxFile)}`
  logDispatchStart(plan, say, deps.labelsLogged)
  try {
    const sink = { write: () => true } // run-batch's own table is replaced by the summary below
    const { inflightLedger, signalTarget } = deps // --dag: the DAG's per-run signal fan-out
    const batchDeps = { env, stdout: sink, stderr, hookDrainMs: HOOK_DRAIN_MS, inflightLedger, poolNodes, signalTarget }
    let jobs
    try {
      ;({ jobs } = await (deps.runBatch ?? runBatch)(buildRunBatchOptions(plan, { hookCmd }), batchDeps))
    } finally {
      // Idempotent: the job-done hook normally re-attached already; this covers killed / hook-less jobs.
      for (const j of plan.jobs) if (j.resume?.detachDuringRemote) syncResumeWorktree(j.stream, j.resume, { git, say })
    }
    let registry
    // ONE gate for every landing of this plan (settle enqueue + auto-repair remerge); PRE_ENQUEUE_CHECK ok=1 -> overrun.
    const landingGate = { say, env, touchedFiles: deps.leaseTouchedFiles, overrun: landingOverrun(opts, deps.dagLeaseLedger) }
    const settle = async (bj) => {
      const p = plan.jobs.find((j) => j.stream === bj.name) ?? { mode: '-', model: '-', unplanned: true } // fail closed
      // Post-job cooldown: the node run-batch placed this job on stays briefly leased while it cleans up.
      registry ??= bj.node ? poolRegistry(deps, env) : undefined
      const cool = bj.node ? recordCooldownLease({ node: bj.node, jobKind: p.kind, registry, env, stderr }) : null
      if (cool) stderr.write(`[kovo-dispatch] POOL_COOLDOWN node=${bj.node} ttl_ms=${cool.ttlMs}\n`)
      // Missing / torn / off-contract (non-JobDoneResultV1) result file == the hook never finished.
      const hook = p.unplanned ? null : parseJobDoneResultV1(readOr(join(resultsDir, `${bj.name}.json`), '')).value
      let exit = p.unplanned ? 1 : hook ? hook.exit : resolveJobExit(bj.exit ?? 1, parseJobLog(readOr(bj.logPath, '')))
      let detail = p.unplanned ? 'unplanned-job' : (hook?.detail ?? null)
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
        if (recoverJobDoneHookFailure(rec, { repoRoot: plan.repoRoot, git, say })) [exit, detail] = [0, null]
      }
      const row = {
        stream: bj.name, mode: p.mode, model: p.model, branch: p.branch,
        node: bj.node ?? hook?.node, exit, detail, merge: hook?.merge ?? null, out: hook?.out ?? null,
        worktree: hook?.worktree ?? null, log: bj.logPath, tail: bj.tail ?? '', opusFindings: hook?.merge?.opusFindings ?? null,
        sha: p.branch ? branchStartTip(plan.repoRoot, p.branch, git) : null, // compact summary: branch head
      }
      const job = jobCtx[bj.name]
      if (exit !== 0 || !job?.deferMerge || detail === 'no-commits') return row
      if (hook && !hook.mergePending) return { ...row, exit: 1, detail: 'merge-not-deferred' } // no hook = recovered
      const dirty = existsSync(job.localWorktree) ? worktreeDirtyPaths(job.localWorktree, git) : []
      if (dirty === null || dirty.length > 0) { // refuse, never auto-clean; say why in the dispatch log
        const paths = dirty === null ? '<git-status-failed>' : dirty.slice(0, 5).join(',') + (dirty.length > 5 ? ',...' : '')
        stderr.write(`[kovo-dispatch] MERGE_REFUSED_DIRTY job=${row.stream} paths=${paths}\n`)
        return { ...row, exit: 1, detail: 'dirty-worktree' }
      }
      const preflightVerified = Boolean(hook) && job.preflightReview // a recovered (hook-less) ticket re-runs preflight
      const ticket = { stream: row.stream, preflightVerified, priority: job.mergePriority ?? undefined,
        ...(p.lease ? { lease: p.lease, allowLedgers: leasePolicy(p, p.lease, p.allowLedgers).allowLedgers } : {}) } // orphan repair
      return landWithLeaseGate(row, p, plan, landingGate, async () => { // S-P1-01: never enqueue out-of-lease commits
        const merge = await deps.mergeTrain.enqueue(row.branch, ticket)
        if (merge.exit && merge.logPath) merge.summary = extractMergeErrorSummary(`${merge.line}\n${readOr(merge.logPath, '')}`)
        return { ...row, merge, exit: merge.exit, detail: merge.exit ? mergeFailureDetail(merge) : null }
      })
    }
    const attempts = repairBudget(opts, plan.autoMerge)
    const repair = {
      plan, attempts, env, say, git, rebaseStream: deps.rebaseStream, landingGate,
      mergeDeps: { spawnSync: deps.mergeSpawnSync, exists: deps.mergeScriptExists }, mergeTrain: deps.mergeTrain,
      dispatchRepair: (o) => {
        const ctx = resolveRepoContext(plan.repoRoot, { env, git: deps.git })
        return executePlan(buildDispatchPlan({ ...o, dag: opts.dag }, ctx), o, deps)
      },
    }
    // Per-row pipelining: a row's repair starts when ITS merge bounces, under the stream's single repair claim.
    // A branch that already landed on main (another ticket) is settled as landed, never repaired.
    // A closed / deferred P0 fix-forward (fix-p0-<id>) settles SUPERSEDED before any repair round.
    const repairRow = async (r) =>
      supersededP0Row(r, { say, env }) ?? landedRepairSkip(r, { repoRoot: plan.repoRoot, git, say }) ?? repairMergeFailedRow(r, repair)
    const rows = await settleAndRepairRows(jobs, { settle, attempts, repairRow, env, say })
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
    const ladder = retryPlacementLadder({ node: row.node, pool: opts.pool, registry })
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

/** --target-branch (auto-merge default, not --hold): fast-merge each green implement row onto the integration branch (per-target lock). */
async function landRowsOnTarget(res, plan, deps, { env, say }) {
  const t = plan.targetBranch
  if (!t?.intMerge) return res
  const git = deps.git ?? defaultGit
  let changed = false
  for (const row of res.rows) {
    if (row.exit !== 0 || row.mode !== 'implement' || !row.branch || row.detail === 'no-commits') continue
    const planJob = plan.jobs.find((j) => j.stream === row.stream)
    const onWait = () => say(`[kovo-dispatch] INT_MERGE_WAIT job=${row.stream} lock=${t.lock}`)
    const isDirty = (wt) => worktreeIsDirty(wt, git)
    const gate = { say, env, touchedFiles: deps.leaseTouchedFiles }
    const landed = await landWithLeaseGate(row, planJob, plan, gate, async () => {
      const intMerge = await withMergeLock(t.lock, () => {
        const targetWorktree = resolveRepoContext(plan.repoRoot, { env, git }).worktreeByBranch.get(t.ref) ?? null
        return fastMergeOntoTarget({ repoRoot: plan.repoRoot, target: t.ref, branch: row.branch, git, targetWorktree, isDirty })
      }, { onWait })
      return { intMerge }
    })
    if (!landed.intMerge) {
      Object.assign(row, landed) // the refused row (lease violation; branch preserved, not landed)
      changed = true
      continue
    }
    const merge = landed.intMerge
    say(`[kovo-dispatch] INT_MERGE_DONE job=${row.stream} into=${t.ref} exit=${merge.exit} ${merge.line}`)
    row.merge = merge
    if (merge.exit !== 0) {
      row.exit = 1
      row.detail = merge.status === 'conflict' ? 'int-merge-conflict' : 'int-merge-failed'
      changed = true
    }
  }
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
  const unmetered = [OPENCODE_TIER, OPUS_CYBER_MODEL, FABLE_CYBER_MODEL]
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

/** CODEX-LOCAL-ONLY / agy placement: log each local-CLI job's node, then run the plan (executePlan splits it). */
async function executeLocalOnlySplit(plan, opts, deps, say) {
  for (const j of plan.jobs) {
    const line = localCliPlacementLine(j, plan.pool)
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

/** Quota gate + executePlan + the single transient `<synthetic>` retry + integration-branch landings. */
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
  say(`[kovo-dispatch] PROMOTE_MAIN_DONE target=${ref} exit=${m.exit} ${m.line ?? ''}`)
  return m.exit
}

/**
 * Create the integration branch from main when absent (never for --dry-run), then TARGET_SYNC it with upstream.
 * `{ ok, moved }`; ok=false (with a diagnostic) on a creation failure or a genuine sync conflict.
 */
async function ensureTarget(opts, repoRoot, deps, say, env) {
  if (!opts.targetBranch) return { ok: true, moved: false }
  const git = deps.git ?? defaultGit
  const r = ensureTargetBranch({ repoRoot, ref: opts.targetBranch, git })
  say(`[kovo-dispatch] ${r.ok ? 'TARGET_BRANCH' : 'TARGET_BRANCH_FAILED'} ${r.note}`)
  if (!r.ok) return { ok: false, moved: false }
  if (opts.noTargetSync) {
    say(`[kovo-dispatch] TARGET_SYNC_SKIPPED target=${opts.targetBranch} reason=${NO_TARGET_SYNC_FLAG}`)
    return { ok: true, moved: false }
  }
  const resync = () => syncTarget(opts.targetBranch, repoRoot, { git, env, say })
  let s = await resync()
  if (s.status === 'conflict' && opts.autoResolveTargetSync) {
    const write = (c) => (deps.stderr ?? process.stderr).write(c)
    const run = deps.targetSyncResolver ?? spawnResolverDispatch({ cwd: repoRoot, env, write })
    const at = { ref: opts.targetBranch, repoRoot, repo: opts.repo, script: SELF, scratchRoot: resolveKovoTmpDir(env) }
    s = await resolveTargetSyncConflict({ ...at, conflict: s, run, resync, say })
    say(`[kovo-dispatch] ${s.ok ? 'TARGET_SYNC_RESOLVED' : 'TARGET_SYNC_FAILED status=resolve-failed'} ${s.line}`)
  }
  return { ok: s.ok, moved: s.ok && s.status !== 'up-to-date' }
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
  if (argv.some((a) => a === APPEND_FLAG || a.startsWith(`${APPEND_FLAG}=`))) {
    const repoCtx = (dir) => resolveRepoContext(dir, { env, git: deps.git })
    const host = { env, cwd, stdout, stderr, normalizeJob, resolveRepoContext: repoCtx, UsageError: KovoDispatchUsageError }
    return runDagAppend(argv, { ...host, branchPrefix: BRANCH_PREFIX })
  }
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
    opts = parseDispatchArgs(argv, { env, cwd, notice: say })
    if (opts.help) {
      stdout.write(USAGE)
      return 0
    }
    if (opts.repo !== undefined) {
      const repo = resolveDispatchRepo(opts, argv, { git: deps.git ?? defaultGit, UsageError: KovoDispatchUsageError })
      say(externalRepoLine(repo))
      if (repo.external && opts.autoResolveTargetSync) throw new KovoDispatchUsageError(EXTERNAL_RESOLVE_REFUSAL)
      repoDir = repo.root
      planFor = planForCwd(repoDir, env, deps, repo.external)
    }
    const cyberRefusal = proactiveCyberRefusal(opts.jobs, opts.allowProactiveCyber === true) // before any plan/spawn
    if (cyberRefusal) {
      stderr.write(`[kovo-dispatch] error: ${cyberRefusal}\n`)
      return rejected(PROACTIVE_CYBER_OPT_IN_REQUIRED, { message: cyberRefusal })
    }
    // SAFE-PROMPT-ENCODING: lint every brief before any Opus/Fable worker spawns (dry-run reports only).
    const isClaudeJob = (job) => !isLocalCliModel(job.model) // codex / agy briefs skip the Claude-classifier rules
    briefLint = lintDispatchJobs(opts.jobs, { allowAll: opts.allowRawSecurityTerms, isClaudeJob })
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
    stdout.write(`${JSON.stringify({ ...plan, briefLint }, null, 2)}\n`)
    return dryRunExit
  }
  const execute = async (p, o, d) => {
    const res = await executeDispatch(p, o, d, planFor)
    const unplaced = res.rows.filter((r) => r.exit === POOL_UNAVAILABLE_EXIT_CODE)
    if (unplaced.length) rejected('pool_unavailable', { jobs: o.jobs.filter((j) => unplaced.some((r) => r.stream === j.stream)) })
    return res
  }
  // 5-tier auto-escalation (single job + every DAG node); one AUTH_MISSING node cooldown set per dispatch run.
  const registry = () => poolRegistry(deps, env)
  const handoffPath = (pj, row) => handoffPathFor(pj, row, env)
  const cyberReady = () => cyberEnvPresent(env) // stat only: the coordinator never reads the cyber credentials
  const executeRecorded = createAutoEscalation({ execute, planFor, registry, handoffPath, cyberReady, say })
  if (opts.dag) {
    // BH7-03: every eager DAG node shares ONE inflight ledger (cross-node load + a single POOL_FLOOR token).
    const dagDeps = { ...deps, inflightLedger: deps.inflightLedger ?? createInflightLedger({ env, stderr }) }
    dagDeps.dagLeaseLedger = createDagLeaseLedger() // run-scoped: dropped when this dispatch returns
    const executor = (p, o, nodeDeps) => executeRecorded(p, o, { ...dagDeps, ...nodeDeps })
    const poolOk = () => poolConfigOk(env, deps, stderr)
    const host = { planFor, executePlan: executor, poolOk, env, stdout, stderr, cmdSpawn: deps.cmdSpawn }
    host.dagLeaseLedger = dagDeps.dagLeaseLedger // the post-run audit honors auto-enqueued overruns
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
    if (!(await ensureTarget(opts, repoRoot, deps, say, env)).ok) return rejected('target_branch')
    const appendWindowSec = opts.appendWindowSec ?? APPEND_WINDOW_SEC
    const live = { env, repo: mainRepo, waveTitle: opts.waveTitle ?? '', appendWindowSec, normalizeJob, say }
    live.UsageError = KovoDispatchUsageError
    host.openLiveRun = (p) => openDagRun({ ...live, baseRef: p.baseSha })
    dagDeps.mergeTrain = mainMergeTrain(opts, repoRoot, deps, say)
    // Tip-keyed train re-merge; --target-branch has no train, so merge-stream.sh is then the only lander.
    host.remerge = (branch) => dagDeps.mergeTrain
      ? dagDeps.mergeTrain.remerge(branch) : runMergeStream(branch, { repoRoot, env, spawnSync: deps.mergeSpawnSync, say })
    const exitCode = await runDagDispatch(opts, host)
    return promoteTargetToMain(opts, exitCode, { repoRoot, env, deps, say })
  }
  deps.compactOutput?.arm()
  if (!poolConfigOk(env, deps, stderr)) return rejected('pool_config')
  const target = await ensureTarget(opts, plan.repoRoot, deps, say, env)
  if (!target.ok) return rejected('target_branch')
  if (target.moved) plan = planFor(opts) // the job branches from the synced tip
  const mergeTrain = mainMergeTrain(opts, plan.repoRoot, deps, say)
  const { exitCode, rows } = await executeRecorded(plan, opts, { ...deps, mergeTrain })
  stdout.write(formatSummary(rows, exitCode))
  return promoteTargetToMain(opts, exitCode, { repoRoot: plan.repoRoot, env, deps, say })
}

/**
 * The ONE main-landing path for auto-merge (the implement default; single job and DAG alike): the coalescing merge train. Lone tickets
 * gate at once unless other feeder leases are live (coalesceSingleTicket). --target-branch lands elsewhere.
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
    const ctx = external ? externalRepoContext(base) : base
    const say = (l) => (deps.stderr ?? process.stderr).write(`${l}\n`)
    const claim = (stream) => probeRepairClaim(stream, { env })
    const git = deps.git ?? defaultGit
    const isDocsAuthor = isGeminiAgentDocsAuthor
    checkpointDirtyResumes(o, ctx, { branchPrefix: BRANCH_PREFIX, git, excludes: CHECKPOINT_EXCLUDES, claim, isDocsAuthor, say })
    return buildDispatchPlan(o, o.targetBranch ? targetContext(ctx, o.targetBranch, deps.git ?? defaultGit) : ctx)
  }
}

const relayCtx = () => ({ env: process.env, cwd: process.cwd(), stderr: process.stderr }) // node -> coordinator gateway

async function main() {
  const [sub, ...rest] = process.argv.slice(2)
  try {
    if (sub === 'worker-exec') process.exitCode = await runWorkerExec(rest)
    else if (sub === 'job-done') process.exitCode = await runJobDoneWithResume(rest)
    else if (shouldRelayDispatchToHost(process.env)) process.exitCode = await relayDispatchToHost(process.argv.slice(2), relayCtx())
    else process.exitCode = await runCompactDispatch(process.argv.slice(2))
  } catch (err) {
    if (err instanceof KovoDispatchUsageError) {
      process.stderr.write(`[kovo-dispatch] error: ${err.message}\n`)
      process.exitCode = USAGE_EXIT_CODE
      return
    }
    throw err
  }
}

/** Coordinator run: <= 2 KB on the terminal, the full transcript in a worker-logs dispatch log (GEMINI-CHATTER d). */
async function runCompactDispatch(argv) {
  const openLog = () => createLogSink(resolveWorkerLogPath({ worktree: SELF, branch: 'kovo-dispatch', env: process.env }))
  const compact = installCompactDispatchOutput(argv, { env: process.env, proc: process, openLog })
  try {
    return await runKovoDispatch(compact.argv, { recordRejection: recordDispatchRejection, compactOutput: compact })
  } catch (err) {
    if (err instanceof KovoDispatchUsageError) throw err
    process.stderr.write(`[kovo-dispatch] fatal: ${err?.stack ?? err}\n`) // first line on the terminal, stack in the log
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
  main().catch((err) => {
    process.stderr.write(`[kovo-dispatch] fatal: ${err?.stack ?? err}\n`)
    process.exitCode = 1
  })
}

