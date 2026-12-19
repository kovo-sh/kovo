/**
 * Static guard (failure class: a child's fault read as a final verdict, recurrence 4 of 365d135ed). EVERY script
 * under `scripts/` is scanned (tests/helpers/merge-infra-verdict-scan.ts; no scope allowlist, so a new site cannot opt
 * out): a top-level declaration that produces a terminal status, or lets a child-exit observation (`.status`,
 * `.exitCode`, `.signal`, `close` / `exit` handlers, `ETIMEDOUT`, exit 75 / 124 / 137, …) reach a verdict value
 * (ok / pass / fail / gate* / review* / verdict, a PASS / FAIL literal, a verdict-named callee) must use
 * scripts/lib/merge-infra-verdict.mts, so a crash / spawn failure / timeout / missing result can only become
 * `inconclusive`, never a terminal status.
 *
 * REVIEWED: porcelain helpers that only throw / retry / decline, and sites with their own fault union, each with a
 * one-line reason naming that union. PENDING: confirmed or suspected fault-to-verdict sites queued for migration
 * (follow-up streams). A stale entry in either table fails (prune on fix). Parser-only, one scan per run (< 2 s).
 *
 * Mirror class (UNKNOWN_REVIEWED / UNKNOWN_PENDING, same rules): an inconclusive / unknown / zero-test result or an
 * unconfirmed remote pull-back that reaches a green, pass, ok, exit-OK or cleanup branch (scanUnknownTree).
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { Worker } from 'node:worker_threads'
import ts from 'typescript-v6'
import {
  scanSource,
  scanTree,
  scanUnknownSource,
  type scanUnknownTree,
  scriptFiles,
} from './helpers/merge-infra-verdict-scan.ts'
import {
  gateRoutedFunctions,
  gateShellFiles,
  mergeShellFiles,
  routedFunctions,
  scanGateSource,
  scanGateTree,
  scanShellSource,
  scanShellTree,
} from './helpers/merge-shell-verdict-scan.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')

/**
 * The two tree scans are independent and parser-only, so the unknown-as-green scan (scanUnknownTree, same helper
 * module) runs in a worker thread while scanTree runs here. No time bound (like the scanTree test): the scan grows
 * with scripts/, and its CPU time on a loaded gate shard hard-failed unrelated branches (2135 ms, 2026-12-15).
 */
type UnknownScan = { found: ReturnType<typeof scanUnknownTree> }
const UNKNOWN_SCANNER = new Worker(
  `const { parentPort, workerData } = require('node:worker_threads')
const helper = import(workerData.helper)
parentPort.on('message', async () => {
  const { scanUnknownTree } = await helper
  parentPort.postMessage({ found: scanUnknownTree(workerData.root) })
})`,
  {
    eval: true,
    workerData: {
      root: ROOT,
      helper: new URL('./helpers/merge-infra-verdict-scan.ts', import.meta.url).href,
    },
  },
)
const scanUnknown = () =>
  new Promise<UnknownScan>((done, fail) => {
    UNKNOWN_SCANNER.once('error', fail)
    UNKNOWN_SCANNER.once('message', (scan: UnknownScan) => {
      UNKNOWN_SCANNER.off('error', fail)
      done(scan)
    })
    UNKNOWN_SCANNER.postMessage(null)
  })
const firstUnknownScan = scanUnknown()

/** `file::top-level declaration` (or `file::top>inner` for a blame status) -> its own fault union. */
const REVIEWED: Readonly<Record<string, string>> = {
  'scripts/bench-trajectory-digest.mts::foldTrajectory':
    'not a child exit: `exit` is the recorded tool-call result exit in a parsed trajectory, not a ' +
    'child this script ran; it only feeds milestone rows',
  'scripts/benchmark-agentic-matrix.ts::collectCellResult':
    'CellRunOutcome exitCode number|null; a null exit reads "process error" and only sets the cell ' +
    'error/state, with no blame on code',
  'scripts/check-tsc-budget.ts::runCli':
    "CLI relays tsc's exit; a signal prints 'tsc exited signal' and exits 1, and the JSON ok:false " +
    'carries tscExitCode, with no code blame',
  'scripts/check-zero-contention-registries.ts::git':
    'porcelain read {ok,stdout,stderr}: a failed, killed or unspawnable git read becomes ManifestDiff ' +
    "kind 'unresolvable' and the freeze check fails closed with the git error, never a pass",
  'scripts/ci-auto-heal.mjs::detectKernelFiles':
    '{ok:false,reason} union: a failed git diff gives kernel_check_failed and the attempt retries; it ' +
    'is never a verdict',
  'scripts/coord-backlog-drainer.mts::run':
    'close relay: any non-zero / killed dispatch is dispatch-failed with its claims retained ' +
    '(operator retry), never a code verdict',
  'scripts/dispatch-worker.mjs::runDispatchOnce':
    'classifyDispatchOutcome/violationSignal (exit|signal|no_result|oom) typed outcome; the opencode ' +
    'failure becomes a handoff exit 42, not a verdict',
  'scripts/fleet-gc.mts::dockerFailed':
    'a failed docker call only appends to errors / skips that removal, and ENOENT is handled separately',
  'scripts/fleet-metrics.mts::classifyJob':
    'telemetry bucket union timeout|ssh-infra|pool-unavailable|other keeps infra exits apart; ' +
    'classification only',
  'scripts/fleet-metrics.mts::summarizeFleetMetrics':
    'not a child exit: `exit` is a field parsed from job-ledger rows, used for counts and buckets in ' +
    'a report; no child is observed',
  'scripts/kovo-dispatch.mjs::reattachResumeWorktree':
    '{ok,reason} union: a failed git checkout or symbolic-ref only refuses the reattach with a ' +
    'reason; never a verdict on code',
  'scripts/kovo-dispatch.mjs::preGateOxfmtWithScratch':
    'a failed scratch worktree add returns {fixed:false,reason} and only skips the oxfmt pre-gate ' +
    'optimisation',
  'scripts/kovo-dispatch.mjs::executePlan':
    'relays per-job/merge exit into rows and finalExitCode (CLI exit); detail names ' +
    'hook-failed/dirty-worktree, with no pass/fail verdict on code',
  'scripts/kovo-dispatch.mjs::landRowsOnTarget':
    "merge.status 'conflict' / 'not-ff' / else picks int-merge-conflict, target-ref-not-ff or int-merge-failed; the exit " +
    'is relayed to the row and CLI exit',
  'scripts/lib/kernel-emit-equivalence.ts::git':
    'Outcome {ok:false,reason}: a failed or killed git read keeps the file behavioral, so it gets ' +
    'full kernel review (fail-closed)',
  'scripts/lib/kernel-format-equivalence.ts::git':
    'Outcome {ok:false,reason}: a failed or killed git read keeps the file behavioral (full kernel ' +
    'review), never a verdict',
  'scripts/lib/kernel-format-equivalence.ts::loadPinnedFormatter':
    'Outcome {ok:false,reason}: a failed oxfmt --version or pin drift only declines the ' +
    'format-equivalence skip (full review)',
  'scripts/lib/kernel-format-equivalence.ts::formatWithPinnedOxfmt':
    'Outcome {ok:false,reason} names exit/signal: a failed or killed oxfmt fails the batch closed, so ' +
    'files stay behavioral (reviewed)',
  'scripts/lib/kovo-dispatch-auto-merge.mts::rerunIsolatedOnMergedTree':
    'FlakeRerunResult only decides whether AUTO_REPAIR is skipped; a kill, timeout, fail or routing ' +
    'miss yields still-failing and a spent capacity wait capacity-timeout, so the original failure stands',
  'scripts/lib/kovo-dispatch-compact-output.mts::failureRootCause':
    'display-only root-cause text for a row already failed; returns a string|null for the summary ' +
    'line, never a verdict',
  'scripts/lib/kovo-dispatch-dag.mjs::runDag':
    'node exit is relayed (non-integer maps to 1) into ok|failed|skipped|aborted statuses; a failed ' +
    'node only skips dependents and sets the CLI exit',
  'scripts/lib/kovo-dispatch-dag.mjs::rebaseStreamOntoMain':
    '{ok,conflict,note}: conflict=true only when unmerged files exist, so a killed or failed rebase ' +
    'is conflict:false with a note',
  'scripts/lib/kovo-dispatch-dag.mjs::runDagCmd':
    '{exit,detail} keeps cmd-timeout(124), cmd-spawn-failed, aborted and cmd-failed apart; the exit ' +
    'is relayed to the DAG node and CLI exit',
  'scripts/lib/kovo-dispatch-helpers.mjs::ensureTargetBranch':
    'porcelain {ok,created,sha,note}: a failed branch create is re-probed for a race, else ok:false ' +
    'setup note (dispatch declines), never a verdict',
  'scripts/lib/kovo-dispatch-helpers.mjs::fastMergeOntoTarget':
    'own status union merged|fast-forward|noop|conflict|not-ff|failed: conflict only on merge-tree rc 1 ' +
    'or unmerged files; not-ff only on a refused CAS; other exits are failed',
  'scripts/lib/kovo-dispatch-preflight-review.mjs::gitIn':
    'porcelain {ok,out,err}: a failed / killed git read declines the note / range step (fails ' +
    'closed), never a gate verdict',
  'scripts/lib/kovo-dispatch-results.mjs::runPreGateOxfmtAll':
    'porcelain {fixed,reason}: a null or crashed oxfmt check maps to reason=check-error, never fails ' +
    'the job (formatting optimisation)',
  'scripts/lib/kovo-dispatch-results.mjs::runJobDone':
    "relays the job's own recorded exit into the result file; a failed wt-new re-create only sets " +
    'detail, and a bad JOB_EXIT maps to 1',
  'scripts/lib/kovo-dispatch-results.mjs::outcomeFields':
    'not a child exit: r.exit is the recorded job-result field, used for display words ' +
    '(checks=ok/fail) in the summary, not a child exit read',
  'scripts/lib/kovo-dispatch-results.mjs::formatSummary':
    'not a child exit: counts r.exit fields of job-result rows for a printed summary line, not a ' +
    'child exit observation',
  'scripts/lib/kovo-dispatch-lease-queue.mts::waitForQueuePreconditions':
    'not a child exit: `.signal` is the DAG AbortSignal; QueueWaitResult {ok:false, reason ' +
    "'aborted'|'timeout'} only holds the dispatch, never a gate verdict",
  'scripts/lib/kovo-dispatch-resume-placement.mts::detachForRemoteResume':
    'union {ok,reason}: a failed detach checkout retries then falls back to update-ref or returns a ' +
    'reason; placement declines remote resume',
  'scripts/lib/kovo-dispatch-stale-index-lock.mts::preflightIndexLock':
    'union {ok,reason}: an unresolvable git dir only reports ok:false so the caller declines ' +
    'stale-lock clearing, never a verdict',
  'scripts/lib/kovo-dispatch-target-ref.mts::advanceRefToHead':
    'own RefAdvance union fast-forward|noop|not-ff|failed: not-ff only when the ref is re-probed as ' +
    'moved (or the head diverged); any other git exit is failed, and the ref is never forced',
  'scripts/lib/kovo-dispatch-target-branch.mts::openAuditMirror':
    'union AuditMirror {ok:false,reason}: a failed worktree add or diff cleans up and reports the ' +
    'mirror unavailable',
  'scripts/lib/kovo-dispatch-timeout-rescue.mjs::checkpointWorktree':
    'own union {committed,error:git-add-failed|git-commit-failed,detail}: a failed checkpoint is ' +
    'reported, the resume proceeds',
  'scripts/lib/kovo-dispatch-velocity.mjs::isCleanWorkerCommit':
    'probe union {ok,why}: a failed git read gives ok:false with why=rev-list-failed etc., so salvage ' +
    'is declined and the handoff kept',
  'scripts/lib/kovo-dispatch-wait-merged.mts::createGitMergeChecker':
    'git rc union 0|1|other: rc 0/1 are answers, any other exit or kill throws WaitMergedGitError ' +
    '(wait retried), never merged=false',
  'scripts/lib/merge-batch-build-cache.mts::buildReusable':
    'reuse probe union reusable|{ok:false, reason}: a failed / killed git only declines build/ reuse',
  'scripts/lib/merge-batch-default-gate.mts::git':
    'porcelain {ok,status,out} (throws unless allowFail): a failed / killed git fails the merge step ' +
    'it serves, never a gate verdict',
  'scripts/lib/merge-batch-landing.mts::git':
    'porcelain {ok,status,out}: a failed / killed git read fails the landing step (FF_FAILED / fault=infra)',
  'scripts/lib/merge-batch-landing.mts::fastForward':
    'flocked ff union OK|BASE_MOVED(3)|BLOCKED_RED_MAIN(5)|(6)|FF_FAILED: a killed ref update is ' +
    'FF_FAILED (retryable landing failure)',
  'scripts/lib/merge-batch-landing.mts::runLandingChecks':
    'own lane|infra union: conclusive only on an `OK` / `FAILED` verdict line, every other exit is ' +
    "fault='infra'",
  'scripts/lib/merge-batch-publish.mts::pushLanding':
    'PushOutcome union pushed|failed (hookAbort names timeout / signal): retryable landing failure',
  'scripts/lib/merge-batch-publish.mts::runPostLandingHooks':
    'post-landing union push ok|failed, sync ok|offline(75)|failed: warnings after landing, never a verdict',
  'scripts/lib/merge-queue-silent-failures.mts::defaultSilentFailureDeps':
    'porcelain {ok,out,err}: a failed / killed git read throws or surfaces as fetchError in a ' +
    'diagnostic report, never a gate verdict',
  'scripts/lib/merge-train-kernel-review.mts::runChild':
    'ChildReview union review|error (timeout / spawn / signal are kind=error) -> TrainKernelReview ' +
    'infra_fault; merge-batch re-queues it (GATE_UNAVAILABLE), never BLOCKED_KERNEL_REVIEW',
  'scripts/lib/merge-train-land.mts::landViaMergeTrain':
    "relays the train's own {exit,status} to the CLI exit and the JSON ok field; precheck errors " +
    'stay PRECHECK_ERROR, not a conflict',
  'scripts/lib/merge-train-red-revert.mts::attemptRedRevert':
    "not a child exit: `.signal` is the daemon's stop AbortSignal (landingWait.signal); an aborted " +
    'attempt is ledgered INTERRUPTED (transient no_verdict, retried), never a terminal verdict',
  'scripts/lib/merge-train-manifest-conflict.mts::git':
    'porcelain {ok,status}: a failed git step aborts the JSON resolution (CONFLICT_DEFERRED, retryable)',
  'scripts/lib/merge-train-sibling-rebase.mts::git':
    'porcelain {ok,status}: any failed / killed git step keeps the queue verdict (outcome=kept); only ' +
    'merge-tree rc 1 with a tree oid is a conflict',
  'scripts/lib/merge-train-queue.mjs::gitOut':
    'porcelain {ok,out}: an unreadable diff / manifest classifies the branch as kernel (fail closed)',
  'scripts/lib/pool-artifact-pull.mjs::pullRemoteArtifacts':
    'per-artifact status union ok|scp_failed|manifest_missing: an ssh/scp fault is a pull status, ' +
    'cleanup always runs, never a code verdict',
  'scripts/lib/pool-artifact-pull.mjs::artifactExit':
    'relays a non-zero job exit unchanged (75/124/signal kept) and only maps green plus failed pull ' +
    'to 1 artifact_pull_failed',
  'scripts/lib/pool-sync-deps.mts::repairRootDeps':
    'RootDepsResult {action:failed, error:npm_ci_exit_N|spawn} names spawn error and exit; a failed ' +
    'install is a deps repair outcome, not a verdict',
  'scripts/lib/post-job-placement.mts::git':
    'porcelain {ok,out,err}: a failed / killed git read declines the step or reports a placement ' +
    'error, never a pass/fail verdict',
  'scripts/lib/post-merge-p0-dispatch.mts::awaitStart':
    'own {ok:true}|{ok:false,reason} union: spawn error / killed by signal / exit N / timeout are ' +
    'named reasons of a failed dispatch start',
  'scripts/lib/post-merge-review.mts::git':
    'porcelain {ok,out}: throws unless allowFail, so a failed / killed git read throws (step ' +
    'retried), never a verdict',
  'scripts/lib/post-merge-review.mts::runPostMergeReview':
    "not a child exit: `.signal` is the review child's own termination AbortSignal; an aborted review " +
    'ledgers transport_failed (replayable infra), never a review verdict',
  'scripts/lib/pre-enqueue-tree-attestation.mts::recordPreEnqueuePass':
    'porcelain {ok,out} adapter: a failed git write only warns on stderr and leaves no attestation ' +
    '(the train then runs its full gate)',
  'scripts/lib/pre-gate-markdown-fmt.mts::planMarkdownFix':
    'MarkdownPlan {ok:false,error:diff-failed|check-error}: a crashed or killed oxfmt/git fails ' +
    'closed and formats nothing, not a verdict',
  'scripts/lib/recall-canary-sync.mts::syncCanaryRemote':
    'CanarySyncOutcome status failed with detail ' +
    'ssh_unreachable|scp_failed:exit=N|apply_failed:exit=N; a sync fault is typed, not a code verdict',
  'scripts/lib/remote-sharded-gate.mts::git':
    'porcelain {ok, err}: a failed plan worktree add is `fallback` (single-node gate), never a shard verdict',
  'scripts/lib/remote-tsc-seed.mts::pullBackTscSeed':
    'SeedPromotion {promoted:false, reason:pull_back_scp_failed}: a failed scp only declines ' +
    'promoting the tsc seed cache',
  'scripts/lib/run-babysitter-exit.mts::infraErrorGate':
    "relays the wrapped child's exit via exitCodeFor to the CLI exit; gate 'fail' comes from the " +
    'infraErrors.total count, not a child exit',
  'scripts/lib/run-babysitter-exit.mts::interruptedGate':
    'signal kept distinct as verdict INTERRUPTED with exit 128+signal; an abort verdict keeps exit 3, ' +
    'so a fault is never read as FAIL',
  'scripts/lib/with-scratch-worktree.mts::withScratchWorktree':
    "returns {ok:false, failed:'worktree-add'}, a distinct setup-fault arm; callers throw or fail " +
    'closed and never treat it as a code verdict',
  'scripts/merge-batch.mjs::runBatch>fail':
    'own unavailable|failed union: res.unavailable (no-verdict gate / infra landing fault) -> ' +
    'GATE_UNAVAILABLE; GATE_FAILED only for conclusive exit',
  'scripts/merge-batch.mjs::runBatch>settleFail':
    'own mainRed|inconclusive union: mainRed.classify re-runs base via childVerdict; red.inconclusive ' +
    '-> GATE_UNAVAILABLE',
  'scripts/merge-queue-daemon.mjs::git':
    'porcelain {ok,out} (throws unless allowFail): a failed git step skips worktree cleanup, never a verdict',
  'scripts/merge-queue-daemon.mjs::pushBase':
    'push union ok|failed (rc, timeout via r.error): logged, retried next pass, never a branch verdict',
  'scripts/opus-diff-review.mjs::spawnReviewer':
    '{result:{ok,reason}, failover auth|transport|null}: crash/signal/spawn-error is a reviewer ' +
    'failure, runReview degrades it to DEGRADED_ASYNC',
  'scripts/pool-drift-sync-cron.mts::runDriftSync':
    'status union converged|dry-run|synced|sync-failed|error + invocationFailure: drift-sync ops ' +
    'result, not a verdict on code',
  'scripts/pool-exec.mjs::shipBundleIfNeeded':
    'ship union {hasBundle}|{error: bundle_failed|scp_failed, detail}: scp_failed maps to 75 ' +
    'fallbackLocal, bundle_failed exit 1 pre-run fault',
  'scripts/pool-exec.mjs::runRemoteCommand':
    'result {ok,exitCode,reason,fallbackLocal,error}: unreachable/scp -> 75 fallback, rescue signal ' +
    '-> 130/143 cancelled, job exit relayed',
  'scripts/pool-exec.mjs::runPoolExec':
    "relays the executed command's exit code (res.exitCode) to the CLI/lease holder; local fallback " +
    'only on 75 unreachable, no verdict made',
  'scripts/pool-exec.mjs::probeRemoteNodeModules':
    'probe union {ready, reason}: a failed ssh probe yields ready:false (declines pool sharding, ' +
    'falls back to local)',
  'scripts/pool-exec.mjs::aggregateFastTestShards':
    'exitCode is a caller-passed shard field; shardErrors (missing report / exit) kept distinct from ' +
    'failedFiles, fail-closed ok:false',
  'scripts/pool-scheduler.mjs::probeRemote':
    'probe union online|offlineReason: a failed probe marks the node offline (placement input only)',
  'scripts/pool-scheduler.mjs::prepareAndShipBundle':
    'ship union {error: bundle_failed|scp_failed, detail}: runRemoteGate maps both to no-verdict exit 75',
  'scripts/preflight-node-capabilities.ts::docker':
    'porcelain DockerResult {ok,status,stdout,detail}: spawn error/timeout/non-zero only fails a node ' +
    'capability check, never a code verdict',
  'scripts/preflight-provider-canary.mjs::sanitizeCanaryError':
    'not a child exit: err.status is the provider HTTP status (0 = no response) mapped to an error ' +
    'code string, not a child exit',
  'scripts/recall-canary.mjs::runCanary':
    'typed failures[] reasons preflight_failed|race_failed|race_exit_nonzero on a readiness canary ' +
    'report; fail-closed, not a branch verdict',
  'scripts/recall-feeder.mjs::statusForExit':
    'queue job lifecycle handoff|failed|done|ready_to_merge for a dispatched worker job; no verdict on code',
  'scripts/recall-feeder.mjs::reapFinished':
    'exit sidecar null -> item failed with note process_lost; queue lifecycle status, lease released, ' +
    'never a verdict on code',
  'scripts/run-babysitter.mjs::runAutoFix':
    'fix dispatch outcome fixed|fix_failed (spawn error 127, signal 1) only records that no fix ' +
    'landed; no verdict on code',
  'scripts/run-batch.mjs::batchExitCode':
    "relays a job's own exit code (75 / 127 / timeout distinct per job.exit) to the CLI exit; no " +
    'verdict made',
  'scripts/run-batch.mjs::formatTable':
    'table text only: counts ok / handoff / failed from job.exit and prints per-job exit codes, no verdict',
  'scripts/sync-remote-main.mjs::syncHost':
    'host sync union status ERROR{error: ssh_unreachable|bundle_failed|scp_failed|apply}: retried ' +
    'next sync, never a branch verdict',
}

/** Fault-to-verdict sites found by the tree-wide scan and queued for migration onto the primitive. */
const PENDING: Readonly<Record<string, string>> = {}

const FOUND = scanTree(ROOT)

test('every script: exit observations reaching a verdict route through merge-infra-verdict (or are listed)', () => {
  const fresh = [...FOUND]
    .filter(([k]) => !(k in REVIEWED) && !(k in PENDING))
    .map(([k, v]) => `${k} (${[...new Set(v)].join(', ')})`)
  assert.deepEqual(
    fresh,
    [],
    'map child exits with scripts/lib/merge-infra-verdict.mts (gateVerdict, childVerdict, foldInfraVerdict, …): ' +
      'a crash, spawn failure, timeout or missing result must be inconclusive, never a terminal status',
  )
  const stale = [...Object.keys(REVIEWED), ...Object.keys(PENDING)].filter(k => !FOUND.has(k))
  assert.deepEqual(
    stale,
    [],
    'prune REVIEWED / PENDING entries that now route through the primitive or are gone',
  )
  const both = Object.keys(PENDING).filter(k => k in REVIEWED)
  assert.deepEqual(both, [], 'a site is either reviewed or pending, never both')
})

// No wall-clock bound: on a loaded gate shard the parser-only scan took 2.4 s and hard-failed unrelated branches.
test('the scan covers the whole scripts/ tree, parser-only', () => {
  const files = scriptFiles(ROOT)
  for (const f of [
    'scripts/coord-backlog-drainer.mts',
    'scripts/lib/gate-batch-dispatch.mts',
    'scripts/lib/kovo-dispatch-preflight-review.mjs',
    'scripts/lib/pre-enqueue-check.mts',
    'scripts/merge-batch.mjs',
    'scripts/lib/synth-llm',
  ])
    assert.ok(
      files.some(x => x === f || x.startsWith(`${f}/`)),
      f,
    )
  assert.ok(files.length > 400, `${files.length} files`)
})

test('the fixed sites stay routed through the primitive', () => {
  for (const site of [
    // 365d135ed: a peer shard's fault was a fast-test failure; a preflight gate fault blamed the branch.
    'scripts/lib/pre-enqueue-sharded.mts::tryPreEnqueueFanout',
    'scripts/lib/pre-enqueue-sharded.mts::shardVerdict',
    'scripts/lib/pre-enqueue-tree-result.mts::remoteTreeVerdict',
    'scripts/lib/pre-enqueue-check.mts::runPlacedPreEnqueueCheck',
    'scripts/lib/kovo-dispatch-preflight-review.mjs::runVerdict',
    'scripts/lib/kovo-dispatch-preflight-review.mjs::defaultRunners',
    'scripts/lib/dispatch-preflight.mts::runPreExitProvenanceCheck',
    'scripts/lib/kovo-dispatch-review-commit.mts::commitReviewVerdict',
    'scripts/lib/pre-enqueue-tree-check.mts::checkMergedTree',
    'scripts/lib/pre-enqueue-trailer-guards.mts::runCommitTrailerGuards',
    // earlier recurrences
    'scripts/lib/merge-batch-main-red.mts::rerunTestsOnBase',
    'scripts/lib/merge-batch-remote-rerun.mts::makeRemoteRerunOnBase',
    'scripts/lib/kovo-dispatch-repair-claim.mts::awaitRepairOwnedLanding',
    'scripts/recall-merge-sweeper.mjs::BLOCK_VERDICTS',
    'scripts/recall-merge-sweeper.mjs::patchFor',
    'scripts/lib/fast-test-hang-classifier.mts::classifyFileRun',
    'scripts/merge-batch.mjs::runBatch',
    'scripts/lib/merge-batch-gate-exit.mts::preflightReviewStatus',
    'scripts/pool-scheduler.mjs::runRemoteGate',
    'scripts/lib/sharded-gate-run.mts::runShardSet',
    'scripts/lib/merge-queue-consumer.mts::runConsumeCycle',
  ])
    assert.equal(FOUND.has(site), false, site)
})

/** Observation kinds of every unrouted site of `src` (deduplicated, in scan order). */
const flaggedIn = (src: string): string[] => [...new Set([...scanSource(src).values()].flat())]

test('detector: the 365d135ed pre-fix shapes are flagged (peer shard fault, preflight gate exit)', () => {
  // gate-batch-dispatch.mts tryPreEnqueueFanout before the fix: the raw shard exit handed to `verdict`, whose
  // throw (exit 75 / 128+n / no result line) became a definite fast-test failure.
  const fanout =
    `export function tryPreEnqueueFanout(shards, { verdict }) {\n` +
    `  return shards.map(({ node, status, output }) => {\n` +
    `    try { return verdict(status, output, node) }\n` +
    `    catch (err) { return { ok: false, reason: 'fast-test', failedFiles: [] } }\n` +
    `  })\n}`
  assert.deepEqual(flaggedIn(fanout), ['exit -> verdict call'])
  // kovo-dispatch-preflight-review.mjs before the fix: any non-zero gate status is a FAIL on the branch.
  assert.deepEqual(flaggedIn(`const gateResult = r => ({ ok: r.status === 0, tail: tail(r) })`), [
    'exit compare',
  ])
  const routed =
    `import { gateVerdict, foldInfraVerdict } from './lib/merge-infra-verdict.mts'\n` +
    `function runVerdict(r) { return foldInfraVerdict(gateVerdict(r.status, 'g', c => c === 0), h) }\n` +
    `export function tryPreEnqueueFanout(shards, { verdict }) {\n` +
    `  return shards.map(s => runVerdict(s.status))\n}`
  assert.deepEqual(flaggedIn(routed), [])
})

test('detector: verdict sinks are structural (verdict-named value, PASS / FAIL literal, handler, return)', () => {
  assert.deepEqual(
    flaggedIn(`export function classifyFileRun(ev) { if (ev.exitCode !== 0) return 'TEST_FAIL' }`),
    ['exit compare', '.exitCode'],
  )
  assert.deepEqual(
    flaggedIn(
      `export function run(child) { child.on('close', code => done(code === null ? 'TEST_FAIL' : 'PASS')) }`,
    ),
    [".on('close')", 'exit === null'],
  )
  assert.deepEqual(flaggedIn(`function reviewPassed(r) { return r.status === 0 }`), [
    'exit compare',
  ])
  assert.deepEqual(
    flaggedIn(
      `export const X = 75\nfunction g(rc) { const gateFailed = rc !== X; return gateFailed }`,
    ),
    ['fault exit compare'],
  )
  // Porcelain: an exit that only throws / relays (no verdict value) is not a verdict site.
  assert.deepEqual(
    flaggedIn(
      `function git(r) { if (r.status !== 0) throw new Error('git failed'); return r.stdout }`,
    ),
    [],
  )
  assert.deepEqual(flaggedIn(`function main(r) { process.exitCode = r.status ?? 1 }`), [])
  // An HTTP status and an AbortController signal are not child exits.
  assert.deepEqual(flaggedIn(`function probe(res) { return { ok: res.status === 200 } }`), [])
  assert.deepEqual(
    flaggedIn(`function d() { const abort = new AbortController(); return { ok: abort.signal } }`),
    [],
  )
})

test('detector: terminal statuses are flagged wherever they are produced', () => {
  const sweeper =
    `export const BLOCK_REASONS = Object.freeze({ [MERGE_STATUS.CONFLICT_DEFERRED]: 'gate_or_conflict' })\n` +
    `export function patchFor(r) { return BLOCK_REASONS[r.status] ? { status: 'merge_blocked' } : {} }`
  assert.deepEqual(flaggedIn(sweeper), ['[MERGE_STATUS.*] table', "'merge_blocked'"])
  const preflight =
    `import { blameVerdict } from './lib/merge-infra-verdict.mts'\n` +
    `async function runBatch() {\n` +
    `  if (!kr.ok) set(b.name, 'BLOCKED_KERNEL_REVIEW', b.sha, kr.note)\n` +
    `  async function land() { const v = blameVerdict(k, ''); for (const b of v.value) set(b, 'BLOCKED_KERNEL_REVIEW') }\n` +
    `}`
  assert.deepEqual(
    [...scanSource(preflight)],
    [['x.mjs::runBatch', ["blame 'BLOCKED_KERNEL_REVIEW'"]]],
  )
  // A status enum entry (`GATE_FAILED: 'GATE_FAILED'`) defines the status, it does not produce one.
  assert.deepEqual(flaggedIn(`export const S = Object.freeze({ GATE_FAILED: 'GATE_FAILED' })`), [])
})

// ---------------------------------------------------------------------------------------------
// Mirror class: an unknown result never counts as green, and a failed pull-back keeps the only copy
// ---------------------------------------------------------------------------------------------

/** `file::top[marker]` -> why that unknown-marker / zero-count / trap site is not an unknown read as green. */
const UNKNOWN_REVIEWED: Readonly<Record<string, string>> = {
  "scripts/ci-auto-heal.mjs::runCiAutoHeal['UNKNOWN']":
    'NOOP_UNKNOWN (newest run neither success nor failure) retires no lock and resets no lastGreen / heal counter ' +
    '(only the GREEN branch does); exit 0 is the no-op code and merge-stream reads only the state file',
  "scripts/pool-exec.mjs::buildRemoteExecScript['trap']":
    'the trap deletes only the shipped input transfer ref (the local repo holds it); a remote exec has no ' +
    'finished commits to pull back',
  "scripts/pool-scheduler.mjs::buildRemoteGateScript['trap']":
    'the trap deletes only the shipped input transfer refs (the local repo holds them); a gate run has no ' +
    'finished commits to pull back',
}

/** Unknown-as-green sites queued for migration (follow-up streams outside this lease). */
const UNKNOWN_PENDING: Readonly<Record<string, string>> = {
  "scripts/lib/kovo-dispatch-auto-merge.mts::rerunIsolatedOnMergedTree['--test']":
    'an isolated `node --test` exit 0 that ran zero cases reads passed (skips AUTO_REPAIR); needs a ' +
    'passing-case count like ci-heal-local-verify fileRunVerdict',
}

const UNKNOWN_FOUND = (await firstUnknownScan).found
await UNKNOWN_SCANNER.terminate()

test('every script: an unknown / zero-test / unconfirmed result never reaches green or cleanup (or is listed)', () => {
  const fresh = [...UNKNOWN_FOUND]
    .filter(([k]) => !(k in UNKNOWN_REVIEWED) && !(k in UNKNOWN_PENDING))
    .map(([k, v]) => `${k} (${[...new Set(v)].join(', ')})`)
  assert.deepEqual(
    fresh,
    [],
    'an inconclusive / unknown / zero-test result is no evidence: never return green / ok / exit OK or clean up on ' +
      'it, and keep finished remote work until its pull-back is confirmed',
  )
  const stale = [...Object.keys(UNKNOWN_REVIEWED), ...Object.keys(UNKNOWN_PENDING)].filter(
    k => !UNKNOWN_FOUND.has(k),
  )
  assert.deepEqual(
    stale,
    [],
    'prune UNKNOWN_REVIEWED / UNKNOWN_PENDING entries that are fixed or gone',
  )
  const both = Object.keys(UNKNOWN_PENDING).filter(k => k in UNKNOWN_REVIEWED)
  assert.deepEqual(both, [], 'a site is either reviewed or pending, never both')
})

test('the unknown-as-green fixed sites stay fixed', () => {
  for (const site of [
    "scripts/ci-auto-heal.mjs::runCiAutoHeal['inconclusive']",
    "scripts/lib/ci-heal-local-verify.mts::verifyLocalFiles['--test']",
    "scripts/pool-scheduler.mjs::buildRemoteJobScript['trap']",
  ])
    assert.equal(UNKNOWN_FOUND.has(site), false, site)
})

const unknownIn = (src: string): string[] => [...scanUnknownSource(src).keys()]

test('detector: the pre-fix ci-auto-heal / local-verify / remote-job shapes are flagged, their fixes are not', () => {
  // ci-auto-heal.mjs before the fix: an inconclusive local re-run returned exit OK every tick (main red, unlocked).
  const deferred =
    `export function runCiAutoHeal() {\n` +
    `  if (localVerify?.verdict === 'inconclusive') {\n` +
    `    persist()\n` +
    `    return { code: EXIT.OK, result: { status: 'LOCAL_CI_TIMEOUT_INCONCLUSIVE' } }\n` +
    `  }\n}`
  assert.deepEqual(unknownIn(deferred), ["x.mjs::runCiAutoHeal['inconclusive']"])
  assert.deepEqual(unknownIn(deferred.replace('EXIT.OK', 'EXIT.RED')), [])
  // ci-heal-local-verify.mts before the fix: an exit-0 node:test run was green with zero tests executed.
  const zeroTest =
    `export function verifyLocalFiles({ exec, files }) {\n` +
    `  for (const f of files) if (exec('npx', ['tsx', '--test', f]).code !== 0) return out('local_fail')\n` +
    `  return out('local_green')\n}`
  assert.deepEqual(unknownIn(zeroTest), ["x.mjs::verifyLocalFiles['--test']"])
  const counted =
    `function passedTestCount(s) { return Number(/pass (\\d+)/.exec(s)?.[1] ?? 0) }\n` +
    `function fileRunVerdict(r) { return r.code === 0 && passedTestCount(r.stdout) > 0 }\n` +
    zeroTest.replace(
      "exec('npx', ['tsx', '--test', f]).code !== 0",
      "!fileRunVerdict(exec('npx', ['--test', f]))",
    )
  assert.deepEqual(unknownIn(counted), [])
  // pool-scheduler.mjs buildRemoteJobScript before the fix: the EXIT trap deleted the job branch / out ref even
  // when `set -e` aborted the update-ref / bundle step before KEEP_TMP=1.
  const trap = (guard: boolean) =>
    `export function buildRemoteJobScript() {\n  return [\n` +
    `    'set -eu',\n    'cleanup() {',\n` +
    (guard ? `    '  if [ "$KEEP_OUT" != "1" ]; then',\n` : '') +
    `    \`  git -C "$REMOTE_REPO" branch -D \${shellQuote(jobBranch)} || true\`,\n` +
    `    \`  git -C "$REMOTE_REPO" update-ref -d \${shellQuote(outRef)} || true\`,\n` +
    (guard ? `    '  fi',\n` : '') +
    `    '}',\n    'trap cleanup EXIT',\n  ].join('\\n')\n}`
  assert.deepEqual(unknownIn(trap(false)), ["x.mjs::buildRemoteJobScript['trap']"])
  assert.deepEqual(unknownIn(trap(true)), [])
})

// --- Bare ok results (bh-proof d3b9c4fcf): gate / review / push results speak MergeOutcome --------------------------
// Merge-infra modules (merge-batch.mjs, lib/merge-batch-*, lib/merge-train-*): a gate-, review- or push-named function
// returning an object literal with an `ok` field is a bare boolean verdict that cannot say "infra fault". New sites
// return MergeOutcome / a kinded union (scripts/lib/merge-infra-verdict.mts); the listed wire producers are parsed
// at their one reader (gateResultOutcome / reviewOutcome). A stale entry fails (prune on migration).
const BARE_OK_REVIEWED: Readonly<Record<string, string>> = {
  'scripts/lib/merge-batch-default-gate.mts::placedGate':
    'the `deps.gate` wire ({ ok, unavailable, fault }); merge-batch reads it only through gateResultOutcome',
  'scripts/lib/merge-train-kernel-review.mts::parseReview':
    "parses the checker's own JSON ({ ok, violations }); trainKernelReview maps it to pass | violation | infra_fault",
  'scripts/lib/merge-train-queue.mjs::verifyPremergeReview':
    'premerge-note binding check, not a review verdict: any fault (no note, mismatch) runs the post-merge review',
}

const MERGE_INFRA_FILE = /^scripts\/(merge-batch\.mjs|lib\/merge-(batch|train)-[\w-]+\.m?[jt]s)$/
const RESULT_NAME = /gate|review|push/i

function fnName(n: ts.Node): string {
  if ((ts.isFunctionDeclaration(n) || ts.isMethodDeclaration(n)) && n.name) return n.name.getText()
  const p = n.parent
  if (p && (ts.isVariableDeclaration(p) || ts.isPropertyAssignment(p)) && ts.isIdentifier(p.name))
    return p.name.text
  return ''
}
const isFn = (n: ts.Node): n is ts.FunctionLikeDeclaration =>
  ts.isFunctionDeclaration(n) ||
  ts.isMethodDeclaration(n) ||
  ts.isArrowFunction(n) ||
  ts.isFunctionExpression(n)

/** Does `e` (a returned expression) build an object literal carrying an `ok` field and no `kind` discriminant? */
function bareOk(e: ts.Expression): boolean {
  while (ts.isParenthesizedExpression(e) || ts.isAwaitExpression(e) || ts.isAsExpression(e))
    e = e.expression
  if (ts.isConditionalExpression(e)) return bareOk(e.whenTrue) || bareOk(e.whenFalse)
  if (!ts.isObjectLiteralExpression(e)) return false
  const keys = e.properties
    .filter(p => ts.isPropertyAssignment(p) || ts.isShorthandPropertyAssignment(p))
    .map(p => p.name?.getText())
  return keys.includes('ok') && !keys.includes('kind')
}

/** `file::fn` of every gate / review / push-named function in `src` returning a bare `{ ok }` result. */
export function scanBareOk(src: string, file = 'x.mjs'): string[] {
  const sf = ts.createSourceFile(file, src, ts.ScriptTarget.Latest, true)
  const out = new Set<string>()
  const visit = (n: ts.Node, owner: string): void => {
    if (isFn(n)) {
      const name = fnName(n)
      owner = RESULT_NAME.test(name) ? name : ''
      if (owner && n.body && !ts.isBlock(n.body) && bareOk(n.body)) out.add(`${file}::${owner}`)
    } else if (owner && ts.isReturnStatement(n) && n.expression && bareOk(n.expression))
      out.add(`${file}::${owner}`)
    ts.forEachChild(n, c => visit(c, owner))
  }
  visit(sf, '')
  return [...out]
}

test('merge infra: no gate / review / push result site returns a bare { ok } boolean (or it is listed)', () => {
  const found = scriptFiles(ROOT)
    .filter(f => MERGE_INFRA_FILE.test(f))
    .flatMap(f => scanBareOk(readFileSync(resolve(ROOT, f), 'utf8'), f))
  const fresh = found.filter(k => !(k in BARE_OK_REVIEWED))
  assert.deepEqual(
    fresh,
    [],
    'return MergeOutcome (scripts/lib/merge-infra-verdict.mts: pass | violation | infra_fault) from gate / review / ' +
      'push result sites: a bare ok boolean cannot carry an infra fault, which then spends a retry or blames a ticket',
  )
  assert.deepEqual(
    Object.keys(BARE_OK_REVIEWED).filter(k => !found.includes(k)),
    [],
    'prune stale BARE_OK_REVIEWED',
  )
})

test('merge-batch.mjs: every infra fault row goes through fault() (one MERGE_INFRA_FAULT line, attempt-free)', () => {
  const src = readFileSync(resolve(ROOT, 'scripts/merge-batch.mjs'), 'utf8')
  const sf = ts.createSourceFile('merge-batch.mjs', src, ts.ScriptTarget.Latest, true)
  const bad: string[] = []
  const visit = (n: ts.Node, inFault: boolean): void => {
    if (ts.isVariableDeclaration(n) && n.name.getText() === 'fault') inFault = true
    const setsRow = ts.isCallExpression(n) && ['set', 'setVerdict'].includes(n.expression.getText())
    if (
      !inFault &&
      setsRow &&
      n.arguments.some(a => ts.isStringLiteral(a) && a.text === 'GATE_UNAVAILABLE')
    )
      bad.push(n.getText())
    if (ts.isPropertyAccessExpression(n) && ['unavailable', 'ok'].includes(n.name.text)) {
      const of = n.expression.getText()
      if (['g', 'kr', 'review', 'out', 'pushed'].includes(of)) bad.push(`${of}.${n.name.text}`)
      if (n.name.text === 'unavailable') bad.push(`${of}.unavailable`)
    }
    ts.forEachChild(n, c => visit(c, inFault))
  }
  visit(sf, false)
  assert.deepEqual(
    bad,
    [],
    'settle infra faults with fault() and read gate / review / push results through gateResultOutcome / ' +
      'reviewOutcome / LandOutcome kinds, never a bare `.ok` / `.unavailable` or a GATE_UNAVAILABLE set()',
  )
})

test('detector: a bare { ok } gate / review / push result is flagged, a kinded outcome is not', () => {
  assert.deepEqual(
    scanBareOk('export function runGate(r) { return r ? { ok: true } : { ok: false, rc: 1 } }'),
    ['x.mjs::runGate'],
  )
  assert.deepEqual(scanBareOk('const pushLanding = (r) => ({ ok: r === 0 })'), [
    'x.mjs::pushLanding',
  ])
  assert.deepEqual(
    scanBareOk("const o = { review(r) { if (r) return { ok } ; return { kind: 'pass' } } }"),
    ['x.mjs::review'],
  )
  assert.deepEqual(
    scanBareOk(
      "export function runGate(r) { return r ? { kind: 'pass' } : { kind: 'violation', note: '' } }",
    ),
    [],
  )
  assert.deepEqual(scanBareOk('function parse(r) { return { ok: true } }'), [])
  assert.deepEqual(
    scanBareOk("function trainKernelReview() { return { kind: 'pass', ok: true, note: '' } }"),
    [],
  )
})

// --- Shell merge tooling + one no-verdict detail helper (QA 12c462955) ---------------------------------------------
// merge-stream.sh / lib/merge-*.sh: a failure label is produced only through rc_verdict (lib/merge-rc-verdict.sh ->
// gateVerdict), so exit 75 / 137 / a missing rc is GATE_UNAVAILABLE, never GATE_FAILED / KERNEL_REVIEW_FAILED / an
// eject. REVIEWED: genuine pass/fail tools with their own verdict class. PENDING: follow-up streams. Stale entries fail.
const SHELL_REVIEWED: Readonly<Record<string, string>> = {}
const SHELL_PENDING: Readonly<Record<string, string>> = {
  'scripts/lib/merge-early-layer1.sh::early_layer1_collect':
    'a locally killed / timed-out Layer-1 run (137, 124) is GATE_FAILED; only the pool rc is GATE_UNAVAILABLE. Also ' +
    'sourced standalone by merge-batch-landing.mts early-layer1-pool, which must source merge-rc-verdict.sh first',
}

test('merge shell tooling: every failure label is routed through rc_verdict (or is listed), with its exact line', () => {
  const sites = scanShellTree(ROOT)
  const fresh = sites
    .filter(s => !(s.key in SHELL_REVIEWED) && !(s.key in SHELL_PENDING))
    .map(s => `${s.key.split('::')[0]}:${s.line} ${s.label} (in ${s.key.split('::')[1]})`)
  assert.deepEqual(
    fresh,
    [],
    'route the exit through rc_verdict (scripts/lib/merge-rc-verdict.sh): fail_check / ' +
      'train_check_failed, or list a genuine pass/fail tool in SHELL_REVIEWED with a reason',
  )
  const keys = new Set(sites.map(s => s.key))
  const stale = [...Object.keys(SHELL_REVIEWED), ...Object.keys(SHELL_PENDING)].filter(
    k => !keys.has(k),
  )
  assert.deepEqual(stale, [], 'stale SHELL_REVIEWED / SHELL_PENDING entries: prune them')
  assert.ok(mergeShellFiles(ROOT).includes('scripts/merge-stream.sh'))
})

test('detector (shell): a raw rc != 0 -> failure label is flagged at its line; the routed helpers are not', () => {
  const raw =
    'run_gate "$BASE_SHA" || gate_rc=$?\n' +
    'if (( gate_rc != 0 )); then\n' +
    '  emit_result "GATE_FAILED" "false" "merged-tree gate exited ${gate_rc}"\n' +
    '  exit "$gate_rc"\nfi\n' +
    'verify_tip() {\n  if ! run_kernel_review "$d" "$b"; then\n' +
    '    echo "TRAIN_GATE FAIL [${label}]" >&2\n    return 1\n  fi\n}\n'
  assert.deepEqual(scanShellSource(raw, 'f.sh'), [
    { key: 'f.sh::<top>', line: 3, label: 'GATE_FAILED' },
    { key: 'f.sh::verify_tip', line: 8, label: 'TRAIN_GATE FAIL' },
  ])
  const helper = readFileSync(join(ROOT, 'scripts/lib/merge-rc-verdict.sh'), 'utf8')
  const routed =
    'if (( gate_rc != 0 )); then\n  fail_check "$gate_rc" "GATE_FAILED" "merged-tree gate"\nfi\n' +
    'verify_tip() {\n  run_gate || rc=$?\n' +
    '  if (( rc != 0 )); then train_check_failed "$rc" "$l" "merged-tree gate"; return 1; fi\n}\n'
  assert.deepEqual(scanShellSource(routed, 'f.sh', routedFunctions(helper)), [])
  assert.deepEqual(routedFunctions(helper).sort(), ['fail_check', 'train_check_failed'])
})

// --- worker-gate.sh phase exits (QA 12c462955, aa7824a8a) ------------------------------------------------------------
// worker-gate.sh / lib/gate-*.sh blame the branch (`fail=1`, `phase_record FAIL`) only inside a function that reaches
// the shared rc classifier (phase_status / merge-gate-phases.mts static-rc -> gateVerdict), so a killed, timed-out or
// rc-less phase is INFRA (gate exit 75), never FAIL. REVIEWED: blame that reads no child exit. PENDING: follow-ups.
const GATE_REVIEWED: Readonly<Record<string, string>> = {
  'scripts/worker-gate.sh::preflight_selection_failed':
    '--preflight only (never a merge gate): the affected-suite selector named its own `error` mode; no child exit read',
}
const GATE_PENDING: Readonly<Record<string, string>> = {
  'scripts/worker-gate.sh::run':
    'targeted slice (bench-slice.sh, opt-in --app): a raw non-zero exit (75 / 137 included) is FAIL',
  'scripts/worker-gate.sh::<top>@full release gate':
    'reverify-v5.sh --full (opt-in --full release gate): a raw non-zero exit (75 / 137 included) is FAIL',
}

test('worker-gate: every phase blame site is routed through the rc classifier (or is listed), with its exact line', () => {
  const sites = scanGateTree(ROOT)
  const fresh = sites
    .filter(s => !(s.key in GATE_REVIEWED) && !(s.key in GATE_PENDING))
    .map(s => `${s.key.split('::')[0]}:${s.line} ${s.label} (in ${s.key.split('::')[1]})`)
  assert.deepEqual(
    fresh,
    [],
    'classify the phase exit through phase_verdict / phase_status (scripts/worker-gate.sh -> merge-gate-phases.mts ' +
      'static-rc), or list a blame that reads no child exit in GATE_REVIEWED with a reason',
  )
  const keys = new Set(sites.map(s => s.key))
  const stale = [...Object.keys(GATE_REVIEWED), ...Object.keys(GATE_PENDING)].filter(
    k => !keys.has(k),
  )
  assert.deepEqual(stale, [], 'stale GATE_REVIEWED / GATE_PENDING entries: prune them')
  assert.ok(gateShellFiles(ROOT).includes('scripts/worker-gate.sh'))
  const routed = gateRoutedFunctions(
    gateShellFiles(ROOT).map(f => readFileSync(join(ROOT, f), 'utf8')),
  )
  for (const fn of ['phase_verdict', 'static_checks_report', 'strict_scope_report'])
    assert.ok(routed.includes(fn), `${fn} must reach the rc classifier`)
})

test('detector (gate): a raw phase rc != 0 -> fail=1 is flagged at its line; a classified phase is not', () => {
  const raw =
    'step "typecheck"\nif (( tsc_rc != 0 )); then\n  fail=1\n  phase_record FAIL "typecheck" "$log"\nfi\n' +
    'report() {\n  (( $(rc_num "$rc") != 0 )) && fail=1\n}\n'
  assert.deepEqual(scanGateSource(raw, 'g.sh', []), [
    { key: 'g.sh::<top>@typecheck', line: 3, label: 'fail=1' },
    { key: 'g.sh::<top>@typecheck', line: 4, label: 'phase_record FAIL' },
    { key: 'g.sh::report', line: 7, label: 'fail=1' },
  ])
  const helper =
    'phase_status() { node scripts/lib/merge-gate-phases.mts static-rc "$1"; }\n' +
    'phase_verdict() {\n  [[ "$(phase_status "$5")" == PASS ]] || fail=1\n}\n' +
    'lane_report() {\n  phase_verdict "$@" || true\n  fail=1\n}\n'
  const routed =
    'step "typecheck"\nphase_verdict typecheck "$log" "$t" typecheck "${CHK_RC[tsc]:-ABORTED}" || echo ok\n'
  const fns = gateRoutedFunctions([helper, routed])
  assert.deepEqual(fns, ['lane_report', 'phase_status', 'phase_verdict'])
  assert.deepEqual(scanGateSource(helper + routed, 'g.sh', fns), [])
})

test('dispatch: no-verdict merge records settle in ONE helper (mergeFailureDetail), no per-site bypass', () => {
  const files = [
    'scripts/kovo-dispatch.mjs',
    ...readdirSync(join(ROOT, 'scripts/lib'))
      .filter(f => /^kovo-dispatch-.*\.mjs$/.test(f))
      .map(f => `scripts/lib/${f}`),
  ]
  const hits = files.flatMap(f =>
    readFileSync(join(ROOT, f), 'utf8')
      .split('\n')
      .flatMap((l, i) => (/isNoVerdictRecord|'merge-unsettled'/.test(l) ? [`${f}:${i + 1}`] : [])),
  )
  const owner = 'scripts/lib/kovo-dispatch-results.mjs'
  assert.deepEqual(
    hits.filter(h => !h.startsWith(`${owner}:`)),
    [],
    'a dispatcher site reading no-verdict merge records itself (call mergeFailureDetail instead)',
  )
  assert.ok(hits.length > 0, `${owner} owns the no-verdict -> merge-unsettled mapping`)
})
