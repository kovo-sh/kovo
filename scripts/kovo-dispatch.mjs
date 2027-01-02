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
 * This file is the CLI (dispatch, worker-exec, job-done) and the import surface; the body lives in typed siblings
 * scripts/lib/kovo-dispatch-*.mts: usage, job-fields, args, repo-context, job-plan, plan, worker-exec, job-done,
 * execute, retry, target-landing (shapes: types). None of them imports this file.
 *
 * Zero dependencies. Pure helpers are exported for hermetic tests; the CLI runs only when executed.
 * Exit: 0 all clean; 42 when the only failures are exit-42 handoffs; 2 usage; else first failure.
 */
import { readFileSync, realpathSync } from 'node:fs'
import { resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { createLogSink, resolveWorkerLogPath } from './dispatch-worker.mjs'
import { installCompactDispatchOutput, startsNoRun } from './lib/kovo-dispatch-compact-output.mts'
import { holdDispatchCode, takeRestartHandoff } from './lib/kovo-dispatch-code-restart.mts'
import { cyberEnvPresent } from './dispatch-worker.mjs'
import { formatCriticalPathSummary } from './lib/dag-parallelism-lint.mts'
import { formatDagParallelismHint, headImportGraph, lintDagParallelism } from './lib/dag-parallelism-lint.mts'
import { runDagDispatch } from './lib/kovo-dispatch-dag.mjs'
import { serializedNodeTargets } from './lib/kovo-dispatch-dag-targets.mts'
import { dagPlanEdges } from './lib/kovo-dispatch-dag.mjs'
import { APPEND_FLAG, APPEND_WINDOW_SEC, dagRunsDir, openDagRun, runDagAppend } from './lib/kovo-dispatch-dag-inbox.mts'
import { nodeExclusiveWaiter } from './lib/kovo-dispatch-exclusive-gate.mts'
import { awaitDispatchQueue, nodeQueueWaiter, resumeDispatchQueue } from './lib/kovo-dispatch-lease-queue.mts'
import { probeRepairClaim } from './lib/kovo-dispatch-repair-claim.mts'
import { createWorkerSessionTracker, failFastDispatchQueue, failFastQueueWaiter } from './lib/kovo-dispatch-resume.mts'
import { createDropReport } from './lib/kovo-dispatch-producer-restart.mts'
import { remoteSessionPorts } from './lib/kovo-dispatch-worker-session.mts'
import { QUEUE_POLL_MS, QUEUE_WAIT_TIMEOUT_EXIT_CODE } from './lib/kovo-dispatch-lease-queue.mts'
import { QUEUE_WAIT_TIMEOUT_REASON, ledgerNodeWaitFailures, recordDispatchParkFailure } from './lib/kovo-dispatch-queue-timeout-ledger.mts'
import { readActiveDrum } from './lib/merge-train-drum.mts'
import { withMergeTrainPressure } from './lib/kovo-dispatch-pressure.mts'
import { runMergeStreamOffLoop } from './lib/kovo-dispatch-dag.mjs'
import { MERGE_LOCK_TIMEOUT_MS, MERGE_LOCK_POLL_MS } from './lib/kovo-dispatch-results.mjs'
import { createDagMergeTrain } from './lib/merge-train-dag-train.mts'
import { ABORT_EXIT_CODE, KovoDispatchUsageError } from './lib/kovo-dispatch-results.mjs'
import { defaultGit, formatSummary } from './lib/kovo-dispatch-results.mjs'
import { resolveBeforeDispatch } from './lib/kovo-dispatch-dag-early-resolve.mts'
import { earlyStartPlan } from './lib/kovo-dispatch-dag-early-rule.mts'
import { checkpointDirtyResumes } from './lib/kovo-dispatch-timeout-rescue.mjs'
import { formatTargetBranchPlan } from './lib/kovo-dispatch-helpers.mjs'
import { dagLeaseOf } from './lib/raw-facts-brief-gate.mts'
import { formatBriefLintFailure, lintDispatchJobs } from './check-worker-brief.mjs'
import { runDispatchValidate } from './lib/kovo-dispatch-validate.mts'
import { createDispatchSignoffs, recordAuditDeliveries } from './lib/kovo-dispatch-signoff.mts'
import { PoolConfigError, loadPoolConfig } from './pool-scheduler.mjs'
import { isLocalNodeDisabled } from './lib/post-job-remote-offload.mts'
import { LOCAL_POOL_DISABLED, localEmergencyLine, localOnlyJobs, localPoolDisabledMessage } from './lib/dispatch-local-lock.mts'
import { readLocalPoolLock } from './lib/dispatch-local-lock.mts'
import { installHangupAsTerm } from './lib/dispatch-teardown.mts'
import { isGeminiAgentDocsAuthor } from './lib/dispatch-agy.mts'
import { isAgyModel, isLocalCliModel } from './lib/dispatch-agy.mts'
import { refreshStaleAgyNodesForDispatch } from './lib/agy-node-registry-auto-refresh.mts'
import { scheduleHousekeeping } from './lib/housekeeping-throttle.mts'
import { WORKTREE_CHECKPOINT_EXCLUDES } from './lib/dispatch-codex.mjs'
import { createInflightLedger, createPoolProbeCache } from './run-batch.mjs'
import { POOL_UNAVAILABLE_EXIT_CODE } from './run-batch.mjs'
import { recordDispatchRejection, streamsFromArgv } from './lib/dispatch-rejections.mts'
import { createAutoEscalation } from './lib/kovo-dispatch-escalation.mts'
import { PROACTIVE_CYBER_OPT_IN_REQUIRED } from './lib/dispatch-proactive-cyber.mts'
import { proactiveCyberRefusal } from './lib/dispatch-proactive-cyber.mts'
import { externalRepoContext, externalRepoLine, resolveDispatchRepo } from './lib/kovo-dispatch-repo.mts'
import { relayDispatchToHost, shouldRelayDispatchToHost } from './lib/dispatch-from-node.mts'
import { createEarlyTargetSync } from './lib/kovo-dispatch-target-early-sync.mts'
import {
  BRANCH_PREFIX,
  POOL_CHOICES,
  SELF,
  USAGE,
  USAGE_EXIT_CODE,
} from './lib/kovo-dispatch-usage.mts'
import { normalizeJob } from './lib/kovo-dispatch-job-fields.mts'
import { parseDispatchArgs } from './lib/kovo-dispatch-args.mts'
import { resolveRepoContext, targetContext } from './lib/kovo-dispatch-repo-context.mts'
import { dispatchRunModels, mayRunOnClaude } from './lib/kovo-dispatch-job-plan.mts'
import { buildDispatchPlan, jobNodes } from './lib/kovo-dispatch-plan.mts'
import { runWorkerExec } from './lib/kovo-dispatch-worker-exec.mts'
import { runJobDoneWithResume } from './lib/kovo-dispatch-job-done.mts'
import { logDispatchStart, poolRegistry, unplacedRow } from './lib/kovo-dispatch-execute.mts'
import { executeDispatch, handoffPathFor } from './lib/kovo-dispatch-retry.mts'
import { HANDOFF_OVERRIDE_DETAIL } from './lib/gate-override.mts'
import { ensureTarget, promoteRunToMain, promoteTargetToMain } from './lib/kovo-dispatch-target-landing.mts'

export { withMergeLock } from './lib/kovo-dispatch-results.mjs'
export { KovoDispatchUsageError, RESCUE_MARKER, RESULT_MARKER, extractFinalResult, finalExitCode } from './lib/kovo-dispatch-results.mjs'
export { parseJobLog, resolveJobExit, runJobDone } from './lib/kovo-dispatch-results.mjs'
export {
  BRANCH_PREFIX,
  DEFAULT_MODE,
  DEFAULT_MODEL,
  DISPATCH_JOB_KINDS,
  DISPATCH_MODES,
  HOOK_DRAIN_MS,
  JOB_KIND,
  MAX_PROMPT_BYTES,
  MODEL_MAP,
  POOL_CHOICES,
  READ_ONLY_MODES,
  RESEARCH_HANDOFF_MARKER,
  SELF,
  SELF_REL,
  USAGE,
  USAGE_EXIT_CODE,
} from './lib/kovo-dispatch-usage.mts'
export { normalizeJob, resolveModel } from './lib/kovo-dispatch-job-fields.mts'
export { parseDispatchArgs } from './lib/kovo-dispatch-args.mts'
export {
  detachResumeWorktree,
  parseWorktreeList,
  reattachResumeWorktree,
  resolveRepoContext,
  targetContext,
  worktreeIsDirty,
} from './lib/kovo-dispatch-repo-context.mts'
export {
  buildJobCommand,
  buildJobPlan,
  buildWorkerArgv,
  localPinReason,
} from './lib/kovo-dispatch-job-plan.mts'
export { buildDispatchPlan, buildRunBatchOptions } from './lib/kovo-dispatch-plan.mts'
export {
  createModelSpawn,
  rewriteClaudeModelArgs,
  runWorkerExec,
  runWorkerExecOxfmt,
} from './lib/kovo-dispatch-worker-exec.mts'
export {
  preGateOxfmtWithScratch,
  prepareResume,
  runJobDoneWithResume,
  syncResumeWorktree,
} from './lib/kovo-dispatch-job-done.mts'
export { applyQuotaGate, handoffPathFor } from './lib/kovo-dispatch-retry.mts'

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
    const isClaudeJob = (job) => mayRunOnClaude(job, opts, env)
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
    const edges = dag ? { dag: dagPlanEdges(dag), dagParallelismHints, earlyStart: earlyStartPlan(dag, opts, plan.repoRoot) } : {}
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
    // Per node: a handoff_override node returns before its own promotion, so its unlanded list is always empty here.
    const promote = (o, code, abort) => promoteTargetToMain(o, code, { repoRoot, env, deps, say, unlanded: [], abort })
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
  // One run, one version of the code: at admission, with nothing started yet, a changed checkout restarts this process.
  const passed = deps.resumed?.passed ?? null // the waits a previous image of this process has behind it
  const restartIfChanged = async (at) =>
    (await deps.heldCode?.restartIfChanged({ passed: at, output: deps.compactOutput?.carry() ?? null })) ?? 'go'
  const admittedRun = async (p, o, d) => {
    if ((await restartIfChanged('admission')) === 'go') return escalating(p, o, d)
    const rows = p.jobs.map((j) => ({ ...unplacedRow(j), exit: ABORT_EXIT_CODE, detail: 'aborted' }))
    return { exitCode: ABORT_EXIT_CODE, rows }
  }
  const pressure = { env, say, abortExitCode: ABORT_EXIT_CODE, replan: (o) => planFor(o) }
  // A DAG node is admitted while siblings may run: it never restarts, its later imports come from the held code.
  const executeRecorded = passed === 'admission' ? admittedRun : withMergeTrainPressure(opts.dag ? escalating : admittedRun, pressure)
  const queueCtx = { repoDir, stateDir: dagRunsDir(env), say }
  // AFTER_BRANCH_PRODUCER_FAILED: one watch re-judges the producers for the whole park (dispatch-wide and per node)
  const drops = createDropReport()
  const producers = { env, repoDir, stateDir: queueCtx.stateDir, say, pollMs: opts.queuePollMs ?? QUEUE_POLL_MS,
    now: () => performance.now(), onDropped: drops.add }
  const sayDropped = () => { const line = drops.line(opts); if (line !== null) say(line) } // the dispatcher's last line
  const park = (signal) => awaitDispatchQueue(opts, queueCtx, signal) // --after-branch / --wait-leases ($0 park)
  const failedExit = QUEUE_WAIT_TIMEOUT_EXIT_CODE
  if (passed) resumeDispatchQueue(queueCtx.stateDir)
  const queued = opts.dryRun || passed ? 0 : await failFastDispatchQueue(opts.afterBranches ?? [], { ...producers, failedExit }, park)
  // QUEUE_WAIT_TIMEOUT: a failed park / node wait never spawns a worker; its ledger row surfaces in --status silent_failures
  const recordQueueWait = (jobs, message) => rejected(QUEUE_WAIT_TIMEOUT_REASON, { jobs, message })
  if (queued === QUEUE_WAIT_TIMEOUT_EXIT_CODE) recordDispatchParkFailure(opts.jobs, opts.afterBranches ?? [], queued, recordQueueWait)
  if (queued !== 0) return (sayDropped(), queued)
  if (opts.dag && !opts.dryRun && (await restartIfChanged('queue')) === 'aborted') return ABORT_EXIT_CODE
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
    host.checkoutRoot = () => (deps.git ?? defaultGit)(repoDir, ['rev-parse', '--show-toplevel']).stdout || repoDir
    host.queueWait = failFastQueueWaiter(nodeQueueWaiter(opts, queueCtx), producers) // per-node "afterBranches"
    host.exclusiveWait = nodeExclusiveWaiter(opts, queueCtx) // per-node "exclusive" claim (until nothing of it can land)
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
    live.kernelFlags = { allowKernel: opts.allowKernel, kernelReview: opts.kernelReview }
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
    let unlanded = null // set by every settled run; an unreported list throws in promoteRunToMain, never promotes
    host.onUnlanded = (ids) => { unlanded = ids }
    try {
      exitCode = await runDagDispatch(opts, host)
    } finally {
      sessions.close() // terminal: every ledgered stream's transcript (+ a landed job's clean worktree) is removed
    }
    const dagCode = await promoteRunToMain(opts, exitCode, { repoRoot, env, deps, say, unlanded })
    signoffs.settle({ repoRoot }) // SIGNOFF_DUE once every implement branch of a milestone is on the mainline
    sayDropped()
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
  const unlanded = rows.filter((r) => r.detail === HANDOFF_OVERRIDE_DETAIL).map((r) => r.stream)
  const code = await promoteRunToMain(opts, exitCode, { repoRoot: plan.repoRoot, env, deps, say, unlanded })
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
  return (o, planDeps) => {
    const base = resolveRepoContext(cwd, { env, git: deps.git })
    const ctx = external ? externalRepoContext(base, { env }) : base
    const say = (l) => (deps.stderr ?? process.stderr).write(`${l}\n`)
    const claim = (stream) => probeRepairClaim(stream, { env })
    const git = deps.git ?? defaultGit
    const isDocsAuthor = isGeminiAgentDocsAuthor
    checkpointDirtyResumes(o, ctx, { branchPrefix: BRANCH_PREFIX, git, excludes: WORKTREE_CHECKPOINT_EXCLUDES, claim, isDocsAuthor, say })
    const early = { branchPrefix: BRANCH_PREFIX, env, git, claim, say, UsageError: KovoDispatchUsageError }
    resolveBeforeDispatch(o, ctx.repoRoot, early) // a branch started on unlanded upstream code: only its own change stays
    const mainCtx = o.nodeStart?.context(ctx) ?? ctx // an early-started DAG node branches from its upstreams' checked heads
    const plan = buildDispatchPlan(o, o.targetBranch ? targetContext(ctx, o.targetBranch, deps.git ?? defaultGit) : mainCtx, planDeps)
    return assertLocalPlacementAllowed(plan, o, env, say)
  }
}

/** NO-DEVBOX-WORK a: a plan placing any job on a parked `local` fails closed (LOCAL_POOL_DISABLED, exit 2). */
function assertLocalPlacementAllowed(plan, o, env, say) {
  const pinned = localOnlyJobs(plan.jobs)
  if (o.pool !== 'local' && pinned.length === 0) return plan
  const what = o.pool === 'local' ? 'pool local (--pool local / KOVO_POOL_OFF=1)' : `local-only job(s) ${pinned.join(', ')}`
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
  const resumed = takeRestartHandoff(env)
  const heldCode = startsNoRun(argv) ? null : host.holdCode?.()
  const carried = resumed?.output ?? null
  const openLog = () => createLogSink(carried?.log ?? resolveWorkerLogPath({ worktree: SELF, branch: 'kovo-dispatch', env }))
  const compact = installCompactDispatchOutput(argv, { env, proc: host, openLog, carried })
  const deps = { ...host, recordRejection: recordDispatchRejection, compactOutput: compact, heldCode, resumed }
  try {
    return await runKovoDispatch(compact.argv, deps)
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
  // Only the real CLI process may replace its own image; an in-process `main` (tests) never holds code.
  main(process.argv.slice(2), { ...processHost(), holdCode: holdDispatchCode }).then((code) => { process.exitCode = code }, (err) => {
    process.stderr.write(`[kovo-dispatch] fatal: ${err?.stack ?? err}\n`)
    process.exitCode = 1
  })
}
