/**
 * kovo-dispatch dependency-DAG runner (`--dag <dag.json>`) + hot-resume merge repair (`--auto-repair <N>`).
 *
 * DAG: a JSON array of `--batch` jobs plus `id?` (default: stream), `dependsOn?: string[]`, `leaseWait?: string[]`
 * (alias `softDependsOn`, kovo-dispatch-dag-order.mts), `hold?` /
 * `autoMerge?` (per-job override of the auto-merge default; kovo-dispatch-auto-merge.mts) and `cmd?` (a local post-dependency shell command instead of a
 * worker). Validated up front (missing reference / cycle fail fast). `runDag()` launches every ready
 * node the moment its upstreams succeed (no wave barriers); a failure skips only its transitive
 * dependents (`skipped-upstream-failed`) while independent branches finish, unless the failed node's branch already
 * landed on the mainline (DAG_UPSTREAM_LANDED, kovo-dispatch-dag-landed.mts): its code is there, dependents run.
 * A plain job also starts once its unlanded upstreams passed their pre-enqueue check (kovo-dispatch-dag-early-start.mts).
 * `leaseWait` is a pure file-lease mutex: the node starts once every listed upstream TERMINATED (ok, failed or
 * skipped) and is never skipped for their failure.
 *
 * Prerequisites: a job may declare `requires` (file / export / member rules, dispatch-requires-preflight.mts), checked
 * against the node's resolved `baseSha` right before launch: a missing one fails the node (PREFLIGHT_MISSING_PREREQ).
 *
 * Leases: a job may declare `lease: string[]` (repo-relative file globs), a SOFT HINT (kovo-dispatch-optimistic-lease.mts):
 * concurrent overlapping leases launch at once (SOFT_LEASE_OVERLAP_HINT) unless a side sets `"exclusive": true`, which
 * chains the pair by a `leaseWait` edge and takes a per-node cross-process claim until nothing of the node can land.
 * After a green implement node, `auditNodeLease` fails the node (dependents skipped) only for a kernel-boundary or
 * train-owned generated file; other out-of-hint files log SOFT_LEASE_WIDENED. Files a landing gate of the run
 * admitted are judged by that verdict: an admitted, landed node never becomes a failed row.
 *
 * Red main: a node whose worker exited 0 but whose merge hit `blocked-red-main` waits (bounded by
 * `--red-lock-wait-sec`, `DAG_WAIT_RED_MAIN`) for `main-red.lock` to clear, then re-merges, instead of
 * failing and skipping every dependent. `cmd` nodes honor `--timeout-sec`; SIGINT/SIGTERM aborts the DAG
 * (running cmds killed, unstarted nodes `skipped-aborted`).
 *
 * Early failure: a failed node with dependents / after-branch waiters emits DAG_NODE_FAIL_EARLY the moment it fails and
 * gets ONE bounded salvage landing for a soft / transient bounce (dag-runner.mts), before unrelated siblings finish.
 *
 * Timeout auto-resume: an implement node that timed out (124) after keeping >= 1 worker commit gets ONE
 * verify-and-finish continuation pass (kovo-dispatch-timeout-rescue.mjs); opt out per node: `"autoResumeTimeout": false`.
 */

import { EventEmitter } from 'node:events'
import { existsSync, readFileSync } from 'node:fs'
import { effectiveNodeTarget, hasOwnNodeTarget } from './kovo-dispatch-dag-targets.mts'
import {
  ABORT_EXIT_CODE,
  KovoDispatchUsageError,
  MERGE_LOCK_POLL_MS,
  MERGE_LOCK_TIMEOUT_MS,
  classifyMergeResult,
  finalExitCode,
  formatSummary,
  mergeFailureDetail,
  parseJobLog,
} from './kovo-dispatch-results.mjs'
import { TIMEOUT_EXIT_CODE } from '../run-batch.mjs'
import { defaultSalvageGit } from './kovo-dispatch-velocity.mjs'
import { withNodeExclusiveGate } from './kovo-dispatch-exclusive-gate.mts'
import { QUEUE_WAIT_TIMEOUT_EXIT_CODE } from './kovo-dispatch-lease-queue.mts'
import { auditNodeLease, branchTouchedFiles } from './kovo-dispatch-dag-lease.mjs'
import { killCmdGroup, runDagCmd } from './kovo-dispatch-dag-cmd.mts'
import { retryStreamLandedOnMainline } from './kovo-dispatch-dag-landed.mts'
import {
  markMainlineLanding,
  nodeTargetRefusal,
  requeueTargetHeads,
} from './kovo-dispatch-dag-landing.mts'
import { onDagNodeFailed, settleNodeResult } from './dag-runner.mts'
import { HANDOFF_OVERRIDE_DETAIL } from './gate-override.mts'
import { spawnGitRun } from './landed-on-main.mts'
import { landWithLeaseGate, landingOverrun, widenedNodeTicket } from './kovo-dispatch-dag-lease.mjs'
import { branchKernelScope } from './kovo-dispatch-kernel-guard.mjs'
import { defaultGit } from './kovo-dispatch-kernel-overlap.mts'
import { branchFilesFrom } from './kovo-dispatch-unrelated-flake.mts'
import { preEnqueueWarmBuildInfo } from './pre-enqueue-check.mts'
import { sharedMainHealth } from './main-health-verdict.mts'
import { recheckDeferredBranch } from './kovo-dispatch-red-main-recheck.mts'
import { REPAIR_OWNED_DETAIL, awaitRepairOwnedLanding } from './kovo-dispatch-repair-claim.mts'
import { requiresRefusalResult, withRequiresPreflight } from './dispatch-requires-preflight.mts'
import {
  AUTO_RESUME_TIMEOUT_KEY,
  runWithTimeoutAutoResume,
} from './kovo-dispatch-timeout-rescue.mjs'
import { formatDagPlan } from './kovo-dispatch-dag-manifest.mts'
import { earlyStartRule, formatEarlyStartPlan } from './kovo-dispatch-dag-early-rule.mts'
import { createEarlyStarts } from './kovo-dispatch-dag-early-start.mts'
import {
  ABORTED,
  DEFAULT_RED_LOCK_WAIT_SEC,
  RED_MAIN_WAIT_DETAILS,
  defaultSleep,
  redLockPath,
  unlessAborted,
  waitRedMainThenRemerge,
} from './kovo-dispatch-dag-red-main.mts'
import {
  DAG_ABORTED,
  DAG_HANDOFF_OVERRIDE,
  DAG_SKIPPED,
  formatDagSummary,
  runDag,
} from './kovo-dispatch-dag-run.mts'
export {
  DAG_LEASE_LEDGER_FILES,
  orderConcurrentLeases,
  orderingAncestors,
  orderingEdges,
  auditLeaseFiles,
  auditNodeLease,
  branchTouchedFiles,
} from './kovo-dispatch-dag-lease.mjs'
export {
  dagPlanEdges,
  dagWaves,
  formatDagPlan,
  formatUpstreams,
  parseDagEntry,
  parseDagManifest,
  parseLease,
  validateDag,
} from './kovo-dispatch-dag-manifest.mts'
export {
  DAG_ABORTED,
  DAG_HANDOFF_OVERRIDE,
  DAG_SKIPPED,
  formatDagSummary,
  runDag,
} from './kovo-dispatch-dag-run.mts'
export {
  DEFAULT_RED_LOCK_WAIT_SEC,
  MAX_RED_LOCK_WAIT_SEC,
  RED_LOCK_POLL_MS,
  redLockPath,
  waitRedMainThenRemerge,
} from './kovo-dispatch-dag-red-main.mts'
export { rebaseStreamOntoMain, repairPoolFor, runAutoRepair } from './kovo-dispatch-auto-repair.mts'
export { runDagCmd } from './kovo-dispatch-dag-cmd.mts'
export { runMergeStreamOffLoop } from './kovo-dispatch-dag-landing.mts'
export { repairMergeFailedRow } from './kovo-dispatch-dag-repair.mts'

export const DEFAULT_AUTO_REPAIR = 2
export const MAX_AUTO_REPAIR = 10
export { REPAIR_BASE_REF, buildRepairPrompt } from './kovo-dispatch-repair-brief.mts'

/**
 * `--dag` CLI body. Host callbacks: `planFor(opts, { onRefused })` -> dispatch plan at the CURRENT HEAD (so downstream
 * jobs start from the merged upstream; `onRefused` gets a job whose branch cannot be planned, without it that throws), `executePlan(plan, opts, { signalTarget, overrun })`, `poolOk()`.
 * `checkoutRoot()` names the checkout a dry run (which makes no plan) reads the kernel manifest from.
 * `onPlan(plan)` optionally reports the validated plan before dispatch; `onUnlanded(ids)` the settled run's unlanded jobs.
 */
export async function runDagDispatch(opts, host) {
  const { planFor, executePlan, poolOk, env, stdout, stderr, cmdSpawn, remerge } = host
  const signalTarget = host.signalTarget ?? process
  if (opts.dryRun) {
    stdout.write(formatDagPlan(opts.dag, { autoMerge: opts.autoMerge, waveTitle: opts.waveTitle }))
    stdout.write(formatEarlyStartPlan(opts.dag, opts, host.checkoutRoot()))
    return 0
  }
  let plan
  const refusals = new Map() // stream -> why its job is not in the plan: that node fails, the others run
  const onRefused = (stream, refusal) => {
    refusals.set(stream, refusal)
    stderr.write(`[kovo-dispatch] error: ${refusal.message}\n`)
  }
  try {
    plan = planFor(opts, { onRefused }) // fail fast: repo + every prompt readable and within limits
  } catch (err) {
    if (!(err instanceof KovoDispatchUsageError)) throw err
    stderr.write(`[kovo-dispatch] error: ${err.message}\n`)
    return 2
  }
  if (opts.jobs.length && !poolOk()) return 2
  host.onPlan?.(plan)
  const live = host.openLiveRun?.(plan) ?? null // `--append` inbox; appended nodes join opts.dag (one summary)
  const overrun = landingOverrun(opts)
  const { repoRoot } = plan
  const external = plan.external === true // external repos always hold: no target-head requeue
  const say = l => stderr.write(`${l}\n`)
  const abort = { aborted: false, children: new Set() }
  const abortCtl = new AbortController() // wakes red-main waits / a pending re-merge the moment a signal lands
  // ONE SIGTERM/SIGINT pair on `signalTarget`; each concurrently running node's run-batch subscribes to this
  // run-scoped fan-out instead of `process` (>= 10 parallel nodes used to trip MaxListenersExceededWarning).
  const nodeSignals = new EventEmitter()
  nodeSignals.setMaxListeners(Math.max(EventEmitter.defaultMaxListeners, opts.dag.length))
  const onSignal = sig => {
    if (abort.aborted) return
    abort.aborted = true
    say(`[kovo-dispatch] DAG_ABORT signal=${sig}; no new nodes start`)
    for (const c of abort.children) killCmdGroup(c, 'SIGTERM')
    abortCtl.abort()
    nodeSignals.emit(sig)
  }
  const onSigterm = () => onSignal('SIGTERM')
  const onSigint = () => onSignal('SIGINT')
  signalTarget.on?.('SIGTERM', onSigterm)
  signalTarget.on?.('SIGINT', onSigint)
  const redWait = {
    lockFile: host.redLockFile ?? redLockPath(env),
    waitSec: opts.redLockWaitSec ?? DEFAULT_RED_LOCK_WAIT_SEC,
    exists: host.exists,
    sleep: host.sleep,
    now: host.now,
    pollMs: host.redLockPollMs,
    signal: abortCtl.signal,
    say,
  }
  const kernelScope = branchKernelScope
  const earlyStarts = createEarlyStarts({
    repoRoot,
    git: defaultGit,
    say,
    kernelScope,
    env,
    now: Date.now,
  })
  const runNode = async (node, start) => {
    const refusal = refusals.get(node.job?.stream)
    if (refusal) throw refusal // runDag ends the node failed with this message
    nodeSignals.setMaxListeners(Math.max(nodeSignals.getMaxListeners(), opts.dag.length))
    if (node.afterBranches?.length) {
      if (!host.queueWait) return { exit: 1, detail: 'queue-wait-unwired' } // fail closed: never skip the edge
      const q = await host.queueWait(node.afterBranches, { id: node.id, signal: abortCtl.signal })
      const exit = q.reason === 'aborted' ? ABORT_EXIT_CODE : QUEUE_WAIT_TIMEOUT_EXIT_CODE
      if (!q.ok) return { exit, detail: `queue-wait-${q.reason}` }
    }
    // Before the exclusive gate: a run that looks at our files from here on must find this node `active`.
    const shown = start.working()
    if (!shown.ok && node.lease?.length) return { exit: 1, detail: 'active-not-published' }
    // OPTIMISTIC-GIT-CONCURRENCY: an exclusive node holds its per-node claim through the retry of a failed landing.
    const gate = { wait: host.exclusiveWait, signal: abortCtl.signal, abortExit: ABORT_EXIT_CODE }
    const out = await withNodeExclusiveGate(node, gate, async () =>
      retryOnce(node, await runNodeBody(node, start)),
    )
    return 'refused' in out ? retryOnce(node, out.refused) : out
  }
  /** The result of a node after the early alert and the one salvage of a failed one. */
  const retryOnce = async (node, { early, ...r }) => {
    if (r.exit === 0 || r.exit === ABORT_EXIT_CODE || abort.aborted) return r
    // RECALL-GT-TURBO C: alert + one bounded salvage the moment a node with waiters fails (dag-runner.mts).
    const f = {
      branch: null,
      baseSha: null,
      landedOnMainline: false,
      verdict: null,
      land: null,
      resumeJobDone: null,
      ...early,
    }
    const failure = {
      ...f,
      exit: r.exit,
      detail: r.detail ?? null,
      landedOnMainline: r.landedOnMainline === true,
    }
    const deps = {
      nodes: opts.dag,
      runId: () => live?.runId ?? null,
      git: spawnGitRun(repoRoot),
      env,
      say,
    }
    const out = await onDagNodeFailed(node.id, failure, deps)
    return settleNodeResult(r, out)
  }
  const runNodeBody = async (node, start) => {
    if (node.kind === 'cmd') {
      const timeoutSec = opts.timeoutSec
      return runDagCmd(node, { repoRoot, env, stderr, spawnImpl: cmdSpawn, timeoutSec, abort })
    }
    if (abort.aborted) return { exit: ABORT_EXIT_CODE, detail: 'aborted' }
    const autoMerge = node.autoMerge ?? opts.autoMerge
    const own = hasOwnNodeTarget(node) // unset node keys keep the CLI-level opts byte-identical
    const targetRefusal = own ? nodeTargetRefusal(opts, node) : null
    if (targetRefusal) {
      say(
        `[kovo-dispatch] DAG_NODE_TARGET_REFUSED id=${node.id} reason=${JSON.stringify(targetRefusal)}`,
      )
      return { exit: 1, detail: 'node-target-invalid' }
    }
    const opened = await earlyStarts.open(node.id, node.job.stream, start)
    if (opened.kind === 'stop') return opened.result
    const { nodeStart } = opened
    const nodeOpts = {
      ...opts,
      nodeStart, // kovo-dispatch-dag-early-start.mts: the node's base, deferred job-done and enqueue seam
      jobs: [node.job],
      autoMerge,
      ...(own ? effectiveNodeTarget(opts, node) : {}),
    }
    const ownTarget = own && nodeOpts.targetBranch !== null
    if (ownTarget) {
      // fail closed: a node-owned target is never planned against an unsynced / missing integration branch
      if (!host.nodeTarget) return { exit: 1, detail: 'node-target-unwired' }
      const target = await host.nodeTarget.ensure(nodeOpts)
      if (!target.ok) {
        const { stream, mode, model } = node.job
        stdout.write(formatSummary([{ stream, mode, model, exit: 1, detail: target.detail }], 1))
        return { exit: 1, detail: target.detail }
      }
    }
    const logOf = r =>
      `${r.log && existsSync(r.log) ? readFileSync(r.log, 'utf8') : ''}\n${r.tail ?? ''}`
    // `requires` preflight against each launch's exact plan baseSha: a missing prerequisite never spawns a worker.
    const launch = async (p, o) => {
      abortCtl.signal.throwIfAborted() // nodeSignals fires once: a later subscriber would never hear the abort
      return executePlan(p, o, { signalTarget: nodeSignals, stopSignal: abortCtl.signal, overrun })
    }
    const run = await runWithTimeoutAutoResume(nodeOpts, {
      planFor,
      execute: withRequiresPreflight(node, launch, say, abortCtl.signal),
      git: defaultSalvageGit,
      isTimeout: r => r.exit === TIMEOUT_EXIT_CODE,
      rescueOf: r => parseJobLog(logOf(r)).rescue,
      enabled: node[AUTO_RESUME_TIMEOUT_KEY] !== false,
      isAborted: () => abort.aborted,
      say,
      env,
    }).catch(err => {
      if (abort.aborted && err?.name === 'AbortError')
        // before a launch, or while it waited for a node to check `requires` on
        return { refused: { exit: ABORT_EXIT_CODE, detail: 'aborted' } }
      const refused = requiresRefusalResult(err) // the node fails at $0; any other error propagates
      if (!refused) throw err
      return { refused }
    })
    if (run.refused) return run.refused
    const plan = nodeStart.settledPlan(run.plan)
    let { exitCode, rows } = run
    if (RED_MAIN_WAIT_DETAILS.has(rows[0]?.detail) && remerge) {
      const gate = { say, env, touchedFiles: host.leaseTouchedFiles, overrun }
      const planJob = plan.jobs?.[0]
      const preEnqueueOpts = {
        postJobPool: opts.postJobPool ?? null,
        noPreEnqueueCheck: opts.noPreEnqueueCheck === true,
      }
      // The node's own ticket facts: a node whose pre-enqueue check failed has no ticket the train could re-read.
      const warmBuildInfo = preEnqueueWarmBuildInfo(
        { localWorktree: planJob?.local?.worktree ?? null },
        repoRoot,
      )
      // One main-health probe per main sha across every waiting node (main-health-verdict.mts single-flight).
      const probeMain = () => sharedMainHealth({ repoRoot, env, warmBuildInfo, say, abort })
      const recheckDeps = { repoRoot, env, say, job: planJob, ...preEnqueueOpts, probeMain, abort }
      const recheck = host.recheckDeferred ?? (r => recheckDeferredBranch(r, recheckDeps))
      const wait = widened => {
        const node = widenedNodeTicket(planJob, widened)
        return { ...redWait, recheck, remerge: branch => remerge(branch, { abort, node }) }
      }
      const row = await landWithLeaseGate(rows[0], planJob, plan, gate, ({ widened }) =>
        waitRedMainThenRemerge(rows[0], wait(widened)),
      )
      rows = [row, ...rows.slice(1)]
      exitCode = finalExitCode(rows.map(r => r.exit))
    }
    if (rows[0]?.detail === REPAIR_OWNED_DETAIL) {
      // pending handoff: dependents stay un-started until the owning repair's ticket settles
      const { now = Date.now, sleep = defaultSleep } = host
      const wait = {
        now,
        sleep,
        lockTimeoutMs: MERGE_LOCK_TIMEOUT_MS,
        lockPollMs: MERGE_LOCK_POLL_MS,
      }
      const r = await awaitRepairOwnedLanding(node.id, rows[0], { repoRoot, env, say, ...wait })
      rows = [{ ...rows[0], exit: r.exit, detail: r.detail }, ...rows.slice(1)]
      exitCode = finalExitCode(rows.map(x => x.exit))
    }
    stdout.write(formatSummary(rows, exitCode))
    let detail = rows[0]?.detail ?? null
    // handoff_override (gate-override.mts): nothing landed, so no promotion and no lease audit.
    if (exitCode === 0 && detail === HANDOFF_OVERRIDE_DETAIL)
      return { exit: 0, detail, early: null }
    // Every settled landing of the node (first pass or resumed) goes through its own promotion, or is not green.
    const promoteOwn = async landed => {
      if (!ownTarget || !nodeOpts.promoteMain) return landed
      // promoteTargetToMain relays a red node's code unchanged; a changed code is the promotion's own outcome
      const exit = await host.nodeTarget.promote(nodeOpts, landed.exit, abort)
      return exit === landed.exit ? landed : { exit, detail: 'promote-main-unsettled' }
    }
    ;({ exit: exitCode, detail } = await promoteOwn({ exit: exitCode, detail }))
    const leaseGate = { overrun, say, env }
    const audit =
      exitCode === 0 ? auditNodeLease(node, plan, host.leaseTouchedFiles, leaseGate) : null
    if (audit && !audit.ok) say(`[kovo-dispatch] DAG_LEASE_VIOLATION id=${node.id} ${audit.note}`)
    const repaired = rows[0]?.repaired ?? 0
    const r = audit && !audit.ok ? { exit: 1, detail: audit.note } : { exit: exitCode, detail }
    const early = audit && !audit.ok ? null : earlySalvageFacts(rows[0], plan, overrun, promoteOwn)
    return { ...markMainlineLanding({ ...r, repaired }, node, plan, rows[0], say), early }
  }
  /** dag-runner.mts NodeFailure facts of a failed implement row: branch, plan base, lazy verdict, ONE landing. */
  const earlySalvageFacts = (row, plan, overrun, promoteOwn) => {
    const aborted = { exit: ABORT_EXIT_CODE, detail: 'aborted' }
    const branch = row?.branch ?? plan?.jobs?.[0]?.branch ?? null
    if (!row || !branch) return { branch }
    const baseSha = plan?.baseSha ?? null
    const touched = () => branchTouchedFiles({ repoRoot, baseSha, branch })
    const verdict = row.merge
      ? () =>
          classifyMergeResult(
            row.merge,
            branchKernelScope({ repoRoot, branch, baseSha, say }),
            () => branchFilesFrom(touched()),
          )
      : null
    const planJob = plan?.jobs?.[0]
    const gate = { say, env, touchedFiles: host.leaseTouchedFiles, overrun }
    // An infra-fault retry resumes job-done at the deliverable step + its first-pass landing (an async child
    // off this loop, deliverable-retry-resume.mts); a row executePlan did not arm has none (the retry fails closed).
    const resumeJobDone =
      typeof row.resumeJobDone === 'function'
        ? async () => (abort.aborted ? aborted : promoteOwn(await row.resumeJobDone()))
        : null
    // `remerge` lands on main, so it is only for a job that lands there. A held job (`--hold`) and a --target-branch job
    // get the resumed chain instead: it re-runs what the fault skipped and lands only where the job itself lands.
    const remergeLand = remerge
      ? () =>
          landWithLeaseGate(row, planJob, plan, gate, async ({ widened }) => {
            if (abort.aborted) return aborted
            const node = widenedNodeTicket(planJob, widened)
            const m = await unlessAborted(remerge(branch, { abort, node }), abortCtl.signal)
            if (m === ABORTED) return aborted
            return { exit: m.exit, detail: m.exit === 0 ? null : mergeFailureDetail(m) }
          })
      : null
    const land = planJob?.autoMerge && !plan.targetBranch ? remergeLand : resumeJobDone
    return { branch, baseSha, verdict, land, resumeJobDone }
  }
  const dagStartedAt = new Date().toISOString()
  const retryLanded = node =>
    node.job?.stream
      ? retryStreamLandedOnMainline({ repoRoot, stream: node.job.stream, since: dagStartedAt })
      : null
  const earlyStart = earlyStartRule(opts, repoRoot)
  let results
  try {
    const dagOpts = {
      runNode,
      say,
      isAborted: () => abort.aborted,
      live,
      env,
      retryLanded,
      earlyStart,
    }
    results = await runDag(opts.dag, dagOpts)
  } finally {
    live?.close()
    signalTarget.off?.('SIGTERM', onSigterm)
    signalTarget.off?.('SIGINT', onSigint)
    nodeSignals.removeAllListeners()
  }
  const outcomes = opts.dag.map(n => dagJobOutcome(results.get(n.id)))
  let exitCode = finalExitCode(outcomes.map(o => o.exit))
  if (abort.aborted && exitCode === 0) exitCode = ABORT_EXIT_CODE
  stdout.write(formatDagSummary(opts.dag, results, exitCode))
  // Only a DAG whose every job landed re-enqueues its targets: an unlanded node is missing from the target head.
  const unlanded = opts.dag.filter((_, i) => outcomes[i].kind !== 'ok').map(n => n.id)
  host.onUnlanded?.(unlanded)
  if (exitCode === 0 && unlanded.length)
    say(`[kovo-dispatch] DAG_TARGET_REQUEUE_WITHHELD unlanded=${unlanded.join(',')}`)
  if (exitCode === 0 && !unlanded.length && !external)
    await requeueTargetHeads(opts, { repo: repoRoot, env, say })
  return exitCode
}

/**
 * Typed per-job DAG outcome. Every node maps to exactly one kind; a skipped, aborted or never-run job carries a
 * non-zero exit so the DAG can never report success with work left undone (null exits are never filtered out).
 */
function dagJobOutcome(r) {
  if (r === undefined) return { kind: 'not-run', exit: 1 }
  switch (r.status) {
    case 'ok':
      return { kind: 'ok', exit: 0 }
    case 'failed':
      return { kind: 'failed', exit: r.exit }
    case DAG_HANDOFF_OVERRIDE:
      return { kind: 'unlanded', exit: 0 }
    case DAG_SKIPPED:
      return { kind: 'not-run', exit: 1 }
    case DAG_ABORTED:
      return { kind: 'not-run', exit: ABORT_EXIT_CODE }
    default:
      throw new Error(`dagJobOutcome: unknown DAG status ${JSON.stringify(r.status)}`)
  }
}
