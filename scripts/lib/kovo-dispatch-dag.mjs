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
 * chains the pair by a `leaseWait` edge and takes a per-node cross-process claim released when the node terminates.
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

import { spawn as nodeSpawn } from 'node:child_process'
import { EventEmitter } from 'node:events'
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { writeGeneratedBrief } from './log-redact.mts'
import { repairLanes } from './pool-scheduler-priority.mts'
import { resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import { join } from 'node:path'
import {
  dagNodeTargetProblem,
  effectiveNodeTarget,
  hasOwnNodeTarget,
} from './kovo-dispatch-dag-targets.mts'
import { STREAM_BRANCH_PREFIX } from './merge-train-stream-key.mts'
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
  mergeStreamOutcome,
  mergeStreamSpawnArgs,
  runPreGateOxfmtAll,
} from './kovo-dispatch-results.mjs'
import { withMergeLockReleased } from './kovo-dispatch-merge-lock.mjs'
import { runRepairMerge, spawnCollect } from './kovo-dispatch-merge-spawn.mts'
import * as kernelFlake from './kernel-branch-flake-retry.mts'
import { TIMEOUT_EXIT_CODE } from '../run-batch.mjs'
import { defaultSalvageGit } from './kovo-dispatch-velocity.mjs'
import {
  QUEUE_WAIT_TIMEOUT_EXIT_CODE,
  withNodeExclusiveGate,
} from './kovo-dispatch-lease-queue.mts'
import {
  auditNodeLease,
  branchTouchedFiles,
  DAG_LEASE_DEFAULT_TARGET,
} from './kovo-dispatch-dag-lease.mjs'
import { branchLandedOnMainline, retryStreamLandedOnMainline } from './kovo-dispatch-dag-landed.mts'
import { defaultTargetRequeueDeps, requeueTargetHeadsSafely } from './kovo-dispatch-dag-requeue.mts'
import { onDagNodeFailed, settleNodeResult } from './dag-runner.mts'
import { HANDOFF_OVERRIDE_DETAIL } from './gate-override.mts'
import { spawnGitRun } from './landed-on-main.mts'
import { repairNamedStaleDeletions } from './kovo-dispatch-gate-repair.mts'
import { deriveBranchLease } from './merge-train-orphan-derived-lease.mts'
import { landWithLeaseGate, landingOverrun, widenedNodeTicket } from './kovo-dispatch-dag-lease.mjs'
import { branchKernelScope } from './kovo-dispatch-kernel-guard.mjs'
import { defaultGit } from './kovo-dispatch-kernel-overlap.mts'
import { branchFilesFrom } from './kovo-dispatch-unrelated-flake.mts'
import { isLocalCliModel } from './dispatch-agy.mts'
import * as escalate from './kovo-dispatch-repair-brief.mts'
import { preEnqueueWarmBuildInfo } from './pre-enqueue-check.mts'
import { sharedMainHealth } from './main-health-verdict.mts'
import {
  recordHostDepsMissing,
  redMainHold,
  wholeTreePreEnqueueReason,
} from './kovo-dispatch-red-main.mts'
import { recheckDeferredBranch } from './kovo-dispatch-red-main-recheck.mts'
import { HOST_DEPS_REASON } from './pre-enqueue-host-deps.mts'
import { REPAIR_BASE_REF, autoRepairBrief } from './kovo-dispatch-repair-brief.mts'
import { REPAIR_OWNED_DETAIL, awaitRepairOwnedLanding } from './kovo-dispatch-repair-claim.mts'
import { requiresRefusalResult, withRequiresPreflight } from './dispatch-requires-preflight.mts'
import {
  AUTO_RESUME_TIMEOUT_KEY,
  runWithTimeoutAutoResume,
} from './kovo-dispatch-timeout-rescue.mjs'
import { labelLogFields } from './dispatch-title-why.mjs'
import { repairPoolFor, rebaseStreamOntoMain, runAutoRepair } from './kovo-dispatch-auto-repair.mts'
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

const CMD_KILL_GRACE_MS = 3000
export const DEFAULT_AUTO_REPAIR = 2
export const MAX_AUTO_REPAIR = 10
export { REPAIR_BASE_REF, buildRepairPrompt } from './kovo-dispatch-repair-brief.mts'

/**
 * `--auto-repair` for one merge-failed implement row of an executed plan. `dispatchRepair(opts)` runs a
 * single-job implement plan (auto-merge on, auto-repair off; pool from repairPoolFor) and resolves `{ rows }`.
 * opus-review repairs dispatch with auto-merge OFF, require the branch tip to advance, then land via
 * merge-batch.mjs (`requireBatch`) so the repaired tip re-runs the full Opus seam gate + worker-gate + R3-05.
 * The repo-wide merge lock is never held while the repair worker runs (`withMergeLockReleased`). Every repair
 * landing runs inside `landWithLeaseGate` (`landingGate`: the plan's `{ touchedFiles, overrun }`).
 */
export async function repairMergeFailedRow(row, deps) {
  const {
    plan,
    attempts,
    env,
    say,
    git,
    rebaseStream = rebaseStreamOntoMain,
    mainHealth = null,
    mergeDeps,
    mergeTrain = null,
    dispatchRepair,
  } = deps
  const job = plan.jobs.find(j => j.stream === row.stream)
  const tmp = mkdtempSync(join(resolveKovoTmpDir(env), 'kovo-dispatch-repair-'))
  const { repoRoot, baseSha } = plan
  let lastRebase = null
  const rebase = async () => {
    lastRebase = await rebaseStream({
      repoRoot,
      branch: row.branch,
      worktree: job.local.worktree,
      baseSha,
      env,
      git,
      say,
    })
    return lastRebase
  }
  // Every repair landing (tip-keyed train re-merge, opus-review merge-batch.mjs) passes the one lease gate.
  const gate = { say, ...deps.landingGate }
  // `flakeRetry` is required (never defaulted): a dropped flag would silently turn a flake re-arm into a refused no-op.
  const remerge = (_row, { requireBatch = false, flakeRetry }) => {
    if (typeof flakeRetry !== 'boolean')
      throw new TypeError(`remerge(${row.stream}): flakeRetry must be an explicit boolean`)
    return landWithLeaseGate(row, job, plan, gate, async ({ widened }) => {
      // A rebased tip lands through the train it was first enqueued on (tip-keyed, never the stale pin).
      const mergeOpts = { repoRoot, lockDir: plan.mergeLock, env, say, ...mergeDeps, requireBatch }
      const node = widenedNodeTicket(job, widened)
      const train = mergeTrain && !requireBatch
      const m = !train
        ? await runRepairMerge(row.branch, mergeOpts)
        : flakeRetry // the head's one flake re-arm (kernel-branch-flake-retry.mts)
          ? await mergeTrain.flakeRetry(row.branch, node)
          : await mergeTrain.remerge(row.branch, node)
      return { exit: m.exit, merge: m, detail: m.exit === 0 ? null : mergeFailureDetail(m) }
    })
  }
  const tipOf = () => {
    const r = git(repoRoot, ['rev-parse', '--verify', '-q', `refs/heads/${row.branch}^{commit}`])
    return r?.code === 0 && r.stdout ? String(r.stdout).trim() : null
  }
  const redispatch = async (
    _row,
    prompt,
    k,
    { opus = false, model = row.model, effort = null } = {},
  ) => {
    // A cutover-shaped stream's repair brief must carry its Deliverable Check (the brief lint never waives it).
    let dispatched
    try {
      dispatched = autoRepairBrief(prompt, {
        stream: row.stream,
        branch: row.branch,
        originalPromptFile: job?.promptFile ?? null,
        repo: repoRoot,
        say,
      })
    } catch (err) {
      dispatched = {
        kind: 'escalate',
        reason: 'deliverable_check_unbuildable',
        detail: String(err?.message ?? err),
      }
    }
    if (dispatched.kind === 'escalate') {
      say(
        `[kovo-dispatch] AUTO_REPAIR_STOP job=${row.stream} reason=${dispatched.reason} (${dispatched.detail})`,
      )
      return { exit: 1, detail: 'repair-deliverable-unbuildable', merge: null }
    }
    const promptFile = join(tmp, `repair-${k}.md`)
    writeGeneratedBrief(promptFile, dispatched.text)
    // Keep the parent job's kernel opt-in: the repaired branch still carries its original kernel diff.
    const allowKernel = Boolean(job?.allowKernel || job?.kernelReview)
    const jobs = [
      // serviceTier: a codex (scripts/lib/dispatch-codex.mjs) job repairs on the same tier it ran with;
      // an escalated (REPAIR_ESCALATE) attempt runs the tier's model/effort with the same kernel flags.
      {
        stream: row.stream,
        promptFile,
        model,
        mode: 'implement',
        ...repairLanes({
          mergePriority: job?.mergePriority ?? null,
          criticalReason: job?.criticalReason ?? null,
        }),
        allowKernel,
        ...(job?.kernelReview ? { kernelReview: true } : {}),
        ...(effort && !isLocalCliModel(model) ? { effort } : {}),
        ...(job?.allowGeminiImplement && model === row.model ? { allowGeminiImplement: true } : {}),
        ...(job?.serviceTier && model === row.model ? { serviceTier: job.serviceTier } : {}),
      },
    ]
    const timeoutSec = plan.timeoutSec ?? undefined
    // opus-review: the worker only commits; landing goes through merge-batch.mjs (8-Rule seam gate), never
    // the single-job merge-stream.sh path, and only when the branch provably advanced past the blocked tip.
    const blockedSha = opus ? tipOf() : null
    if (opus && !blockedSha) return { exit: 1, detail: 'repair-tip-unreadable', merge: null }
    // Never hold the repo-wide merge lock across the LLM repair worker: release it for the spawn and
    // re-acquire it only for the merge gate that follows (the worker's own merge-stream.sh locks to land).
    const pool = repairPoolFor({ rebase: lastRebase, pool: deps.pool ?? plan.pool, env })
    const spawnRepair = () =>
      dispatchRepair({ jobs, pool, autoMerge: !opus, autoRepair: 0, timeoutSec })
    const lockDeps = { ...mergeDeps?.lockDeps, say }
    const { rows } = await withMergeLockReleased(plan.mergeLock, spawnRepair, lockDeps)
    const head = lastRebase?.head
    const diff = head
      ? git(repoRoot, ['diff', '--stat', `${head}..refs/heads/${row.branch}`])
      : null
    if (!opus) return { ...rows[0], attemptDiff: diff ? `${diff.stdout ?? ''}`.trim() : null }
    const worker = rows[0] ?? { exit: 1, detail: 'no-result' }
    if (worker.exit !== 0) return { ...worker, merge: null }
    const newTip = tipOf()
    if (!newTip || newTip === blockedSha) {
      say(
        `[kovo-dispatch] AUTO_REPAIR_NO_ADVANCE job=${row.stream} tip=${String(blockedSha).slice(0, 8)}`,
      )
      return { exit: 1, detail: 'repair-no-advance', merge: null }
    }
    return remerge(row, { requireBatch: true, flakeRetry: false })
  }
  // $0 deterministic oxfmt on the rebased local worktree (the same PRE_GATE_OXFMT as job-done; no LLM).
  const reformat = async () =>
    runPreGateOxfmtAll(
      {
        stream: row.stream,
        mode: 'implement',
        branch: row.branch,
        localWorktree: job.local.worktree,
      },
      { env, say, git, base: REPAIR_BASE_REF },
    )
  // A host-dependency gap (pre-enqueue-host-deps.mts) is a host fault: ledgered once, never a red-main deferral,
  // and never an LLM repair (runAutoRepair stops on HOST_DEPS_REASON: the probe never checked main).
  let hostDepsLedgered = false
  const hostDepsFault = detail => {
    if (!hostDepsLedgered) recordHostDepsMissing(row.stream, detail, { env, say })
    hostDepsLedgered = true
    return HOST_DEPS_REASON
  }
  // The one main-health primitive (main-health-verdict.mts): async, off the event loop, one probe per main sha shared
  // with every DAG red-main wait of this dispatcher. `deps.mainHealth` replaces it (a stubbed verdict).
  const probeAbort = { children: new Set() }
  const health =
    mainHealth ??
    (() => {
      const localWorktree = job?.local?.worktree ?? null
      const warmBuildInfo = preEnqueueWarmBuildInfo({ localWorktree }, repoRoot)
      return sharedMainHealth({ repoRoot, env, warmBuildInfo, say, abort: probeAbort })
    })
  // No main-red.lock yet (CI / the next batch writes it): a whole-tree pre-enqueue bounce probes main alone first.
  const mainRedOnItsOwn = async cur => {
    const reason = cur?.merge?.preEnqueueReason
    if (reason === HOST_DEPS_REASON)
      return hostDepsFault(String(cur.merge.summary || cur.merge.line || ''))
    if (!wholeTreePreEnqueueReason(reason)) return false // tsc / static / unwired: kovo-dispatch-red-main.mts
    const p = await health()
    if (p.kind === 'green') return false
    if (p.kind === 'fault' && !p.transient) return hostDepsFault(p.why)
    // `red`, or a transient probe `fault` (unknown base state = red for this ask; runAutoRepair re-probes it)
    say(
      `[kovo-dispatch] AUTO_REPAIR_MAIN_RED_PROBE job=${row.stream} reason=${reason} main=${p.main.slice(0, 8) || '-'}` +
        ` (main ${p.kind === 'red' ? 'fails' : 'probe fault on'} the whole-tree pre-enqueue check on its own: ${p.why})`,
    )
    return p.kind === 'red' ? 'probe' : 'fault'
  }
  try {
    const start = { ...row, effort: row.effort ?? job?.effort ?? null }
    const kernelScope = branchKernelScope({ repoRoot, branch: row.branch, baseSha, say })
    const touched = () => branchTouchedFiles({ repoRoot, baseSha, branch: row.branch })
    return await runAutoRepair(start, {
      attempts,
      rebase,
      remerge,
      redispatch,
      reformat,
      kernelScope,
      branchFiles: () => branchFilesFrom(touched()),
      deriveLease: () => deriveBranchLease(repoRoot, DAG_LEASE_DEFAULT_TARGET, row.branch),
      // A held lock defers only a bounce main can have caused; a branch-local one repairs while main heals.
      mainRedLocked: cur =>
        redMainHold(cur?.merge, {
          stream: row.stream,
          lockFile: redLockPath(env),
          branchFiles: touched,
          mainAlone: () => mainRedOnItsOwn(cur),
          say,
        }),
      kernelFlakeRetry: cur =>
        kernelFlake.kernelBranchFlakeRetry(
          cur?.merge,
          kernelFlake.kernelFlakeRetryIo(job.local.worktree),
        ),
      revertNamedDeletions: () =>
        repairNamedStaleDeletions({
          repo: repoRoot,
          target: DAG_LEASE_DEFAULT_TARGET,
          branch: row.branch,
          say,
        }),
      lease: job?.lease ?? null,
      say,
    })
  } finally {
    for (const c of probeAbort.children) killCmdGroup(c, 'SIGTERM') // a probe child never outlives its repair
    rmSync(tmp, { recursive: true, force: true })
  }
}

function killCmdGroup(child, signal) {
  try {
    if (child.pid) process.kill(-child.pid, signal)
    else child.kill?.(signal)
  } catch {
    try {
      child.kill?.(signal)
    } catch {
      // already gone
    }
  }
}

/**
 * One `cmd` DAG node: `bash -c <cmd>` at the repo root (own process group); output forwarded to stderr.
 * `timeoutSec` kills the group (SIGTERM, SIGKILL after a grace) -> exit 124 `cmd-timeout`; `abort`
 * ({ aborted, children }) refuses to start after an abort and lets the DAG kill a running cmd.
 */
export function runDagCmd(node, deps) {
  const { repoRoot, env, stderr, spawnImpl = nodeSpawn, timeoutSec, abort } = deps
  const killGraceMs = deps.killGraceMs ?? CMD_KILL_GRACE_MS
  if (abort?.aborted) return Promise.resolve({ exit: ABORT_EXIT_CODE, detail: 'aborted' })
  return new Promise(resolveExit => {
    const stdio = ['ignore', 'pipe', 'pipe']
    const labels = labelLogFields(node)
    if (labels) stderr.write(`[kovo-dispatch] DAG_CMD_START id=${node.id}${labels}\n`)
    const child = spawnImpl('bash', ['-c', node.cmd], { cwd: repoRoot, env, stdio, detached: true })
    abort?.children.add(child)
    let timedOut = false
    let timer
    let killTimer
    if (timeoutSec) {
      timer = setTimeout(() => {
        timedOut = true
        stderr.write(`[kovo-dispatch] DAG_CMD_TIMEOUT id=${node.id} after=${timeoutSec}s\n`)
        killCmdGroup(child, 'SIGTERM')
        killTimer = setTimeout(() => killCmdGroup(child, 'SIGKILL'), killGraceMs)
        killTimer.unref?.()
      }, timeoutSec * 1000)
      timer.unref?.()
    }
    const settle = r => {
      clearTimeout(timer)
      clearTimeout(killTimer)
      abort?.children.delete(child)
      resolveExit(r)
    }
    child.stdout?.on('data', c => stderr.write(c))
    child.stderr?.on('data', c => stderr.write(c))
    child.on('error', () => settle({ exit: 1, detail: 'cmd-spawn-failed' }))
    child.on('close', code => {
      if (timedOut) settle({ exit: TIMEOUT_EXIT_CODE, detail: 'cmd-timeout' })
      else if (abort?.aborted && code !== 0) settle({ exit: ABORT_EXIT_CODE, detail: 'aborted' })
      else settle({ exit: code ?? 1, detail: code === 0 ? null : 'cmd-failed' })
    })
  })
}

/**
 * One `merge-stream.sh <branch>` re-merge (the `--target-branch` lander) as an ASYNC child in its own process
 * group: the dispatcher's event loop (pool-lease heartbeats, SIGTERM) keeps running for the whole gate, and the
 * child joins `abort.children` so a DAG abort kills its group. The finished result is parsed by the ONE
 * merge-stream outcome path (`mergeStreamOutcome`, fed by the shared async collector `spawnCollect`).
 * The child contends for the merge lock like any peer: it never receives a lease (sibling DAG chains share this pid).
 */
export async function runMergeStreamOffLoop(branch, { repoRoot, env, say, abort }) {
  const [file, args, opts] = mergeStreamSpawnArgs(branch, { repoRoot, env, say })
  let child = null
  const onChild = c => abort.children.add((child = c))
  const r = await spawnCollect(file, args, { ...opts, detached: true, onChild })
  abort.children.delete(child)
  return mergeStreamOutcome(branch, r, { env, say })
}

/** A failed node whose branch already landed on the mainline still satisfies its `dependsOn` dependents. */
function markMainlineLanding(r, node, plan, row, say) {
  if (r.exit === 0) return r
  const branch = row?.branch ?? plan?.jobs?.[0]?.branch
  const where = { repoRoot: plan?.repoRoot, branch, baseSha: plan?.baseSha }
  const landing = branchLandedOnMainline(where)
  if (landing.kind !== 'landed') return r
  const tip = landing.tip.slice(0, 12)
  say(
    `[kovo-dispatch] DAG_UPSTREAM_LANDED id=${node.id} exit=${r.exit} branch=${branch} ref=${landing.ref} tip=${tip}`,
  )
  return { ...r, landedOnMainline: true }
}

/**
 * Effective (node over CLI) target refusal of ONE node, re-checked at its launch: `--append` nodes never pass the
 * CLI-startup `validateTargetOpts`, so every entry path fails closed here. Only `node` keeps its own target keys; the
 * other live nodes contribute just their own branches (the "not a job's branch" rule).
 */
function nodeTargetRefusal(opts, node) {
  const branchesOnly = opts.dag.map(n => (n === node ? n : { id: n.id, kind: n.kind, job: n.job }))
  return dagNodeTargetProblem(opts, branchesOnly, STREAM_BRANCH_PREFIX)
}

/**
 * `--dag` CLI body. Host callbacks: `planFor(opts)` -> dispatch plan at the CURRENT HEAD (so downstream
 * jobs start from the merged upstream), `executePlan(plan, opts, { signalTarget, overrun })`, `poolOk()`.
 * `onPlan(plan)` optionally reports the validated plan before dispatch; `onUnlanded(ids)` the settled run's unlanded jobs.
 */
export async function runDagDispatch(opts, host) {
  const { planFor, executePlan, poolOk, env, stdout, stderr, cmdSpawn, remerge } = host
  const signalTarget = host.signalTarget ?? process
  if (opts.dryRun) {
    stdout.write(formatDagPlan(opts.dag, { autoMerge: opts.autoMerge, waveTitle: opts.waveTitle }))
    stdout.write(formatEarlyStartPlan(opts.dag, opts))
    return 0
  }
  let plan
  try {
    plan = planFor(opts) // fail fast: repo + every prompt readable and within limits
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
    nodeSignals.setMaxListeners(Math.max(nodeSignals.getMaxListeners(), opts.dag.length))
    if (node.afterBranches?.length) {
      if (!host.queueWait) return { exit: 1, detail: 'queue-wait-unwired' } // fail closed: never skip the edge
      const q = await host.queueWait(node.afterBranches, { id: node.id, signal: abortCtl.signal })
      const exit = q.reason === 'aborted' ? ABORT_EXIT_CODE : QUEUE_WAIT_TIMEOUT_EXIT_CODE
      if (!q.ok) return { exit, detail: `queue-wait-${q.reason}` }
    }
    // OPTIMISTIC-GIT-CONCURRENCY: an exclusive node holds its per-node claim exactly until it terminates.
    const gate = { wait: host.exclusiveWait, signal: abortCtl.signal, abortExit: ABORT_EXIT_CODE }
    const { early, ...r } = await withNodeExclusiveGate(node, gate, () => runNodeBody(node, start))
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
    const launch = (p, o) => executePlan(p, o, { signalTarget: nodeSignals, overrun })
    const run = await runWithTimeoutAutoResume(nodeOpts, {
      planFor,
      execute: withRequiresPreflight(node, launch, say),
      git: defaultSalvageGit,
      isTimeout: r => r.exit === TIMEOUT_EXIT_CODE,
      rescueOf: r => parseJobLog(logOf(r)).rescue,
      enabled: node[AUTO_RESUME_TIMEOUT_KEY] !== false,
      isAborted: () => abort.aborted,
      say,
      env,
    }).catch(err => {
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
      const exit = await host.nodeTarget.promote(nodeOpts, landed.exit)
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
        ? async () => promoteOwn(await row.resumeJobDone())
        : null
    // `remerge` lands on main: a --target-branch job only ever lands through its resumed chain (target fast-merge).
    const remergeLand = remerge
      ? () =>
          landWithLeaseGate(row, planJob, plan, gate, async ({ widened }) => {
            const node = widenedNodeTicket(planJob, widened)
            const m = await unlessAborted(remerge(branch, { abort, node }), abortCtl.signal)
            if (m === ABORTED) return { exit: ABORT_EXIT_CODE, detail: 'aborted' }
            return { exit: m.exit, detail: m.exit === 0 ? null : mergeFailureDetail(m) }
          })
      : null
    const land = plan?.targetBranch ? resumeJobDone : remergeLand
    return { branch, baseSha, verdict, land, resumeJobDone }
  }
  const dagStartedAt = new Date().toISOString()
  const retryLanded = node =>
    node.job?.stream
      ? retryStreamLandedOnMainline({ repoRoot, stream: node.job.stream, since: dagStartedAt })
      : null
  const earlyStart = earlyStartRule(opts)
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

/**
 * A green DAG's unpromoted integration targets re-enter the merge train: each target's failed ticket takes the head
 * the DAG left (merge-train-requeue-moved-head.mts; a promoted target landed through `--promote-main` instead).
 */
async function requeueTargetHeads(opts, io) {
  const effective = opts.dag.filter(n => n.kind === 'job').map(n => effectiveNodeTarget(opts, n))
  const refs = new Set(
    effective.filter(t => t.targetBranch && !t.promoteMain).map(t => t.targetBranch),
  )
  if (refs.size === 0) return
  // A green DAG stays green: per-target failures are retried (busy flock) or ledgered (kovo-dispatch-dag-requeue.mts).
  const budget = { lockTimeoutMs: MERGE_LOCK_TIMEOUT_MS, lockPollMs: MERGE_LOCK_POLL_MS }
  await requeueTargetHeadsSafely(refs, io, await defaultTargetRequeueDeps(budget))
}
