/**
 * `--auto-repair` of one merge-failed row (`repairMergeFailedRow`): wires the attempt loop
 * (kovo-dispatch-auto-repair.mts `runAutoRepair`) to the plan, the landing gate, the repair worker and the main-alone probe.
 */
import type { ChildProcess } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { isLocalCliModel } from './dispatch-agy.mts'
import * as kernelFlake from './kernel-branch-flake-retry.mts'
import {
  type RebaseInput,
  type RebaseVerdict,
  rebaseStreamOntoMain,
  repairPoolFor,
  runAutoRepair,
} from './kovo-dispatch-auto-repair.mts'
import { killCmdGroup } from './kovo-dispatch-dag-cmd.mts'
import {
  DAG_LEASE_DEFAULT_TARGET,
  type LandingGate,
  branchTouchedFiles,
  landWithLeaseGate,
  widenedNodeTicket,
} from './kovo-dispatch-dag-lease.mjs'
import { redLockPath } from './kovo-dispatch-dag-red-main.mts'
import { repairNamedStaleDeletions } from './kovo-dispatch-gate-repair.mts'
import { branchKernelScope } from './kovo-dispatch-kernel-guard.mjs'
import { withMergeLockReleased } from './kovo-dispatch-merge-lock.mjs'
import { type RepairMergeDeps, runRepairMerge } from './kovo-dispatch-merge-spawn.mts'
import {
  recordHostDepsMissing,
  redMainHold,
  wholeTreePreEnqueueReason,
} from './kovo-dispatch-red-main.mts'
import { REPAIR_BASE_REF, autoRepairBrief } from './kovo-dispatch-repair-brief.mts'
import { liveLeaseHolders } from './kovo-dispatch-repair-claim.mts'
import { mergeFailureDetail, runPreGateOxfmtAll } from './kovo-dispatch-results.mjs'
import type { DispatchPlan, Git, PlannedJob } from './kovo-dispatch-types.mts'
import { branchFilesFrom } from './kovo-dispatch-unrelated-flake.mts'
import { resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import { writeGeneratedBrief } from './log-redact.mts'
import { type MainHealth, sharedMainHealth } from './main-health-verdict.mts'
import type { MergeTrain } from './merge-train-dag-train.mts'
import { deriveBranchLease } from './merge-train-orphan-derived-lease.mts'
import { repairLanes } from './pool-scheduler-priority.mts'
import { preEnqueueWarmBuildInfo } from './pre-enqueue-check.mts'
import { HOST_DEPS_REASON } from './pre-enqueue-host-deps.mts'

type Say = (line: string) => void
type RepairedRow = Awaited<ReturnType<typeof runAutoRepair>>
type RepairLoop = Parameters<typeof runAutoRepair>
/** The bounced row: a settled row on its branch, with the effort its worker ran at when a caller states it. */
type MergeFailedRow = RepairLoop[0] & { readonly model: string }
/** One step of the loop (a re-merge or a repair round). */
type RepairStep = Awaited<ReturnType<RepairLoop[1]['remerge']>>
type RepairRound = Partial<Parameters<RepairLoop[1]['redispatch']>[3]>
type RepairBrief =
  | ReturnType<typeof autoRepairBrief>
  | {
      readonly kind: 'escalate'
      readonly reason: 'deliverable_check_unbuildable'
      readonly detail: string
    }
type Merge = MergeFailedRow['merge']
/** What the loop asks a red-main question about. */
interface BouncedMergeRow {
  readonly merge?: Merge
}
type RepairJob = Pick<
  PlannedJob,
  | 'stream'
  | 'lease'
  | 'promptFile'
  | 'allowKernel'
  | 'kernelReview'
  | 'mergePriority'
  | 'criticalReason'
  | 'allowGeminiImplement'
  | 'serviceTier'
  | 'effort'
  | 'local'
>
/** The one-job options a repair worker is dispatched with. */
interface RepairDispatch {
  readonly jobs: readonly object[]
  readonly pool: ReturnType<typeof repairPoolFor>
  readonly autoMerge: boolean
  readonly autoRepair: 0
  readonly timeoutSec: number | undefined
}
interface RepairRowDeps {
  readonly plan: Pick<
    DispatchPlan,
    'repoRoot' | 'baseSha' | 'mergeLock' | 'pool' | 'timeoutSec'
  > & {
    readonly jobs: readonly RepairJob[]
  }
  readonly attempts: number
  readonly env: NodeJS.ProcessEnv
  readonly say: Say
  readonly git: Git
  readonly pool?: string
  readonly rebaseStream?: (at: RebaseInput) => RebaseVerdict | Promise<RebaseVerdict>
  readonly mainHealth?: MainHealth | null
  readonly mergeDeps?: Pick<RepairMergeDeps, 'spawn' | 'exists' | 'lockDeps'>
  readonly mergeTrain?: Pick<MergeTrain, 'remerge' | 'flakeRetry'> | null
  readonly landingGate?: LandingGate
  readonly isStopped?: () => boolean
  readonly dispatchRepair: (o: RepairDispatch) => Promise<{ readonly rows: readonly RepairStep[] }>
}

/**
 * `--auto-repair` for one merge-failed implement row of an executed plan. `dispatchRepair(opts)` runs a
 * single-job implement plan (auto-merge on, auto-repair off; pool from repairPoolFor) and resolves `{ rows }`.
 * opus-review repairs dispatch with auto-merge OFF, require the branch tip to advance, then land via
 * merge-batch.mjs (`requireBatch`) so the repaired tip re-runs the full Opus seam gate + worker-gate + R3-05.
 * The repo-wide merge lock is never held while the repair worker runs (`withMergeLockReleased`). Every repair
 * landing runs inside `landWithLeaseGate` (`landingGate`: the plan's `{ touchedFiles, overrun }`).
 */
export async function repairMergeFailedRow(
  row: MergeFailedRow,
  deps: RepairRowDeps,
): Promise<RepairedRow> {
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
  const job = plan.jobs.find(j => j.stream === row.stream) as RepairJob
  const tmp = mkdtempSync(join(resolveKovoTmpDir(env), 'kovo-dispatch-repair-'))
  const { repoRoot, baseSha } = plan
  let lastRebase: RebaseVerdict | null = null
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
  const gate = { say, ...deps.landingGate } as LandingGate
  // `flakeRetry` is required (never defaulted): a dropped flag would silently turn a flake re-arm into a refused no-op.
  const remerge = (
    _row: unknown,
    { requireBatch = false, flakeRetry }: { requireBatch?: boolean; flakeRetry: boolean },
  ): Promise<RepairStep> => {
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
    _row: unknown,
    prompt: string,
    k: number,
    { opus = false, model = row.model, effort = null }: RepairRound = {},
  ): Promise<RepairStep> => {
    // A cutover-shaped stream's repair brief must carry its Deliverable Check (the brief lint never waives it).
    let dispatched: RepairBrief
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
        detail: String((err as Error | null)?.message ?? err),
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
  // $0 deterministic oxfmt on the rebased branch (the same PRE_GATE_OXFMT as job-done; no LLM).
  const reformat = async () =>
    runPreGateOxfmtAll(
      {
        stream: row.stream,
        mode: 'implement',
        branch: row.branch,
        localWorktree: job.local.worktree,
      },
      { env, say, git, repoRoot, base: REPAIR_BASE_REF },
    )
  // A host-dependency gap (pre-enqueue-host-deps.mts) is a host fault: ledgered once, never a red-main deferral,
  // and never an LLM repair (runAutoRepair stops on HOST_DEPS_REASON: the probe never checked main).
  let hostDepsLedgered = false
  const hostDepsFault = (detail: string): typeof HOST_DEPS_REASON => {
    if (!hostDepsLedgered) recordHostDepsMissing(row.stream, detail, { env, say })
    hostDepsLedgered = true
    return HOST_DEPS_REASON
  }
  // The one main-health primitive (main-health-verdict.mts): async, off the event loop, one probe per main sha shared
  // with every DAG red-main wait of this dispatcher. `deps.mainHealth` replaces it (a stubbed verdict).
  const probeAbort = { children: new Set<ChildProcess>() }
  const health: MainHealth =
    mainHealth ??
    (() => {
      const localWorktree = job?.local?.worktree ?? null
      const warmBuildInfo = preEnqueueWarmBuildInfo({ localWorktree }, repoRoot) ?? undefined
      return sharedMainHealth({ repoRoot, env, warmBuildInfo, say, abort: probeAbort })
    })
  // No main-red.lock yet (CI / the next batch writes it): a whole-tree pre-enqueue bounce probes main alone first.
  const mainRedOnItsOwn = async (cur: BouncedMergeRow) => {
    const reason = cur?.merge?.preEnqueueReason
    if (reason === HOST_DEPS_REASON)
      return hostDepsFault(String(cur.merge!.summary || cur.merge!.line || ''))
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
      isStopped: deps.isStopped,
      rebase,
      remerge,
      redispatch,
      reformat,
      kernelScope,
      branchFiles: () => branchFilesFrom(touched()),
      deriveLease: () => deriveBranchLease(repoRoot, DAG_LEASE_DEFAULT_TARGET, row.branch),
      leaseHolders: liveLeaseHolders(env, { stream: row.stream, branch: row.branch }),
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
