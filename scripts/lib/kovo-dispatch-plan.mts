/**
 * kovo-dispatch plan of a whole dispatch: brief assembly (rules, preflight notes, lease neighborhood, seam preamble)
 * around `buildJobPlan`, the integration-branch wiring, and the run-batch options of a plan.
 */

import { readFileSync } from 'node:fs'
import {
  briefLeasePaths,
  formatLeaseBriefTelemetry,
  injectLeaseWithTurn0Neighborhood,
  kernelLinesBytes,
} from './dispatch-lease-prompt-inject.mts'
import { formatInjectedRulesSection, selectMatchingRuleFiles } from './dispatch-lease-rules.mts'
import { applyPathPreflight, indexTrackedFiles, listTrackedFiles } from './dispatch-preflight.mts'
import { formatWideLeaseWarning, wideLeaseWarning } from './dispatch-safeguards.mts'
import { planIsHeld } from './kovo-dispatch-auto-merge.mts'
import { DEFAULT_AUTO_REPAIR } from './kovo-dispatch-dag.mjs'
import {
  applyFileSizePreflight,
  buildPromoteCommand,
  repoLineCounter,
  targetLockDir,
} from './kovo-dispatch-helpers.mjs'
import { buildJobPlan } from './kovo-dispatch-job-plan.mts'
import { isKernelJob } from './kovo-dispatch-kernel-launch.mts'
import { defaultGit } from './kovo-dispatch-kernel-overlap.mts'
import { premergePlan } from './kovo-dispatch-preflight-review.mjs'
import { KovoDispatchUsageError } from './kovo-dispatch-results.mjs'
import { auditBriefSection } from './kovo-dispatch-target-branch.mts'
import { BRANCH_PREFIX, JOB_KIND, MAX_PROMPT_BYTES } from './kovo-dispatch-usage.mts'
import { SEAM_CONTRACT_PREAMBLE, withSeamContractPreamble } from './kovo-dispatch-velocity.mjs'
import { OWNER_LEASE_ORIGIN } from './merge-train-lease-source.mts'
import { concreteSourceFiles } from './repo-symbol-neighborhood.mts'
import { turn0Symbols } from './symbol-facts.mts'
import { defaultSymbolMapCacheDir } from './symbol-map.mts'
import { jobGateFailureLines } from './worker-gate-failures-env.mts'
import type { JobPlanOpts } from './kovo-dispatch-job-plan.mts'
import type { RunBatchOptions } from '../run-batch.mjs'
import type { TrackedIndex } from './dispatch-preflight.mts'
import type {
  DispatchDagNode,
  DispatchJob,
  DispatchOpts,
  DispatchPlan,
  PlannedJob,
  RepoContext,
} from './kovo-dispatch-types.mts'

/** A leased job in DAG-node shape. */
type JobNode = Pick<DispatchDagNode, 'lease' | 'leaseOrigin' | 'allowLedgers'> & {
  job: DispatchJob
}
type JobPlanDraft = { -readonly [K in keyof JobPlanOpts]: JobPlanOpts[K] }

/** The leased jobs of a dispatch in DAG-node shape: the manifest's nodes, else the single `--lease` job. */
export const jobNodes = (opts: DispatchOpts): JobNode[] =>
  opts.dag?.filter((n): n is DispatchDagNode & { job: DispatchJob } => Boolean(n.job)) ??
  opts.jobs
    .filter(job => job.lease)
    .map(job => ({ job, lease: job.lease, leaseOrigin: OWNER_LEASE_ORIGIN }))

/** Effective --auto-repair budget for a job: explicit value, else 2 under auto-merge, else 0. */
export const repairBudget = (opts: DispatchOpts, autoMerge: boolean): number =>
  autoMerge ? (opts.autoRepair ?? DEFAULT_AUTO_REPAIR) : 0

/** Add path and file-size notes within the space left after selecting rules. */
function preflightPrompt(
  prompt: string,
  tracked: TrackedIndex,
  lineCount: (rel: string) => number | null,
  maxBytes: number,
) {
  const pre = applyPathPreflight(prompt, tracked)
  const withPaths = Buffer.byteLength(pre.prompt, 'utf8') <= maxBytes ? pre : { prompt, notes: [] }
  const size = applyFileSizePreflight(withPaths.prompt, { tracked, lineCount })
  const sized =
    Buffer.byteLength(size.prompt, 'utf8') <= maxBytes
      ? size
      : { prompt: withPaths.prompt, tight: [] }
  return { prompt: sized.prompt, pathPreflight: withPaths.notes, fileSizeWarnings: sized.tight }
}

/** The recorded gate failures an implement job's worker is sent; a branch with no fork point on main is refused. */
function gateFailureLinesOf(job: DispatchJob, ctx: RepoContext): string[] | KovoDispatchUsageError {
  const branch = `${BRANCH_PREFIX}${job.stream}`
  const sent = jobGateFailureLines({
    repoRoot: ctx.repoRoot,
    env: ctx.env ?? process.env,
    branch,
    main: ctx.headSha,
    tip: ctx.branchExists(branch) ? ctx.branchTip(branch) : null,
    git: defaultGit,
  })
  if (sent.kind === 'lines') return sent.lines
  return new KovoDispatchUsageError(
    `branch ${branch} shares no history with main (rename or delete it, then dispatch again)`,
  )
}

/**
 * `onRefused` gets a job whose existing branch cannot be planned, and the plan holds the other jobs. Without it the
 * refusal is thrown.
 */
export function buildDispatchPlan(
  opts: DispatchOpts,
  ctx: RepoContext,
  {
    readFile = p => readFileSync(p, 'utf8'),
    trackedFiles,
    lineCount,
    onRefused = (_stream, refusal) => {
      throw refusal
    },
  }: {
    readFile?: (path: string) => string
    trackedFiles?: TrackedIndex
    lineCount?: (rel: string) => number | null
    onRefused?: (stream: string, refusal: KovoDispatchUsageError) => void
  } = {},
) {
  let tracked = trackedFiles
  const countLines = lineCount ?? repoLineCounter(ctx.repoRoot)
  const target = opts.targetBranch ?? null
  const autoMergeByJob = new Map(opts.dag?.map(n => [n.job, n.autoMerge]))
  const nodes = jobNodes(opts)
  const leaseByStream = new Map(nodes.map(n => [n.job.stream, n.lease]))
  const allowLedgersByStream = new Map(nodes.map(n => [n.job.stream, n.allowLedgers !== false]))
  const originByStream = new Map(nodes.map(n => [n.job.stream, n.leaseOrigin])) // owner / derived
  const briefLease = (promptFile: string): string[] => {
    try {
      return briefLeasePaths(readFile(promptFile))
    } catch {
      return [] // this only asks ahead: the job's own turn below reports its unreadable brief
    }
  }
  // Every leased job's files are asked for together: at most one pool round trip per dispatch, not one per job.
  const symbols = turn0Symbols(
    { repoDir: ctx.repoRoot, cacheDir: defaultSymbolMapCacheDir() },
    () =>
      concreteSourceFiles(
        opts.jobs.flatMap(j => {
          const lease = leaseByStream.get(j.stream)
          return lease ? [...lease, ...briefLease(j.promptFile)] : []
        }),
      ),
  )
  const jobs = opts.jobs.flatMap((job): PlannedJob[] => {
    const gateFailureLines =
      job.mode === 'implement' && !ctx.external ? gateFailureLinesOf(job, ctx) : undefined
    if (gateFailureLines instanceof KovoDispatchUsageError) {
      onRefused(job.stream, gateFailureLines)
      return []
    }
    let prompt
    try {
      prompt = readFile(job.promptFile)
    } catch (err) {
      throw new KovoDispatchUsageError(
        `${job.stream}: cannot read prompt file ${job.promptFile}: ${(err as NodeJS.ErrnoException | null)?.code ?? (err as Error | null)?.message ?? err}`,
      )
    }
    tracked ??= indexTrackedFiles(listTrackedFiles(ctx.repoRoot))
    const { pool, kernelReview, allowKernel } = opts
    const kernel = {
      kernelReview: job.kernelReview ?? kernelReview,
      allowKernel: job.allowKernel ?? allowKernel,
    }
    const rules = selectMatchingRuleFiles(ctx.repoRoot, {
      ...kernel,
      mode: job.mode,
      lease: leaseByStream.get(job.stream),
    })
    const injectedRules = rules.map(r => r.relPath)
    const briefBytes = Buffer.byteLength(prompt)
    const audit = job.auditBranch ? `\n\n${auditBriefSection(job.auditBranch)}` : ''
    const leaseGlobs = leaseByStream.get(job.stream)
    const kernelJob = isKernelJob(job, opts)
    const kernelBytes = leaseGlobs && kernelJob ? kernelLinesBytes(leaseGlobs) : 0
    const room = MAX_PROMPT_BYTES - briefBytes - Buffer.byteLength(audit) - 2 - kernelBytes
    const section = briefBytes ? formatInjectedRulesSection(rules, room) : ''
    const suffix = (section && `\n\n${section}`) + audit
    if (injectedRules.length && !section && briefBytes > 0 && briefBytes <= MAX_PROMPT_BYTES) {
      process.stderr.write(
        `[kovo-dispatch] RULE_POINTERS_OMITTED job=${job.stream} reason=max-prompt-bytes files=${injectedRules.join(',')}\n`,
      )
    }
    const wideLease = wideLeaseWarning({
      mode: job.mode,
      audit: Boolean(job.targetMirror) || job.jobKind === 'code-audit',
      prompt,
    })
    if (wideLease) process.stderr.write(`${formatWideLeaseWarning(job.stream, wideLease)}\n`)
    const pre = preflightPrompt(
      prompt,
      tracked,
      countLines,
      MAX_PROMPT_BYTES - Buffer.byteLength(suffix) - kernelBytes,
    )
    const seamOff = opts.noSeamPreamble || Boolean(ctx.external)
    // DAG lease -> host lease section + Turn-0 neighborhood, budgeted behind rule pointers and the seam preamble.
    if (leaseGlobs) {
      const seamBytes =
        job.mode === 'implement' && !seamOff ? Buffer.byteLength(SEAM_CONTRACT_PREAMBLE) + 3 : 0
      const promptRoom = MAX_PROMPT_BYTES - Buffer.byteLength(suffix)
      // A brief the seam preamble cannot join anyway keeps no room for it.
      const seamFits = Buffer.byteLength(pre.prompt) + seamBytes <= promptRoom
      const leased = injectLeaseWithTurn0Neighborhood({
        promptText: pre.prompt,
        lease: leaseGlobs,
        allowKernel: kernelJob,
        symbols,
        maxBytes: seamFits ? promptRoom - seamBytes : promptRoom,
        kernelMaxBytes: promptRoom,
      })
      process.stderr.write(`${formatLeaseBriefTelemetry(job.stream, leased)}\n`)
      pre.prompt = leased.injection.promptText
    }
    const seam = withSeamContractPreamble(pre.prompt + suffix, {
      mode: job.mode,
      disabled: seamOff,
      maxBytes: MAX_PROMPT_BYTES,
    })
    const autoMerge = autoMergeByJob.get(job) ?? opts.autoMerge
    const jobOpts: JobPlanDraft = {
      ...pre,
      prompt: seam.prompt,
      pool,
      autoMerge: !target && autoMerge,
      ...kernel,
      seamPreamble: seam,
    }
    jobOpts.mergePriority = opts.mergePriority
    jobOpts.priority = opts.priority
    jobOpts.criticalReason = opts.criticalReason ?? null
    jobOpts.agyMoveSession = opts.agyMoveSession === true
    jobOpts.lease = leaseByStream.get(job.stream) ?? null // the Gemini agent-docs-only implement opt-in reads it
    jobOpts.reviewEffort = opts.reviewEffort // R3-05 reviewer --effort default (a per-job "reviewEffort" wins)
    jobOpts.reviewModel = opts.reviewModel // R3-05 reviewer --review-model default (a per-job "reviewModel" wins)
    if (gateFailureLines) jobOpts.gateFailureLines = gateFailureLines
    const built = buildJobPlan(job, ctx, {
      ...jobOpts,
      effort: opts.effort,
      timeoutSec: opts.timeoutSec ?? null,
    })
    const lease = leaseByStream.get(job.stream) // S-P1-01: gated again before landing (landWithLeaseGate)
    const leased = lease
      ? {
          ...built,
          lease,
          allowLedgers: allowLedgersByStream.get(job.stream),
          leaseOrigin: originByStream.get(job.stream),
        }
      : built
    const jp = wideLease ? { ...leased, wideLease } : leased
    const lock = target ? targetLockDir(ctx.commonDir, target) : null
    if (!target || !autoMerge || jp.mode !== 'implement') return [{ ...jp, injectedRules }]
    const targetMerge = { into: target, lock, gate: 'none (promotion gates)' }
    return [{ ...jp, injectedRules, targetMerge }]
  })
  // --target-branch: no per-job main merge; green implement jobs fast-merge onto the target instead.
  const mainMerge = !target && jobs.some(j => j.autoMerge)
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
          ref: target,
          from: ctx.targetFrom ?? target,
          baseSha: ctx.headSha,
          intMerge: Boolean(opts.autoMerge),
          lock: targetLockDir(ctx.commonDir, target),
          promoteMain: opts.promoteMain ? buildPromoteCommand(target) : null,
        }
      : null,
    timeoutSec: opts.timeoutSec ?? null,
    mergeLock: ctx.mergeLockDir,
    jobs,
  }
}

/** run-batch opts for a plan (constructed directly; jobs were validated by normalizeJob/buildJobPlan). */
export function buildRunBatchOptions(
  plan: DispatchPlan,
  { hookCmd, logDir }: { hookCmd?: string; logDir?: string } = {},
): RunBatchOptions {
  return {
    jobs: plan.jobs.map(j => ({ ...j.runBatchJob })),
    maxParallel: Infinity,
    failFast: false,
    keepRunning: false,
    logDir,
    onJobDone: hookCmd,
    jobTimeoutSec: plan.timeoutSec ?? undefined,
    // An all-codex plan (a --dag codex node) runs as a local batch: run-batch's `remote` mode has no local node.
    // An external plan whose jobs are all mirror-only (`local` disabled) runs remote: no implicit local node.
    pool:
      plan.jobs.every(j => j.placement.pool === 'local') && plan.pool === 'remote'
        ? 'local'
        : plan.external && plan.jobs.every(j => j.placement.pool === 'remote')
          ? 'remote'
          : plan.pool,
    jobKind: JOB_KIND,
  }
}
