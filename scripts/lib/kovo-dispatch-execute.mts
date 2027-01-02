/**
 * kovo-dispatch plan execution: `executePlan` runs the plan through run-batch with its per-job hooks, settles each row,
 * lands it through the lease gate + merge train and repairs mechanical merge bounces.
 */

import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { resolveLogDir } from '../run-batch-report.mts'
import { runBatch } from '../run-batch.mjs'
import { startAgyBatch } from './agy-session-start.mts'
import { withSpillPoolNodes } from './codex-headroom-spill.mts'
import { attachDeliverableResume } from './deliverable-retry-resume.mts'
import { splitLocalCliPlan } from './dispatch-agy.mts'
import { CODEX_AUTH_MISSING, codexBatchPoolNodes, splitCodexRemotePlan } from './dispatch-codex.mjs'
import { labelLogFields, waveTitleLogField } from './dispatch-title-why.mjs'
import { HANDOFF_OVERRIDE_DETAIL } from './gate-override.mts'
import { parseJobDoneResultV1 } from './harness-contracts.mts'
import { rebaseStreamOntoMain } from './kovo-dispatch-auto-repair.mts'
import { landWithLeaseGate, nodeTicketFacts, supersededP0Row } from './kovo-dispatch-dag-lease.mjs'
import { repairMergeFailedRow } from './kovo-dispatch-dag.mjs'
import { recordCooldownLease } from './kovo-dispatch-helpers.mjs'
import { prepareResume, syncResumeWorktree } from './kovo-dispatch-job-done.mts'
import { resolveModel } from './kovo-dispatch-job-fields.mts'
import { readJobLog, resolveJobExit } from './kovo-dispatch-job-log.mts'
import { kernelGuardJobCtx } from './kovo-dispatch-kernel-guard.mjs'
import { defaultGit } from './kovo-dispatch-kernel-overlap.mts'
import { fileLeaseRebaseRows } from './kovo-dispatch-lease-rebase.mts'
import { extractMergeErrorSummary, mergeFailureDetail } from './kovo-dispatch-merge-failure.mts'
import { widenTicketLease } from './kovo-dispatch-optimistic-lease.mts'
import { buildDispatchPlan, buildRunBatchOptions, repairBudget } from './kovo-dispatch-plan.mts'
import { PREMERGE_HEAD_UNATTESTED, premergeJobCtx } from './kovo-dispatch-preflight-review.mjs'
import { admitKernelLaneHead, recoveredHookGuard } from './kovo-dispatch-recovered-attest.mts'
import { settleAndRepairRows } from './kovo-dispatch-repair-claim.mts'
import { resolveRepoContext, worktreeDirtyPaths } from './kovo-dispatch-repo-context.mts'
import { EXTERNAL_JOB_GATES, externalBatchPoolNodes } from './kovo-dispatch-repo.mts'
import { ABORT_EXIT_CODE, finalExitCode, readOr } from './kovo-dispatch-results.mjs'
import { landedRepairSkip } from './kovo-dispatch-resume-placement.mts'
import { landRowsOnTarget } from './kovo-dispatch-target-landing.mts'
import { HOOK_DRAIN_MS, SELF } from './kovo-dispatch-usage.mts'
import { branchStartTip } from './kovo-dispatch-velocity.mjs'
import { parseSessionMarker } from './kovo-dispatch-worker-session.mts'
import { ensureKovoTmpEnv, resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import {
  recordJobDoneHookFailure,
  recoverJobDoneHookFailure,
} from './merge-queue-silent-failures.mts'
import { ALREADY_ON_MAIN_DETAIL } from './no-commits-outcome.mts'
import { syncProofGtCassettesForJobs } from './pool-cassette-sync.mts'
import { computeHeadroom } from './pool-headroom.mjs'
import { probePool } from './pool-node-probe.mts'
import { excludeBrokerNodes, loadPoolConfig } from './pool-registry.mts'
import { shellQuote } from './pool-remote-run.mts'
import { REMOTE_UNREACHABLE_EXIT_CODE } from './pool-remote-ship.mts'
import { needsProofGtCassettes, proofGtJobCtx } from './proof-gt-enqueue-gates.mts'
import { serveSessionTests } from './session-tests-broker.mts'
import { publishDispatchedStream, settleDispatchedStream } from './worker-inbox.mts'
import type { ResumeBatchJob, ResumeSettledRow } from './deliverable-retry-resume.mts'
import type { PoolNodeConfig } from './pool-registry.mts'
import type { RecoveredRow } from './kovo-dispatch-recovered-attest.mts'
import type { MergeTrainOutcome } from './merge-train-dag-train.mts'
import type {
  BatchRow,
  DispatchDeps,
  DispatchOpts,
  DispatchPlan,
  DispatchResult,
  Env,
  PlannedJob,
  Say,
  SettledRow,
  DispatchMergeTrain,
  NodeStart,
} from './kovo-dispatch-types.mts'

/** The plan job of a finished batch row; `unplanned` = run-batch named a job the plan lacks (it fails closed). */
type SettlingJob = Omit<Partial<PlannedJob>, 'mode' | 'model'> & {
  readonly mode: string
  readonly model: string
  readonly unplanned?: true
}
type PoolProbe = NonNullable<DispatchDeps['probePool']>
/** A row past its landing checks: an implement job, so it has a branch. */
type LandableRow = SettledRow & { branch: string; sha: string | null }
/** An early-started node runs one implement job, whose plan always has a branch. */
type NodeStartPlan = Parameters<NodeStart['finishJob']>[0]['plan']

/** Pool registry for ladder / cooldown lookups (deps.poolNodes overrides the config, as in run-batch); never a brokerNode. */
export const poolRegistry = (
  deps: Pick<DispatchDeps, 'poolNodes' | 'loadPoolConfig'>,
  env: Env,
): PoolNodeConfig[] =>
  excludeBrokerNodes(
    [deps.poolNodes ?? (deps.loadPoolConfig ?? loadPoolConfig)({ env })]
      .flat()
      .filter(n => n?.name),
  )

const labelFieldsOf = (j: PlannedJob) => labelLogFields({ title: j.title, why: j.why })

export function logDispatchStart(plan: DispatchPlan, say: Say, labelsLogged = false) {
  const jobsLine = plan.jobs
    .map(j => `${j.stream}:${j.mode}/${j.model}${j.placement.pinnedLocal ? '@local' : ''}`)
    .join(' ')
  const target = `${plan.hold ? ' hold=1' : ''}${plan.targetBranch ? ` target=${plan.targetBranch.ref}` : ''}`
  const head = `jobs=${plan.jobs.length} pool=${plan.pool} base=${plan.baseSha.slice(0, 8)} auto_merge=${plan.autoMerge ? 1 : 0}${target}`
  const labels = plan.jobs.length === 1 && !labelsLogged ? labelFieldsOf(plan.jobs[0]) : ''
  say(`[kovo-dispatch] start ${head}${waveTitleLogField(plan.waveTitle)} ${jobsLine}${labels}`)
  if (plan.jobs.length > 1) {
    for (const j of plan.jobs)
      if (j.title || j.why) say(`[kovo-dispatch] spawn job=${j.stream}${labelFieldsOf(j)}`)
  }
}

/** Run the plan and its per-job hooks, then apply cooldowns and eligible merge repairs. */
export async function executePlan(
  plan: DispatchPlan,
  opts: DispatchOpts,
  deps: DispatchDeps,
): Promise<DispatchResult> {
  const env = ensureKovoTmpEnv(deps.env ?? process.env) // run-batch, hooks, remote-exec stay off /tmp tmpfs
  const stderr = deps.stderr ?? process.stderr
  const say = (l: string) => stderr.write(`${l}\n`)
  if (deps.stopSignal?.aborted) return stoppedResult(plan)
  for (const j of plan.jobs) if (j.branch) deps.mergeTrain?.jobStarted(j.branch) // a repair's plan: already started
  const parts = splitCodexRemotePlan(plan, splitLocalCliPlan) // one pool mode + node set per run-batch (remote CLI jobs alone)
  if (parts.length > 1 || parts[0] !== plan) return executePlanParts(plan, parts, opts, deps)
  const probe =
    deps.probePool ??
    ((nodes: PoolNodeConfig[]) => probePool({ nodes }) as Promise<unknown> as ReturnType<PoolProbe>) // agy: are its nodes up at job start
  const registry = () => poolRegistry(deps, env) // (the settle loop below keeps its own lazily loaded copy)
  const agyBatch = await startAgyBatch(plan.jobs, {
    env,
    say,
    poolNodes: deps.poolNodes,
    registry,
    probePool: probe,
    computeHeadroom,
  })
  if (!agyBatch.ok) {
    // every placed agy node offline at job start: infra exit 75, re-placed once (agy-node-lost-retry)
    const exit = agyBatch.kind === 'nodes-offline' ? REMOTE_UNREACHABLE_EXIT_CODE : 1
    return {
      exitCode: exit,
      rows: plan.jobs.map(j => ({ ...unplacedRow(j), exit, detail: 'agy-session-start' })),
    }
  }
  // remote agy / codex: candidate nodes only, plus a remote codex job's spill nodes (its `nodes` scope holds it until it spills)
  const cliNodes = withSpillPoolNodes(
    plan.jobs,
    codexBatchPoolNodes(plan.jobs, agyBatch.poolNodes, registry),
    registry,
  )
  const poolNodes =
    cliNodes === null
      ? null
      : externalBatchPoolNodes(plan, cliNodes as PoolNodeConfig[] | undefined, registry) // external: mirrors only
  if (poolNodes === null)
    return {
      exitCode: 1,
      rows: plan.jobs.map(j => ({ ...unplacedRow(j), detail: CODEX_AUTH_MISSING })),
    }
  const tmp = mkdtempSync(join(resolveKovoTmpDir(env), 'kovo-dispatch-run-'))
  const resultsDir = join(tmp, 'results')
  mkdirSync(resultsDir)
  const ctxFile = join(tmp, 'ctx.json')
  const git = deps.git ?? defaultGit
  for (const j of plan.jobs) prepareResume(j, { git, say })
  deps.sessions.arm(plan) // ledger `running` + the local-only worker session env line
  const jobLogDir = resolveLogDir({}, env) // WORKER-STEER-3 pointer: kovo-steer.mts finds each job's live log here
  for (const j of plan.jobs)
    publishDispatchedStream(
      {
        stream: j.stream,
        backend: resolveModel(j.model, j.serviceTier).backend ?? 'claude',
        jobLogDir,
        worktreeDir: j.local.worktree,
      },
      env,
    )
  const oversize = plan.jobs.filter(j => j.seamPreamble === 'skipped:max-prompt-bytes')
  for (const j of oversize)
    stderr.write(`[kovo-dispatch] SEAM_PREAMBLE_SKIPPED job=${j.stream} reason=max-prompt-bytes\n`)
  const jobCtx = Object.fromEntries(
    plan.jobs.map(j => [
      j.stream,
      {
        stream: j.stream,
        mode: j.mode,
        branch: j.branch,
        baseSha: j.baseSha,
        localWorktree: j.local.worktree,
        out: j.out ?? null,
        promptFile: j.promptFile ?? null, // the brief's `## Deliverable Check` (no-commits-outcome.mts already-on-main)
        lease: j.lease ?? null, // already-on-main evidence: the landed commits must touch the stream's lease
        alreadyFixedAfterSha: j.alreadyFixedAfterSha ?? null, // CI heal: a cited fix counts from the failed run's head
        autoMerge: Boolean(j.autoMerge),
        postJobPool: opts.postJobPool ?? 'auto', // decoupled from --pool (local-only CLIs)
        landsOnTarget: Boolean(j.targetMerge), // B-05: --target-branch landings need the R3-05 lane for kernel diffs too
        deferMerge: Boolean(j.autoMerge && deps.mergeTrain),
        noPreEnqueueCheck: Boolean(opts.noPreEnqueueCheck),
        ...(plan.external
          ? EXTERNAL_JOB_GATES
          : kernelGuardJobCtx(j, premergeJobCtx(j, plan.premerge, opts))),
        placementLane: j.runBatchJob.priority ?? j.mergePriority ?? null, // the job-done picks (pre-enqueue check)
        mergePriority: j.mergePriority ?? null,
        model: j.model, // checkAgentDocsDispatch: Neon agent-docs authors pass
        ...(j.resliceOf ? { resliceOf: j.resliceOf } : {}), // merge-train ticket lineage (declaredSlice)
        ...proofGtJobCtx(j), // drum / proveFlip / allowPlanDoc: the Proof-GT enqueue gates (proof-gt-enqueue-gates.mts)
        ...(j.reviewEffort ? { reviewEffort: j.reviewEffort } : {}), // R3-05 reviewer --effort (kovo-dispatch-kernel-review)
        ...(j.reviewModel ? { reviewModel: j.reviewModel } : {}), // R3-05 reviewer override
        ...(j.sniperVerify ? { sniperVerify: j.sniperVerify } : {}), // job-done warm-farm gate before R3-05
        startTip: j.branch ? branchStartTip(plan.repoRoot, j.branch, git) : null,
        ...(j.resume?.detachDuringRemote
          ? { resume: { branch: j.branch, worktree: j.resume.worktree } }
          : {}),
      },
    ]),
  )
  const external = plan.external ? { external: true } : {} // job-done skips the guardian salvage verify
  const ctxJson = {
    repoRoot: plan.repoRoot,
    ...external,
    mergeLockDir: plan.mergeLock,
    resultsDir,
    jobs: jobCtx,
  }
  writeFileSync(ctxFile, JSON.stringify(ctxJson), { mode: 0o600 })
  const hookCmd = `${shellQuote(process.execPath)} ${shellQuote(SELF)} job-done --ctx ${shellQuote(ctxFile)}`
  logDispatchStart(plan, say, deps.labelsLogged)
  // Proof-GT jobs: the pool workers (and the prove-flip gate's node) get the coordinator's cassette bundles first.
  await (deps.syncProofGtCassettes ?? syncProofGtCassettesForJobs)(
    plan.jobs,
    needsProofGtCassettes,
    { env, say },
  )
  const nodeStart = opts.nodeStart ?? null // --dag only (kovo-dispatch-dag-early-start.mts)
  const deferred = nodeStart?.defersJobDone() === true // an early start: job-done runs once the upstreams landed
  try {
    const sink = { write: () => true } // run-batch's own table is replaced by the summary below
    const { inflightLedger, poolProbeCache, signalTarget } = deps // --dag: shared ledger + probe cache, per-run signal fan-out
    const batchDeps = {
      env,
      stdout: sink,
      stderr,
      hookDrainMs: HOOK_DRAIN_MS,
      inflightLedger,
      poolProbeCache,
      poolNodes,
      onNodeTaken: agyBatch.onNodeTaken, // a new agy session is pinned to the node that takes it
      signalTarget,
    }
    let jobs
    let stopSessionTests = () => {}
    try {
      // The set-up above awaits, and runBatch hears only signals sent after it subscribed.
      if (deps.stopSignal?.aborted) {
        const stopped = stoppedResult(plan)
        deps.sessions.settled(stopped.rows)
        return stopped
      }
      if (!plan.external)
        stopSessionTests = serveSessionTests({
          ...{ streams: plan.jobs.map(j => j.stream), jobLogDir, repo: plan.repoRoot, env, say },
          hostOf: node => {
            const entry = poolRegistry(deps, env).find(n => n.name === node)
            return entry ? (entry.host ?? entry.name) : null
          },
        })
      ;({ jobs } = await (deps.runBatch ?? runBatch)(
        buildRunBatchOptions(plan, { hookCmd: deferred ? undefined : hookCmd }),
        batchDeps,
      ))
    } finally {
      stopSessionTests()
      // Idempotent: the job-done hook normally re-attached already; this covers killed / hook-less jobs.
      for (const j of plan.jobs)
        if (j.resume?.detachDuringRemote) syncResumeWorktree(j.stream, j.resume, { git, say })
    }
    if (deferred)
      await nodeStart.finishJob({
        plan: plan as NodeStartPlan,
        jobs,
        ctxFile,
        ctxJson,
        resultsDir,
        self: SELF,
        env,
        stderr,
        stop: deps.stopSignal,
      })
    let registry: PoolNodeConfig[] | undefined
    const landingGate = { say, env, touchedFiles: deps.leaseTouchedFiles, overrun: deps.overrun }
    const settle = async (bj: BatchRow): Promise<SettledRow> => {
      const p: SettlingJob = plan.jobs.find(j => j.stream === bj.name) ?? {
        mode: '-',
        model: '-',
        unplanned: true,
      } // fail closed
      deps.sessions.observe(bj)
      const claudeSessionId = parseSessionMarker(readOr(bj.logPath, ''))?.sessionId ?? null
      if (!p.unplanned)
        settleDispatchedStream(
          { stream: bj.name, jobLog: bj.logPath ?? null, claudeSessionId },
          env,
        )
      // Post-job cooldown: the node run-batch placed this job on stays briefly leased while it cleans up.
      registry ??= bj.node ? poolRegistry(deps, env) : undefined
      const cool = bj.node
        ? recordCooldownLease({ node: bj.node, jobKind: p.kind, registry, env, stderr })
        : null
      if (cool) stderr.write(`[kovo-dispatch] POOL_COOLDOWN node=${bj.node} ttl_ms=${cool.ttlMs}\n`)
      // Missing / torn / off-contract (non-JobDoneResultV1) result file == the hook never finished.
      const hook = p.unplanned
        ? null
        : parseJobDoneResultV1(readOr(join(resultsDir, `${bj.name}.json`), '')).value
      const ended = () => hook ?? resolveJobExit(bj.exit ?? 1, readJobLog(bj.logPath))
      let { exit, detail } = p.unplanned ? { exit: 1, detail: 'unplanned-job' } : ended()
      let recoveredHead: string | null = null // a recovered tip's re-run R3-05 post-merge lane head (recovered-attest.mts)
      // A missing hook result means the post-job checks or --out could not be verified.
      if (!hook && exit === 0 && (p.branch || p.out)) {
        exit = 1
        detail = 'job-done-hook-failed'
        const what = p.autoMerge || p.targetMerge ? 'merge' : p.out ? '--out' : 'post-job checks'
        stderr.write(
          `[kovo-dispatch] JOB_DONE_HOOK_FAILED job=${bj.name} (no result; ${what} did not run)\n`,
        )
        const failed = {
          stream: bj.name,
          branch: p.branch ?? null,
          node: bj.node ?? null,
          skipped: what,
        }
        recordJobDoneHookFailure(failed, { repoRoot: plan.repoRoot, git, env, say }) // `--status` silent failure
        // Safety net: a committed tip still goes to the merge train (its gate always runs; ledger row kept).
        const rec = { ...jobCtx[bj.name], node: bj.node ?? null }
        if (recoverJobDoneHookFailure(rec, { repoRoot: plan.repoRoot, git, say })) {
          const guarded = recoveredHookGuard(rec as RecoveredRow, {
            repoRoot: plan.repoRoot,
            say,
            env,
            git,
            ...deps.recoveryGates,
          })
          ;({ exit, detail, attestedHead: recoveredHead } = guarded)
        }
      }
      const row = {
        stream: bj.name,
        mode: p.mode,
        model: p.model,
        branch: p.branch as string | null, // undefined only for an unplanned row (it failed closed above)
        node: bj.node ?? hook?.node,
        exit,
        detail,
        merge: hook?.merge ?? null,
        out: hook?.out ?? null,
        worktree: hook?.worktree ?? null,
        log: bj.logPath,
        tail: bj.tail ?? '',
        opusFindings: hook?.merge?.opusFindings ?? null,
        sha: p.branch ? branchStartTip(plan.repoRoot, p.branch, git) : null, // compact summary: branch head
        attestedHead: hook?.attestedHead ?? recoveredHead, // the head every pre-merge lane ran on; landings merge exactly it
        gateOverride: hook?.gateOverride ?? null, // handoff_override receipt facts (summary row)
      }
      const job = jobCtx[bj.name]
      if (exit !== 0 || !job?.deferMerge || detail === ALREADY_ON_MAIN_DETAIL) return row // already there: no merge
      if (detail === HANDOFF_OVERRIDE_DETAIL) return row // handoff_override: preserved for review, never enqueued
      if (hook && !hook.mergePending) return { ...row, exit: 1, detail: 'merge-not-deferred' } // no hook = recovered
      const dirty = existsSync(job.localWorktree) ? worktreeDirtyPaths(job.localWorktree, git) : []
      if (dirty === null || dirty.length > 0) {
        // refuse, never auto-clean; say why in the dispatch log
        const paths =
          dirty === null
            ? '<git-status-failed>'
            : dirty.slice(0, 5).join(',') + (dirty.length > 5 ? ',...' : '')
        stderr.write(`[kovo-dispatch] MERGE_REFUSED_DIRTY job=${row.stream} paths=${paths}\n`)
        return { ...row, exit: 1, detail: 'dirty-worktree' }
      }
      const preflightVerified = Boolean(hook) && job.preflightReview // a recovered (hook-less) ticket re-runs preflight
      const ticket = { ...nodeTicketFacts(p as PlannedJob), preflightVerified } // the lease rides the ticket (orphan repair)
      return landWithLeaseGate(row, p, plan, landingGate, async ({ widened }) => {
        // S-P1-01: fenced commits never land
        // R3-05 lane (oxfmt ran before the review): enqueue only the exact head the kernel + preflight lanes passed on.
        const admit = job.kernelLane ? admitKernelLaneHead(row) : null
        if (admit && !admit.ok) {
          const why = `head=${row.sha} attested=${row.attestedHead} reason="${admit.reason}"`
          stderr.write(`[kovo-dispatch] MERGE_REFUSED_UNATTESTED job=${row.stream} ${why}\n`)
          return { ...row, exit: 1, detail: PREMERGE_HEAD_UNATTESTED } // the tip is not the head R3-05 / preflight ran on
        }
        const mergeTrain = deps.mergeTrain as DispatchMergeTrain // `deferMerge` is set only with a train
        const enqueue = () =>
          mergeTrain.enqueue(row.branch as string, widenTicketLease(ticket, widened)) // soft-hint widening
        const merge: { -readonly [K in keyof MergeTrainOutcome]: MergeTrainOutcome[K] } =
          await (nodeStart
            ? nodeStart.land(row as LandableRow, plan as NodeStartPlan, enqueue)
            : enqueue())
        if (merge.exit && merge.logPath)
          merge.summary = extractMergeErrorSummary(`${merge.line}\n${readOr(merge.logPath, '')}`)
        return {
          ...row,
          merge,
          exit: merge.exit,
          detail: merge.exit ? mergeFailureDetail(merge) : null,
        }
      })
    }
    const attempts = repairBudget(opts, plan.autoMerge)
    const repair = {
      plan,
      attempts,
      env,
      say,
      git,
      rebaseStream: nodeStart
        ? nodeStart.repairRebase(deps.rebaseStream ?? rebaseStreamOntoMain)
        : deps.rebaseStream,
      landingGate,
      mergeDeps: { spawn: deps.mergeSpawn, exists: deps.mergeScriptExists },
      mergeTrain: deps.mergeTrain,
      isStopped: () => deps.stopSignal?.aborted === true,
      // Same session pinned to its node (local, or remote node N), else REPAIR_RESUME_FALLBACK + a fresh worker.
      dispatchRepair: (o: DispatchOpts) =>
        deps.sessions.runRepair(o, (resumed, session, pinNode) => {
          const ctx = resolveRepoContext(plan.repoRoot, { env, git: deps.git })
          const repairOpts = {
            ...resumed,
            dag: deps.overrun?.dag as DispatchOpts['dag'],
            noPreEnqueueCheck: opts.noPreEnqueueCheck,
            nodeStart,
          }
          const repairPlan = deps.sessions.pin(buildDispatchPlan(repairOpts, ctx), session)
          const poolNodes =
            pinNode === null
              ? deps.poolNodes
              : poolRegistry(deps, env).filter(n => n.name === pinNode)
          return executePlan(repairPlan, repairOpts, { ...deps, poolNodes, overrun: deps.overrun })
        }),
    }
    // Per-row pipelining: a row's repair starts when ITS merge bounces, under the stream's single repair claim.
    // A branch that already landed on main (another ticket) is settled as landed, never repaired.
    // A closed / deferred P0 fix-forward (fix-p0-<id>) settles SUPERSEDED before any repair round.
    const repairRow = async (r: SettledRow) =>
      supersededP0Row(r, { say, env }) ??
      (landedRepairSkip(r as LandableRow, { repoRoot: plan.repoRoot, git, say }) as Record<
        string,
        unknown
      > | null) ??
      repairMergeFailedRow(r, repair)
    const settleRows = (bjs: readonly BatchRow[]) =>
      settleAndRepairRows(bjs, { settle, attempts, repairRow, env, say })
    const resume = {
      tmp,
      ctxFile,
      ctxJson,
      resultsDir,
      repoRoot: plan.repoRoot,
      self: SELF,
      env,
      stderr,
      stop: deps.stopSignal,
      settleRow: async (bj: ResumeBatchJob) => (await settleRows([bj as BatchRow]))[0], // a DAG deliverable-fault retry reruns this chain
      // ...plus the integration-branch landing executeDispatch runs after executePlan (target jobs never deferMerge)
      landRow: async (row: ResumeSettledRow) =>
        (
          await landRowsOnTarget({ exitCode: row.exit, rows: [row as SettledRow] }, plan, deps, {
            env,
            say,
          })
        ).rows[0],
    }
    const rows = attachDeliverableResume(await settleRows(jobs), jobs, resume)
    deps.sessions.settled(rows)
    fileLeaseRebaseRows(rows, plan.jobs, { env, say }) // DAG_LEASE_VIOLATION (preserved) -> lease-rebase backlog row
    const order = [...rows].sort(
      (a, b) =>
        (jobs.find(j => j.name === a.stream)?.endedAt ?? 0) -
        (jobs.find(j => j.name === b.stream)?.endedAt ?? 0),
    )
    return { exitCode: finalExitCode(order.map(r => r.exit)), rows }
  } finally {
    rmSync(tmp, { recursive: true, force: true })
  }
}

/** Summary row of a plan job that never reached run-batch. */
export const unplacedRow = (j: PlannedJob): SettledRow => ({
  stream: j.stream,
  mode: j.mode,
  model: j.model,
  branch: j.branch,
  node: null,
  exit: 1,
  detail: null,
  merge: null,
  out: null,
  worktree: null,
  log: null,
  tail: '',
})

/** The result of a plan whose dispatch was stopped before its workers started. */
const stoppedResult = (plan: DispatchPlan): DispatchResult => ({
  exitCode: ABORT_EXIT_CODE,
  rows: plan.jobs.map(j => ({ ...unplacedRow(j), exit: ABORT_EXIT_CODE, detail: 'aborted' })),
})

/** Run splitLocalCliPlan parts concurrently; rows keep plan order. */
async function executePlanParts(
  plan: DispatchPlan,
  parts: readonly DispatchPlan[],
  opts: DispatchOpts,
  deps: DispatchDeps,
): Promise<DispatchResult> {
  const order = new Map(plan.jobs.map((j, i) => [j.stream, i]))
  const rows = (await Promise.all(parts.map(p => executePlan(p, opts, deps)))).flatMap(r => r.rows)
  rows.sort((a, b) => (order.get(a.stream) ?? 0) - (order.get(b.stream) ?? 0))
  return { exitCode: finalExitCode(rows.map(r => r.exit)), rows }
}
