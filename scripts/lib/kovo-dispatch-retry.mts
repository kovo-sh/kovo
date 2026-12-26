/**
 * kovo-dispatch one dispatch end to end (`executeDispatch`): the usage-quota gate, the stream claims, `executePlan`, the
 * single `<synthetic>` / lease-widened / lost-agy-node retries, then the integration-branch landings.
 */

import { mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { RESEARCH_HANDOFF_DIRNAME } from '../dispatch-worker.mjs'
import { WAIT_EXIT_CODE } from '../pool-scheduler.mjs'
import { HANDOFF_EXIT_CODE } from '../run-batch-report.mts'
import { POOL_UNAVAILABLE_EXIT_CODE } from '../run-batch.mjs'
import { retryAgyNodeLost } from './agy-node-lost-retry.mts'
import { refreshOfflineAgyNodes } from './agy-node-registry-auto-refresh.mts'
import { LOCAL_CLI_BACKENDS, localCliPlacementLine } from './dispatch-agy.mts'
import { codexPlacementLine } from './dispatch-codex.mjs'
import { FABLE_CYBER_MODEL, OPUS_CYBER_56_MODEL, OPUS_CYBER_MODEL } from './dispatch-cyber-env.mts'
import { OUT_OF_REPO_HANDOFF_MODES } from './dispatch-ops-mode.mjs'
import {
  classifySyntheticHandoff,
  HANDOFF_FILENAME,
  readFreshHandoff,
} from './dispatch-outcome.mts'
import { OPENCODE_TIER } from './kovo-dispatch-escalation.mts'
import { executePlan, poolRegistry, unplacedRow } from './kovo-dispatch-execute.mts'
import { fileInLease } from './kovo-dispatch-greening.mjs'
import { retryPlacementLadder } from './kovo-dispatch-helpers.mjs'
import { readJobResult } from './kovo-dispatch-job-log.mts'
import { mayRunOnClaude } from './kovo-dispatch-job-plan.mts'
import { retryLeaseWiden } from './kovo-dispatch-lease-widen.mts'
import { claimStreamJobs } from './kovo-dispatch-repair-claim.mts'
import { finalExitCode, KovoDispatchUsageError, readOr } from './kovo-dispatch-results.mjs'
import { landRowsOnTarget } from './kovo-dispatch-target-landing.mts'
import { RESEARCH_HANDOFF_MARKER } from './kovo-dispatch-usage.mts'
import { ensureKovoTmpEnv, resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import { quotaAdmission, readUsageQuota } from './pool-disk-quota.mjs'
import { isLocalNodeDisabled } from './post-job-remote-offload.mts'
import type { PoolNodeConfig } from './pool-registry.mts'
import type { LeaseWidenRerun } from './kovo-dispatch-lease-widen.mts'
import type {
  DispatchJob,
  DispatchDeps,
  DispatchOpts,
  DispatchPlan,
  DispatchResult,
  Env,
  PlanFor,
  PlannedJob,
  Say,
  SettledRow,
} from './kovo-dispatch-types.mts'

// Typed dynamic import (scripts/check-* is a frozen set: the .mjs gets no typings file); it imports nothing back here.
const { lintDispatchJobs } = (await import(
  new URL('../check-worker-brief.mjs', import.meta.url).href
)) as {
  lintDispatchJobs(
    jobs: readonly DispatchJob[],
    o: {
      readonly allowAll: boolean | undefined
      readonly isClaudeJob: (job: DispatchJob) => boolean
    },
  ): { readonly ok: boolean }
}

interface RetryAt {
  readonly planFor: PlanFor
  readonly say: Say
  readonly env: Env
}

/**
 * Where a job's exit 42 leaves its handoff locally. Research writes a unique record OUTSIDE the repo on the node
 * that ran it; worker-exec relays it on RESEARCH_HANDOFF_MARKER and it is materialized here, so research keeps its
 * handoff path (and its one transient `<synthetic>` retry) on local and remote nodes alike.
 */
export function handoffPathFor(
  job: PlannedJob,
  row: Pick<SettledRow, 'log'> | undefined,
  env: Env = process.env,
): string | null {
  if (!OUT_OF_REPO_HANDOFF_MODES.includes(job.mode))
    return join(job.local.worktree, HANDOFF_FILENAME)
  const line = readOr(row?.log, '')
    .split('\n')
    .findLast(l => l.startsWith(RESEARCH_HANDOFF_MARKER))
  if (!line) return null
  const dir = join(resolveKovoTmpDir(env), RESEARCH_HANDOFF_DIRNAME)
  mkdirSync(dir, { recursive: true, mode: 0o700 })
  const path = join(dir, `${job.stream}-${process.pid}-dispatch${HANDOFF_FILENAME}`)
  writeFileSync(
    path,
    Buffer.from(line.slice(RESEARCH_HANDOFF_MARKER.length).trim(), 'base64').toString('utf8'),
    { mode: 0o600 },
  )
  return path
}

/**
 * Re-run ONCE every exit-42 row whose fresh handoff is a transient gateway `<synthetic>` frame with
 * safetyStops 0 (genuine safety stops keep the Opus -> Gemini Neon -> OpenCode ladder). The one retry walks
 * retryPlacementLadder: a `remote` step runs with run-batch restricted (deps.poolNodes) to exactly that step's
 * nodes; the next step runs only when a step had no eligible node (POOL_UNAVAILABLE_EXIT_CODE) or cannot be planned.
 */
async function retryTransientSynthetic(
  res: DispatchResult,
  plan: DispatchPlan | null,
  opts: DispatchOpts,
  deps: DispatchDeps,
  { planFor, startedAt, say, env }: RetryAt & { readonly startedAt: number },
): Promise<DispatchResult> {
  if (opts.noSyntheticRetry || !plan) return res
  let registry: PoolNodeConfig[] | undefined
  let changed = false
  for (const [i, row] of res.rows.entries()) {
    const pj = plan.jobs.find(j => j.stream === row.stream)
    const job = opts.jobs.find(j => j.stream === row.stream)
    if (row.exit !== HANDOFF_EXIT_CODE || !pj || !job) continue
    const path = handoffPathFor(pj, row, env)
    const record = readFreshHandoff(path, { notBefore: startedAt })
    const { retry, verdict } = classifySyntheticHandoff(record)
    say(
      `[kovo-dispatch] SYNTHETIC_CHECK job=${row.stream} verdict=${verdict} safety_stops=${record?.safetyStops ?? '-'}`,
    )
    if (!retry) continue
    registry ??= poolRegistry(deps, env)
    const ladder = retryPlacementLadder({
      node: row.node,
      pool: opts.pool,
      registry,
      localDisabled: isLocalNodeDisabled(undefined, env),
    })
    if (ladder.length === 0)
      say(`[kovo-dispatch] SYNTHETIC_RETRY_SKIPPED job=${row.stream} reason=no-eligible-pool-node`)
    let next: SettledRow | null | undefined
    for (const [k, step] of ladder.entries()) {
      const o = { ...opts, jobs: [job], pool: step.pool, noSyntheticRetry: true }
      const nodes =
        step.pool === 'remote' ? registry.filter(n => step.nodes.includes(n.name)) : undefined
      try {
        const p = planFor(o)
        if (next === undefined) rmSync(path as string, { force: true }) // the retry writes a fresh record if it hands off again
        const from =
          next === undefined
            ? `from_node=${row.node ?? '-'} pool=${o.pool} (1/1)`
            : `pool=${o.pool} (after pool-unavailable)`
        say(
          `[kovo-dispatch] SYNTHETIC_RETRY job=${row.stream} ${from} nodes=${step.nodes.join(',')}`,
        )
        next =
          (await executePlan(p, o, nodes ? { ...deps, poolNodes: nodes } : deps)).rows[0] ?? null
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
  return changed ? { exitCode: finalExitCode(res.rows.map(r => r.exit)), rows: res.rows } : res
}

/** One lease-widened retry of each typed `blocked_lease` row whose worker asked `LEASE_WIDEN:` (any stream; kovo-dispatch-lease-widen). */
async function retryWidenedLeases(
  res: DispatchResult,
  plan: DispatchPlan | null,
  opts: DispatchOpts,
  deps: DispatchDeps,
  { planFor, say, env }: RetryAt,
): Promise<DispatchResult> {
  if (!plan) return res
  const rerun = async (o: DispatchOpts): Promise<LeaseWidenRerun<SettledRow>> => {
    try {
      const row = (await executePlan(planFor(o), o, deps)).rows[0]
      return row ? { kind: 'row', row } : { kind: 'refused', reason: 'retry settled no row' }
    } catch (err) {
      if (!(err instanceof KovoDispatchUsageError)) throw err
      return { kind: 'refused', reason: err.message }
    }
  }
  const lintBrief = (job: DispatchJob) =>
    lintDispatchJobs([job], {
      allowAll: opts.allowRawSecurityTerms,
      isClaudeJob: j => mayRunOnClaude(j, opts, env), // the first dispatch's own predicate
    }).ok
  const briefDir = join(resolveKovoTmpDir(env), 'lease-widen')
  const widenDeps = {
    repo: plan.repoRoot,
    readResult: readJobResult,
    inLease: fileInLease,
    readPrompt: (f: string) => readFileSync(f, 'utf8'),
  }
  const r = await retryLeaseWiden(res.rows, opts, { ...widenDeps, briefDir, lintBrief, rerun, say })
  return r.changed ? { exitCode: finalExitCode(r.rows.map(x => x.exit)), rows: r.rows } : res
}

/** One re-placement of each remote agy row lost to its node (infra exit 75; lib/agy-node-lost-retry.mts). */
async function retryAgyNodeLostRows(
  res: DispatchResult,
  plan: DispatchPlan | null,
  opts: DispatchOpts,
  deps: DispatchDeps,
  { planFor, say, env }: RetryAt,
): Promise<DispatchResult> {
  if (!plan) return res
  const rerun = async (o: DispatchOpts): Promise<LeaseWidenRerun<SettledRow>> => {
    try {
      const row = (await executePlan(planFor(o), o, deps)).rows[0]
      return row ? { kind: 'row', row } : { kind: 'refused', reason: 'retry settled no row' }
    } catch (err) {
      if (!(err instanceof KovoDispatchUsageError)) throw err
      return { kind: 'refused', reason: err.message }
    }
  }
  const refreshOffline = (nodes: readonly string[]) => refreshOfflineAgyNodes({ env, nodes, say })
  const r = await retryAgyNodeLost(res.rows, plan.jobs, opts, { rerun, refreshOffline, say })
  return r.changed ? { exitCode: finalExitCode(r.rows.map(x => x.exit)), rows: r.rows } : res
}

/**
 * Usage-quota lane gate: Claude jobs whose lane the current tier excludes are never spawned and surface as
 * `quota-gated:<tier>` rows (exit WAIT_EXIT_CODE); the admitted jobs are re-planned and run. Non-Claude kinds pass.
 */
export function applyQuotaGate(
  plan: DispatchPlan,
  opts: DispatchOpts,
  {
    env,
    say,
    planFor,
    readQuota = readUsageQuota,
  }: RetryAt & { readonly readQuota?: typeof readUsageQuota },
): { plan: DispatchPlan | null; opts: DispatchOpts; rows: SettledRow[] } {
  const quota = readQuota({ env })
  // Codex / agy jobs spend no Claude quota: never gated by the Claude usage lanes.
  // cyber tiers spend the cyber proxy key, never the Claude subscription windows these lanes meter.
  const unmetered = [OPENCODE_TIER, OPUS_CYBER_MODEL, FABLE_CYBER_MODEL, OPUS_CYBER_56_MODEL]
  const claudeQuota = (j: PlannedJob) =>
    !(LOCAL_CLI_BACKENDS as readonly unknown[]).includes(j.backend) && !unmetered.includes(j.model)
  const refused = plan.jobs.filter(
    j => claudeQuota(j) && !quotaAdmission({ jobKind: j.kind, lane: j.lane, quota }).ok,
  )
  if (refused.length === 0) return { plan, opts, rows: [] }
  const pct = (v: number | null | undefined) => (v == null ? '-' : `${v}%`)
  const rows = refused.map(j => {
    say(
      `[kovo-dispatch] QUOTA_GATED job=${j.stream} kind=${j.kind} lane=${j.lane} tier=${quota.tier} weekly=${pct(quota.weeklyPct)}`,
    )
    return { ...unplacedRow(j), exit: WAIT_EXIT_CODE, detail: `quota-gated:${quota.tier}` }
  })
  const keep = { ...opts, jobs: opts.jobs.filter(j => !refused.some(r => r.stream === j.stream)) }
  return { plan: keep.jobs.length ? planFor(keep) : null, opts: keep, rows }
}

/** codex / agy placement: log each local-CLI job's node, then run the plan (executePlan splits it). */
async function executeLocalOnlySplit(
  plan: DispatchPlan,
  opts: DispatchOpts,
  deps: DispatchDeps,
  say: Say,
): Promise<DispatchResult> {
  for (const j of plan.jobs) {
    const line = codexPlacementLine(j, plan.pool) ?? localCliPlacementLine(j, plan.pool)
    if (line) say(line)
  }
  return executePlan(plan, opts, deps)
}

/** Quota gate + executePlan + the single `<synthetic>` / lease-widened retries + integration-branch landings. */
export async function executeDispatch(
  plan: DispatchPlan,
  opts: DispatchOpts,
  deps: DispatchDeps,
  planFor: PlanFor,
): Promise<DispatchResult> {
  const env = ensureKovoTmpEnv(deps.env ?? process.env)
  const stderr = deps.stderr ?? process.stderr
  const say = (l: string) => stderr.write(`${l}\n`)
  const startedAt = Date.now()
  const quota = applyQuotaGate(plan, opts, { env, say, planFor, readQuota: deps.readUsageQuota })
  // Single owner per stream: every implement dispatch (fresh, resume, repair) runs only under that stream's claim.
  const gate = quota.plan
    ? claimStreamJobs(quota.plan, quota.opts, { planFor, env, say })
    : { ...quota, rows: [], release: undefined }
  let res: DispatchResult
  try {
    res = gate.plan
      ? await executeLocalOnlySplit(gate.plan, gate.opts, deps, say)
      : { exitCode: 0, rows: [] }
    res = await retryTransientSynthetic(res, gate.plan, gate.opts, deps, {
      planFor,
      startedAt,
      say,
      env,
    })
    res = await retryWidenedLeases(res, gate.plan, gate.opts, deps, { planFor, say, env })
    res = await retryAgyNodeLostRows(res, gate.plan, gate.opts, deps, { planFor, say, env })
    res = gate.plan ? await landRowsOnTarget(res, gate.plan, deps, { env, say }) : res
  } finally {
    gate.release?.()
  }
  const rows = [...res.rows, ...gate.rows, ...quota.rows]
  return rows.length > res.rows.length
    ? { exitCode: finalExitCode(rows.map(r => r.exit)), rows }
    : res
}
