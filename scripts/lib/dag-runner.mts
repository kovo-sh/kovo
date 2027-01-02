/**
 * `--dag` early node-failure alert + one bounded salvage (RECALL-GT-TURBO C, turbo-c-early-node-fail-salvage).
 *
 * The moment a DAG node settles failed (before its sibling nodes finish), `onDagNodeFailed` checks whether anything
 * waits on it: its transitive `dependsOn` dependents in this run, or a pending node of ANY live `--dag` run (alive PID,
 * not closed) that waits on its branch via `afterBranches` / `--after-branch`. When something does, it emits ONE
 * structured `DAG_NODE_FAIL_EARLY` line and appends one JSON record to `<state>/dag-early-failures.jsonl` (a single
 * O_APPEND write: dir 0700, file 0600) carrying `{ runId, jobId, branch, sha, reason, commitsAhead, downstreamCount,
 * at }`, instead of the failure surfacing only in the final DAG summary after every unrelated sibling settled.
 *
 * An infra-fault `retry` (below) runs for every job, with or without anything waiting on it; only the alert needs a waiter.
 *
 * Then ONE bounded salvage: only when the branch carries own commits (`commitsAhead > 0`, read from git, never the
 * row) AND the failure is a transient merge outcome with no verdict (`merge-unsettled`). A `merge-failed` row is never
 * salvaged here: its retry policy has ONE owner, `runAutoRepair` (repairMergeFailedRow), which already re-merged an
 * unrelated flake once, rebased conflict / base-moved, redispatched fast-test, or stopped on purpose (incl.
 * `--auto-repair 0`); a row that is still merge-failed carries that owner's final verdict (pmr-850accdbf50f). A lease
 * violation, a red main, a train-owned / dropped ticket, an unknown commit count and every other shape is never
 * salvaged either (fail closed: the dependents skip exactly as before). The salvage is the caller's `land()` thunk:
 * one landing through the run's lease gate; a green landing turns the node `ok` so its dependents launch.
 *
 * A `preflight-infra-fault` row (the worker exited 0 and the job-done preflight gate / repair session faulted on pool
 * placement / saturation / transport: no verdict on the head) is a `retry` of the SAME one landing when the branch
 * carries own commits: `land()` re-enqueues the already-pulled tip with `preflightVerified: false`, so the merge train
 * re-runs the preflight review + merged-tree gate on it (never the LLM coding session). A held node and a
 * `--target-branch` node have no train: their `land` IS `resumeJobDone` (the resumed job-done chain, then for a target
 * node its fast-merge + own promotion; a held branch stays where it is), whose `{ exit, detail }` is the node's verdict
 * exactly like the deliverable retry below. `PREFLIGHT_INFRA_SALVAGE_RETRY` tags it in telemetry. Every preflight
 * VERDICT (`preflight-review-failed`, gate failed, unattested head) stays skip.
 *
 * A `deliverable-check-infra-fault` row (the host deliverable gate named no verdict: saturated pool, checker exit 75 / 2,
 * timeout) is a `retry` of the WHOLE job-done chain, never a bare landing: every gate after the deliverable check
 * (sniper, Proof-GT, pre-gate oxfmt, R3-05, pre-enqueue) was skipped by the fault, so `resumeJobDone()` re-runs
 * job-done from the deliverable step (an async child, off the leader's event loop) and settles its row through the
 * first-pass landing path. A checker FAIL, a gate failure, a second fault, or no resume wired keeps the node failed
 * (`DELIVERABLE_INFRA_SALVAGE_RETRY` tags it).
 */
import { appendFileSync, mkdirSync } from 'node:fs'
import { join } from 'node:path'
import { DELIVERABLE_CHECK_INFRA_FAULT_DETAIL } from './host-deliverable-gate.mts'
import type { GitRun } from './landed-on-main.mts'
import { streamKeyOf } from './merge-train-stream-key.mts'
import { ownerAlive } from './boot-safe-lock.mts'
import { isLiveOpenRun, readDagRuns } from './dag-run-dir-reap.mts'
import { resolveKovoStateDir } from './kovo-state-dir.mts'

type Env = Record<string, string | undefined>

export const DAG_NODE_FAIL_EARLY = 'DAG_NODE_FAIL_EARLY'
export const DAG_EARLY_FAILURES_FILE = 'dag-early-failures.jsonl'
/** Row detail of a re-merge that ended with no verdict (merge lock busy / base moved): transient by construction. */
const MERGE_UNSETTLED = 'merge-unsettled'
const MERGE_FAILED = 'merge-failed'
/** Row detail of a job-done preflight whose gate / repair session faulted (kovo-dispatch-preflight-review.mjs). */
export const PREFLIGHT_INFRA_FAULT = 'preflight-infra-fault'
const PREFLIGHT_INFRA_SALVAGE_RETRY = 'PREFLIGHT_INFRA_SALVAGE_RETRY'
const DELIVERABLE_INFRA_SALVAGE_RETRY = 'DELIVERABLE_INFRA_SALVAGE_RETRY'
const PRE = '[kovo-dispatch]'

/** The DAG edge view: a node and the upstream ids it strictly `dependsOn`. */
export interface EarlyFailNode {
  readonly id: string
  readonly dependsOn: readonly string[]
}

/** The shared merge classifier's verdict for a merge-failed row (`classifyMergeResult`). */
export interface MergeVerdict {
  readonly repairable: boolean
  readonly reason: string
}

/** A settled failed node as runDagDispatch hands it over. */
export interface NodeFailure {
  readonly exit: number
  readonly detail: string | null
  /** The node's `agents/<stream>` branch; null for `cmd` nodes and nodes that never cut one. */
  readonly branch: string | null
  /** The plan base the branch forked from (commitsAhead base); null = unknown (salvage fails closed). */
  readonly baseSha: string | null
  /** The node's branch already landed on a trusted mainline: its dependents run, nothing to alert. */
  readonly landedOnMainline: boolean
  /** Lazily classify a `merge-failed` row (git diff for kernel scope); null when the row has no merge result. */
  readonly verdict: (() => MergeVerdict) | null
  /**
   * ONE landing of the unchanged branch through the run's lease gate; null = nothing can land (cmd / no row). A held
   * node (never on main) and a `--target-branch` node pass `resumeJobDone` itself (same reference): only the resumed
   * chain knows whether and where they land.
   */
  readonly land: (() => Promise<{ exit: number; detail: string | null }>) | null
  /**
   * An infra-fault retry: re-run job-done from the deliverable step (every later gate included) and land its
   * row through the first-pass landing path; resolves the settled row. null = unwired (the retry fails closed).
   */
  readonly resumeJobDone: (() => Promise<{ exit: number; detail: string | null }>) | null
}

export type SalvageDecision =
  | { readonly kind: 'salvage'; readonly reason: string }
  /** A no-verdict post-agent preflight fault: the one landing re-runs preflight + enqueue on the pulled tip. */
  | { readonly kind: 'retry'; readonly reason: string }
  | { readonly kind: 'skip'; readonly reason: string }

export interface EarlyFailureRecord {
  readonly runId: string | null
  readonly jobId: string
  readonly branch: string | null
  readonly sha: string | null
  readonly reason: string
  readonly commitsAhead: number | null
  readonly downstreamCount: number
  readonly at: string
}

/** Every node that transitively `dependsOn` `id` (never `id` itself). */
export function downstreamDependents(nodes: readonly EarlyFailNode[], id: string): string[] {
  const out = new Set<string>()
  const frontier = [id]
  while (frontier.length) {
    const up = frontier.pop() as string
    for (const n of nodes) {
      if (out.has(n.id) || n.id === id || !n.dependsOn.includes(up)) continue
      out.add(n.id)
      frontier.push(n.id)
    }
  }
  return [...out]
}

/** One pending node of a live `--dag` run that waits on a branch via `afterBranches`. */
export interface AfterBranchWaiter {
  readonly runId: string
  readonly id: string
}

interface InboxModule {
  dagRunsDir(env: Env): string
}

/**
 * Pending nodes of live (boot-safe owner alive, unclosed) `--dag` runs whose `afterBranches` name `branch`. Loaded lazily: the
 * inbox module top-level-awaits kovo-dispatch-dag.mjs, which imports this one (a static edge deadlocks evaluation).
 */
export async function afterBranchWaiters(
  branch: string,
  { env, say }: { env: Env; say: (line: string) => void },
): Promise<AfterBranchWaiter[]> {
  const inbox = (await import(
    new URL('./kovo-dispatch-dag-inbox.mts', import.meta.url).href
  )) as InboxModule
  const key = streamKeyOf(branch)
  const out: AfterBranchWaiter[] = []
  for (const e of readDagRuns(inbox.dagRunsDir(env), ownerAlive)) {
    if (e.kind === 'unjudgeable')
      say(`${PRE} DAG_EARLY_FAIL_RUN_UNREADABLE run=${e.name} why=${JSON.stringify(e.why)}`)
    if (!isLiveOpenRun(e)) continue // abandoned (owner dead), unreadable, closed or dead: no waiter
    const { meta } = e
    for (const n of meta.nodes) {
      if (n.status !== 'pending') continue
      if (n.afterBranches.some(b => streamKeyOf(b) === key))
        out.push({ runId: meta.runId, id: n.id })
    }
  }
  return out
}

/** `{ sha, commitsAhead }` of `branch` from git (wire fact); either is null when git cannot answer. */
export function branchFacts(
  git: GitRun,
  branch: string | null,
  baseSha: string | null,
): { sha: string | null; commitsAhead: number | null } {
  if (!branch) return { sha: null, commitsAhead: null }
  const tip = git([
    'rev-parse',
    '--verify',
    '--quiet',
    '--end-of-options',
    `refs/heads/${branch}^{commit}`,
  ])
  const sha = tip.status === 0 ? tip.stdout.trim() || null : null
  if (!sha || !baseSha) return { sha, commitsAhead: null }
  const count = git(['rev-list', '--count', `${baseSha}..${sha}`])
  const n = count.status === 0 ? Number.parseInt(count.stdout.trim(), 10) : Number.NaN
  return { sha, commitsAhead: Number.isInteger(n) ? n : null }
}

/** The failure reason recorded: the row detail, narrowed by the shared classifier for a merge-failed row. */
export function failureReason(
  f: Pick<NodeFailure, 'detail' | 'exit'>,
  verdict: MergeVerdict | null,
): string {
  const detail = f.detail ?? `exit-${f.exit}`
  return verdict ? `${detail}:${verdict.reason}` : detail
}

/**
 * Whether ONE immediate salvage landing may run (fail closed on every unknown). Only a no-verdict `merge-unsettled`
 * row qualifies: a `merge-failed` row already went through its sole retry owner, runAutoRepair, and is final here.
 */
export function salvageDecision(
  f: Pick<NodeFailure, 'detail' | 'land'>,
  commitsAhead: number | null,
): SalvageDecision {
  if (!f.land) return { kind: 'skip', reason: 'nothing-to-land' }
  if (commitsAhead === null) return { kind: 'skip', reason: 'commits-ahead-unknown' }
  if (commitsAhead <= 0) return { kind: 'skip', reason: 'no-own-commits' }
  if (f.detail === MERGE_UNSETTLED) return { kind: 'salvage', reason: 'transient-merge' }
  if (f.detail === PREFLIGHT_INFRA_FAULT)
    return { kind: 'retry', reason: `transient:${PREFLIGHT_INFRA_FAULT}` }
  if (f.detail === DELIVERABLE_CHECK_INFRA_FAULT_DETAIL)
    return { kind: 'retry', reason: `transient:${DELIVERABLE_CHECK_INFRA_FAULT_DETAIL}` }
  if (f.detail === MERGE_FAILED) return { kind: 'skip', reason: 'auto-repair-owned' }
  return { kind: 'skip', reason: `not-transient:${f.detail ?? 'none'}` }
}

/** The ONE append of `<state>/dag-early-failures.jsonl`: null, or the write error (a ledger failure never throws). */
export function appendEarlyFailure(stateDir: string, rec: EarlyFailureRecord): string | null {
  try {
    mkdirSync(stateDir, { recursive: true, mode: 0o700 })
    appendFileSync(join(stateDir, DAG_EARLY_FAILURES_FILE), `${JSON.stringify(rec)}\n`, {
      mode: 0o600,
      flag: 'a',
    })
    return null
  } catch (err) {
    return (err as NodeJS.ErrnoException)?.code || String((err as Error)?.message ?? err)
  }
}

export interface EarlyFailDeps {
  readonly nodes: readonly EarlyFailNode[]
  readonly runId: () => string | null
  readonly git: GitRun
  readonly env: Env
  readonly say: (line: string) => void
  readonly now?: () => number
}

/** The node's result after the early-failure hook: unchanged, or `ok` when the one salvage landing went green. */
export interface SalvageOutcome {
  readonly exit: number
  readonly detail: string | null
  readonly salvaged: boolean
}

/**
 * The node result runDagDispatch publishes after the early-failure hook: the salvage landing's green, else the hook's
 * `{ exit, detail }` verbatim (a deliverable recheck FAIL is the branch's exit-1 verdict, never the stale infra fault).
 */
export function settleNodeResult<R extends { readonly exit: number }>(
  r: R,
  out: SalvageOutcome,
): R & { exit: number; detail: string | null; salvaged?: true } {
  return out.salvaged
    ? { ...r, exit: 0, detail: null, salvaged: true }
    : { ...r, exit: out.exit, detail: out.detail }
}

/** The DAG_NODE_FAIL_EARLY line and ledger row of a failed node that something waits on. */
function alertEarlyFailure(
  rec: EarlyFailureRecord,
  afterBranchWaiterCount: number,
  decision: SalvageDecision,
  { env, say }: Pick<EarlyFailDeps, 'env' | 'say'>,
): void {
  const { runId, jobId, branch, sha, commitsAhead } = rec
  say(
    `${PRE} ${DAG_NODE_FAIL_EARLY} run_id=${runId ?? '-'} id=${jobId} branch=${branch ?? '-'} ` +
      `sha=${sha?.slice(0, 12) ?? '-'} reason=${JSON.stringify(rec.reason)} commits_ahead=${commitsAhead ?? '-'} ` +
      `downstream=${rec.downstreamCount} after_branch_waiters=${afterBranchWaiterCount} ` +
      `salvage=${decision.kind}:${decision.reason}`,
  )
  const ledgerErr = appendEarlyFailure(resolveKovoStateDir(env), rec)
  if (ledgerErr) say(`${PRE} DAG_EARLY_FAIL_LEDGER_FAILED id=${jobId} error=${ledgerErr}`)
}

/**
 * Early-failure hook for one failed node (runDagDispatch calls it before the node's result is published). Returns
 * the node's final `{ exit, detail, salvaged }`.
 */
export async function onDagNodeFailed(
  jobId: string,
  f: NodeFailure,
  deps: EarlyFailDeps,
): Promise<SalvageOutcome> {
  const { env, say } = deps
  const unchanged: SalvageOutcome = { exit: f.exit, detail: f.detail, salvaged: false }
  if (f.landedOnMainline) return unchanged // DAG_UPSTREAM_LANDED: dependents run on the landed code
  const dependents = downstreamDependents(deps.nodes, jobId)
  const runId = deps.runId()
  let waiters: AfterBranchWaiter[] = []
  if (f.branch) {
    try {
      waiters = await afterBranchWaiters(f.branch, { env, say })
    } catch (err) {
      say(
        `${PRE} DAG_EARLY_FAIL_WAITERS_UNREADABLE id=${jobId} ${String((err as Error)?.message ?? err)}`,
      )
    }
  }
  const own = new Set(dependents)
  const foreign = waiters.filter(w => w.runId !== runId || !own.has(w.id))
  const downstreamCount = dependents.length + foreign.length
  const noVerdict =
    f.detail === PREFLIGHT_INFRA_FAULT || f.detail === DELIVERABLE_CHECK_INFRA_FAULT_DETAIL
  if (downstreamCount === 0 && !noVerdict) return unchanged
  const { sha, commitsAhead } = branchFacts(deps.git, f.branch, f.baseSha)
  let verdict: MergeVerdict | null = null
  if (f.verdict && f.detail === MERGE_FAILED) {
    try {
      verdict = f.verdict()
    } catch (err) {
      say(
        `${PRE} DAG_EARLY_FAIL_VERDICT_UNKNOWN id=${jobId} ${String((err as Error)?.message ?? err)}`,
      )
    }
  }
  const reason = failureReason(f, verdict)
  const decision = salvageDecision(f, commitsAhead)
  const at = new Date((deps.now ?? Date.now)()).toISOString()
  const rec: EarlyFailureRecord = {
    runId,
    jobId,
    branch: f.branch,
    sha,
    reason,
    commitsAhead,
    downstreamCount,
    at,
  }
  // The alert is for whoever waits on the node: a retry nobody waits for has its own log line below.
  if (downstreamCount > 0) alertEarlyFailure(rec, foreign.length, decision, { env, say })
  if (decision.kind === 'skip' || !f.land) return unchanged
  const resumes = f.detail === DELIVERABLE_CHECK_INFRA_FAULT_DETAIL || f.land === f.resumeJobDone
  if (decision.kind === 'retry' && resumes)
    return resumeJobDoneRetry(jobId, f, { sha, commitsAhead }, say)
  if (decision.kind === 'retry')
    say(
      `${PRE} ${PREFLIGHT_INFRA_SALVAGE_RETRY} id=${jobId} branch=${f.branch} sha=${sha?.slice(0, 12) ?? '-'} ` +
        `commits_ahead=${commitsAhead} (re-land the pulled tip: preflight + landing gates re-run, no LLM session)`,
    )
  say(`${PRE} DAG_NODE_SALVAGE_START id=${jobId} branch=${f.branch} reason=${decision.reason}`)
  let landed: { exit: number; detail: string | null }
  try {
    landed = await f.land()
  } catch (err) {
    say(`${PRE} DAG_NODE_SALVAGE_ERROR id=${jobId} ${String((err as Error)?.message ?? err)}`)
    return unchanged
  }
  say(`${PRE} DAG_NODE_SALVAGE_DONE id=${jobId} exit=${landed.exit} detail=${landed.detail ?? '-'}`)
  if (landed.exit === 0) return { exit: 0, detail: null, salvaged: true }
  return unchanged
}

/**
 * The deliverable (or target-node preflight) infra-fault retry: job-done resumes at the deliverable step and its row
 * settles through the first-pass landing path. Its `{ exit, detail }` is the node's verdict verbatim (a checker FAIL or a later gate's
 * failure is the branch's verdict; a second fault keeps the no-verdict infra exit); exit 0 = landed.
 */
async function resumeJobDoneRetry(
  jobId: string,
  f: NodeFailure,
  facts: { sha: string | null; commitsAhead: number | null },
  say: (line: string) => void,
): Promise<SalvageOutcome> {
  const name =
    f.detail === PREFLIGHT_INFRA_FAULT
      ? PREFLIGHT_INFRA_SALVAGE_RETRY
      : DELIVERABLE_INFRA_SALVAGE_RETRY
  const tag = `${PRE} ${name} id=${jobId} branch=${f.branch}`
  if (!f.resumeJobDone) {
    say(
      `${tag} skipped=resume-unwired (fail closed: never land a tip whose job-done gates did not run)`,
    )
    return { exit: f.exit, detail: f.detail, salvaged: false }
  }
  say(
    `${tag} sha=${facts.sha?.slice(0, 12) ?? '-'} commits_ahead=${facts.commitsAhead} ` +
      `(job-done resumed at the deliverable check: every later gate + the landing re-run, no LLM session)`,
  )
  let r: { exit: number; detail: string | null }
  try {
    r = await f.resumeJobDone()
  } catch (err) {
    say(`${tag} error=${JSON.stringify(String((err as Error)?.message ?? err))}`)
    return { exit: f.exit, detail: f.detail, salvaged: false }
  }
  say(`${tag} exit=${r.exit} detail=${r.detail ?? '-'}`)
  return r.exit === 0 ? { exit: 0, detail: null, salvaged: true } : { ...r, salvaged: false }
}
