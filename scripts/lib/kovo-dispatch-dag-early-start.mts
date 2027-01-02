/**
 * `--dag` early start, the run half: a dependent job starts when its upstreams passed their pre-enqueue check instead of
 * when they landed (rule: kovo-dispatch-dag-early-rule.mts; readiness: kovo-dispatch-dag-order.mts).
 *
 * Every DAG job run holds one `NodeStart`, carried on its dispatch opts (`opts.nodeStart`) through every re-plan and
 * repair of the node:
 *   1. `context`: until the upstreams land, each plan branches from main plus their checked tips (`composeStartBase`).
 *   2. `finishJob`: the worker runs without the on-job-done hook. After it succeeds, the dispatcher waits for the last
 *      upstream to land (a landed retry counts), replays only the job's own change onto that main and only then runs the
 *      real `job-done` hook, so every gate, the lease audit and the reviews see one ordinary branch cut from main. A
 *      conflict settles as the ordinary pre-enqueue conflict row (auto-repair owns it). When an upstream failed for
 *      good, the own change is replayed onto main too, but the job ends skipped.
 *   3. `land`: the one enqueue seam. It publishes a job's checked head to the scheduler while the head waits to land,
 *      unless the job's own diff touches a kernel file or cannot be read. The kernel switches play no part in it.
 * The start is recorded as git refs before the worker runs and until the replay (kovo-dispatch-dag-early-record.mts);
 * no landing route takes the upstreams' code before they landed (unlanded-upstream-guard.mts).
 * A job whose start base cannot be built or recorded, or whose branch already exists, waits for the landings as before.
 */
import { writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { HANDOFF_EXIT_CODE, jobDoneEnv } from '../run-batch-report.mts'
import { runJobDoneHook } from './deliverable-retry-resume.mts'
import { JOB_DONE_RESULT_SCHEMA, type JobDoneResultV1 } from './harness-contracts.mts'
import type { RebaseInput, RebaseVerdict } from './kovo-dispatch-auto-repair.mts'
import {
  clearEarlyStart,
  commitOf,
  markUpstreamsLanded,
  writeEarlyStart,
} from './kovo-dispatch-dag-early-record.mts'
import { composeStartBase, type Git, type Replay } from './kovo-dispatch-dag-early-replay.mts'
import { replayOwnChangeInChild } from './kovo-dispatch-dag-early-replay-child.mts'
import { DAG_SKIPPED, type DagNodeStart, type UpstreamsSettled } from './kovo-dispatch-dag-run.mts'
import { parseJobLog, readJobLog, resolveJobExit } from './kovo-dispatch-job-log.mts'
import { MERGE_FAILED, preEnqueueMerge } from './kovo-dispatch-merge-failure.mts'
import { resolveMergeTrainQueueDir } from './kovo-state-dir.mts'
import { STREAM_BRANCH_PREFIX } from './merge-train-stream-key.mts'
import { preEnqueueStanding } from './pre-enqueue-deferral.mts'
import { conflictFailure } from './pre-enqueue-merged-commit.mts'
import { resolveCommand } from './unlanded-upstream-guard.mts'

const PRE = '[kovo-dispatch]'
const REPLAY_FAULT_DETAIL = 'early-start-replay-failed'
const ABORT_EXIT = 130

type Env = Record<string, string | undefined>
interface NodeOutcome {
  readonly exit: number
  readonly detail: string | null
}
/** The plan fields read / re-based here (kovo-dispatch.mjs buildDispatchPlan). */
interface Plan {
  readonly repoRoot: string
  baseSha: string
  readonly jobs: Array<{
    readonly stream: string
    readonly branch: string
    baseSha: string
    readonly local: { readonly worktree: string }
  }>
}
interface BatchJob {
  readonly name: string
  readonly exit: number | null
  readonly node?: string | null
  readonly logPath?: string | null
}
interface FinishAt {
  readonly plan: Plan
  readonly jobs: readonly BatchJob[]
  readonly ctxFile: string
  readonly ctxJson: { readonly jobs: Record<string, { baseSha: string }> }
  readonly resultsDir: string
  readonly self: string
  readonly env: Env
  readonly stderr: { write: (s: string) => unknown }
  readonly stop: AbortSignal | undefined
}
interface LandRow {
  readonly branch: string
  readonly sha: string | null
}
interface StartDeps {
  readonly repoRoot: string
  readonly git: Git
  readonly say: (line: string) => void
  /** branchKernelScope (kovo-dispatch-kernel-guard.mjs): a kernel diff never releases a dependent early. */
  readonly kernelScope: (at: {
    repoRoot: string
    branch: string
    baseSha: string
    say: (line: string) => void
  }) => { readonly touchesKernel: boolean }
  /** Names the merge-train queue dir whose ledger holds each head's pre-enqueue verdict. */
  readonly env: Env
  readonly now: () => number
}

/** One early start of a node, kept for the whole DAG run (a landed upstream retry can restart the node). */
interface EarlyRecord {
  readonly branch: string
  readonly startBase: string
  readonly upstreams: DagNodeStart['unlanded']
  readonly startedAt: number
  start: DagNodeStart
  outcome: UpstreamsSettled | null
  landedAt: number
  landedMain: string | null
  workerDoneAt: number | null
  /** main the own change was replayed onto; null = the branch still sits on the start base. */
  replayedOnto: string | null
  /** Upstreams whose branch is no longer at the head the job started on. */
  changedUpstreams: readonly string[]
  enqueueLogged: boolean
}

export type OpenedNode =
  | { readonly kind: 'run'; readonly nodeStart: NodeStart }
  | { readonly kind: 'stop'; readonly result: NodeOutcome }

/** Opens the `NodeStart` of each DAG job run; `records` lives as long as the DAG run. */
export function createEarlyStarts(deps: StartDeps) {
  const records = new Map<string, EarlyRecord>()
  const track = (rec: EarlyRecord, start: DagNodeStart) => {
    rec.start = start
    rec.outcome = null
    void start.upstreams.then(o => observe(rec, o, deps))
  }
  const begin = (id: string, stream: string, start: DagNodeStart): EarlyRecord | string => {
    const branch = `${STREAM_BRANCH_PREFIX}${stream}`
    if (commitOf(deps.git, deps.repoRoot, `refs/heads/${branch}`)) return 'branch-exists'
    const tips = start.unlanded.map(u => u.sha)
    const base = composeStartBase(deps.git, deps.repoRoot, tips)
    if (base.kind === 'blocked') return base.why
    const at = { branch, composed: base.sha, upstreams: start.unlanded }
    const recorded = writeEarlyStart(deps.git, deps.repoRoot, at)
    if (recorded.kind === 'failed') return `record-failed:${recorded.why}`
    const { startBase } = recorded
    const upstreams = start.unlanded.map(u => `${u.id}@${u.sha}`).join(',')
    deps.say(`${PRE} DAG_EARLY_START id=${id} upstreams=${upstreams} base=${startBase}`)
    return {
      branch,
      startBase,
      upstreams: start.unlanded,
      startedAt: deps.now(),
      start,
      outcome: null,
      landedAt: 0,
      landedMain: null,
      workerDoneAt: null,
      replayedOnto: null,
      changedUpstreams: [],
      enqueueLogged: false,
    }
  }
  return {
    async open(id: string, stream: string, start: DagNodeStart): Promise<OpenedNode> {
      let rec = records.get(id) ?? null
      if (rec?.replayedOnto) {
        // restarted after its own change was replayed: an ordinary branch of main, whose plan base is main again
        records.delete(id)
        rec = null
      }
      if (!rec && start.unlanded.length) {
        const begun = begin(id, stream, start)
        if (typeof begun === 'string') {
          deps.say(`${PRE} DAG_EARLY_START_WAITS id=${id} reason=${JSON.stringify(begun)}`)
          const o = await start.upstreams
          if (o.kind !== 'landed') return { kind: 'stop', result: unlandedOutcome(o) }
        } else records.set(id, (rec = begun))
      }
      if (rec) track(rec, start)
      return { kind: 'run', nodeStart: new NodeStart(id, start, rec, deps) }
    },
  }
}

/** Note the upstreams' newest state; the first sight of the landing fixes the main the branch is replayed against. */
function observe(rec: EarlyRecord, o: UpstreamsSettled, deps: StartDeps): void {
  if (rec.outcome?.kind === 'landed') return
  rec.outcome = o
  rec.landedAt = deps.now()
  if (o.kind !== 'landed') return
  const { git, repoRoot, say } = deps
  rec.landedMain = commitOf(git, repoRoot, 'refs/heads/main')
  if (!rec.landedMain || rec.replayedOnto) return
  const failed = markUpstreamsLanded(git, repoRoot, rec.branch, rec.landedMain)
  // Without it a later replay leaves the upstream content out all the same; it only may report more conflicts.
  if (failed !== null) say(`${PRE} DAG_EARLY_LANDED_UNRECORDED branch=${rec.branch} ${failed}`)
}

function unlandedOutcome(o: Exclude<UpstreamsSettled, { kind: 'landed' }>): NodeOutcome {
  switch (o.kind) {
    case 'failed':
      return { exit: 1, detail: DAG_SKIPPED }
    case 'aborted':
      return { exit: ABORT_EXIT, detail: 'aborted' }
    default:
      return assertNever(o)
  }
}

function assertNever(x: never): never {
  throw new Error(`unhandled upstream outcome: ${JSON.stringify(x)}`)
}

function passedCheck(env: Env, branch: string, sha: string): boolean {
  const standing = preEnqueueStanding(resolveMergeTrainQueueDir(env), branch, sha)
  return standing.kind === 'admitted' && standing.fact.kind === 'verified'
}

const blockedText = (r: Exclude<Replay, { kind: 'replayed' }>): string =>
  r.kind === 'fault'
    ? r.detail
    : `conflict: ${r.files.join(' ')}${r.unresolved === null ? '' : ` (${r.unresolved})`}`

export class NodeStart {
  readonly #id: string
  readonly #start: DagNodeStart
  readonly #rec: EarlyRecord | null
  readonly #deps: StartDeps

  constructor(id: string, start: DagNodeStart, rec: EarlyRecord | null, deps: StartDeps) {
    this.#id = id
    this.#start = start
    this.#rec = rec
    this.#deps = deps
  }

  /**
   * The repo context a plan of this node is cut from: the start base until every upstream landed. The start base is
   * also what the branch lands on (main plus the upstream heads), so upstream files never read as its own diff.
   */
  context<C extends { readonly headSha: string; readonly landingSha: string | null }>(ctx: C): C {
    const rec = this.#rec
    if (!rec || rec.outcome?.kind === 'landed') return ctx
    return { ...ctx, headSha: rec.startBase, landingSha: rec.startBase }
  }

  /** The node's plan with the base its branch really has (the main its own change was replayed onto). */
  settledPlan<P extends { readonly baseSha: string }>(plan: P): P {
    const base = this.#rec?.replayedOnto
    return base ? { ...plan, baseSha: base } : plan
  }

  /** The branch may still sit on the start base: the worker runs hook-less and `finishJob` runs job-done. */
  defersJobDone(): boolean {
    return this.#rec !== null && this.#rec.replayedOnto === null
  }

  /** After the worker: wait for the landings, replay the own change, then run job-done (or write its result). */
  async finishJob(at: FinishAt): Promise<void> {
    const rec = this.#rec
    if (!rec) throw new Error(`finishJob(${this.#id}): not started early`)
    for (const bj of at.jobs) {
      const log = readJobLog(bj.logPath)
      const { exit } = resolveJobExit(bj.exit ?? 1, log)
      rec.workerDoneAt ??= this.#deps.now()
      // A failed worker reaches no landing gate: job-done only preserves it. An override receipt names the worker's
      // own head and is preserved for review, never enqueued.
      const overridden = log.kind === 'text' && parseJobLog(log.text).gateOverrideRaw !== null
      // A committed handoff (42) may still be salvaged into the landing gates.
      const gated = (exit === 0 || exit === HANDOFF_EXIT_CODE) && !overridden
      const refused = gated ? await this.#replay(rec, at.plan, bj, exit) : null
      if (refused === 'worker-exit') continue // no result: the dispatcher settles the worker's own exit
      if (refused) {
        writeFileSync(join(at.resultsDir, `${bj.name}.json`), JSON.stringify(refused))
        continue
      }
      const job = at.ctxJson.jobs[bj.name]
      if (rec.replayedOnto && job) job.baseSha = rec.replayedOnto
      const hook = { ...at, repoRoot: at.plan.repoRoot }
      const ended = {
        name: bj.name,
        exit: bj.exit ?? 1,
        logPath: bj.logPath ?? '',
        ...(bj.node ? { node: bj.node } : {}),
      }
      const jobEnv = jobDoneEnv(ended, at.env)
      await runJobDoneHook(hook, jobEnv, [])
    }
  }

  /** null = replayed (run job-done); else the job-done result that settles the job without any gate or enqueue. */
  async #replay(
    rec: EarlyRecord,
    plan: Plan,
    bj: BatchJob,
    exit: number,
  ): Promise<JobDoneResultV1 | 'worker-exit' | null> {
    const refuse = (r: NodeOutcome, merge: JobDoneResultV1['merge'] = null): JobDoneResultV1 => ({
      schema: JOB_DONE_RESULT_SCHEMA,
      stream: bj.name,
      node: bj.node || 'local',
      ...r,
      out: null,
      merge,
      worktree: null,
      handoffPath: null,
    })
    const outcome = await rec.start.upstreams // read now: a retry may have landed since an earlier failure
    observe(rec, outcome, this.#deps)
    const job = plan.jobs.find(j => j.stream === bj.name)
    if (!job) throw new Error(`finishJob(${this.#id}): ${bj.name} is not in the plan`)
    if (outcome.kind === 'failed') {
      const note = await this.#keepOwnChange(rec, job.local.worktree)
      return refuse({ exit: 1, detail: `${DAG_SKIPPED}: ${note}` })
    }
    if (outcome.kind !== 'landed') return refuse(unlandedOutcome(outcome))
    const r = await this.#replayBranch(rec, job.local.worktree)
    if (r.kind === 'replayed') {
      plan.baseSha = r.base
      job.baseSha = r.base
      return null
    }
    const why = blockedText(r)
    this.#deps.say(`${PRE} DAG_EARLY_REPLAY_BLOCKED id=${this.#id} ${why}`)
    if (exit !== 0) return 'worker-exit'
    if (r.kind === 'fault') return refuse({ exit: 1, detail: REPLAY_FAULT_DETAIL })
    const conflict = {
      ok: false as const,
      ...conflictFailure(r.base, r.files, r.unresolved),
      elapsedMs: 0,
      selected: 0,
      deferredBuild: 0,
      selection: 'early-start-replay',
    }
    return refuse({ exit: 1, detail: MERGE_FAILED }, preEnqueueMerge(bj.name, conflict))
  }

  /** An upstream failed for good: leave the job's branch holding only its own change on main, or say why it does not. */
  async #keepOwnChange(rec: EarlyRecord, worktree: string): Promise<string> {
    const r = await this.#replayBranch(rec, worktree)
    if (r.kind === 'replayed') {
      this.#deps.say(`${PRE} DAG_EARLY_KEPT id=${this.#id} branch=${rec.branch} main=${r.base}`)
      return `own change kept on main ${r.base.slice(0, 12)}`
    }
    const why = blockedText(r)
    const fix = resolveCommand(this.#deps.repoRoot, rec.branch)
    this.#deps.say(
      `${PRE} DAG_EARLY_UNRESOLVED id=${this.#id} branch=${rec.branch} start_base=${rec.startBase} ${why} fix: ${fix}`,
    )
    return `branch still holds upstream code; fix: ${fix} (${why})`
  }

  async #replayBranch(rec: EarlyRecord, worktree: string): Promise<Replay> {
    const { git, repoRoot, env, say } = this.#deps
    const { branch, startBase, landedMain } = rec
    const at = { repoRoot, branch, worktree, startBase, landedMain, ownBase: null }
    const r = await replayOwnChangeInChild(at, env, say)
    if (r.kind !== 'replayed') return r
    const stuck = clearEarlyStart(git, repoRoot, branch)
    if (stuck !== null) return { kind: 'fault', detail: `record-kept: ${stuck}` }
    rec.replayedOnto = r.base
    rec.changedUpstreams = rec.upstreams
      .filter(u => commitOf(git, repoRoot, `refs/heads/${u.branch}`) !== u.sha)
      .map(u => u.id)
    return r
  }

  /**
   * The auto-repair rebase of this node. A branch still on its start base is never handed to a plain rebase (it would
   * replay the upstream commits) nor re-merged unchecked: the repair worker resolves the conflict and its own job-done
   * run then replays and gates the result.
   */
  repairRebase(rebase: (at: RebaseInput) => RebaseVerdict | Promise<RebaseVerdict>) {
    return async (at: RebaseInput): Promise<RebaseVerdict> => {
      const rec = this.#rec
      if (!rec || rec.replayedOnto) return rebase(at)
      const note =
        `the branch was started from upstream commits (${rec.startBase}) that changed before they landed; your own ` +
        `change is \`git diff ${rec.startBase} ${at.branch}\`, and main's version wins in every hunk outside it`
      const head = commitOf(this.#deps.git, at.repoRoot, `refs/heads/${at.branch}`)
      return { ok: false, conflict: true, note, head }
    }
  }

  /**
   * Enqueue one gated branch and wait for its landing. Only a head with a ledgered pre-enqueue PASS releases a dependent
   * (a check deferred to the merge gate reached no verdict).
   */
  async land<M extends { readonly exit: number }>(
    row: LandRow,
    plan: Pick<Plan, 'baseSha'>,
    enqueue: () => Promise<M>,
  ): Promise<M> {
    const { say, kernelScope, repoRoot, env } = this.#deps
    const rec = this.#rec
    if (rec && !rec.enqueueLogged) {
      rec.enqueueLogged = true
      // The start moved forward by the landing wait; the finish by no more than the worker's own run.
      const ahead = Math.min(rec.landedAt, rec.workerDoneAt ?? rec.landedAt) - rec.startedAt
      const minutes = (Math.max(0, ahead) / 60_000).toFixed(1)
      const changed = rec.changedUpstreams.join(',') || 'none'
      say(
        `${PRE} DAG_EARLY_ENQUEUED id=${this.#id} minutes_saved=${minutes} upstream_changed=${changed}`,
      )
    }
    const { branch, sha } = row
    const scope = { repoRoot, branch, baseSha: plan.baseSha, say }
    if (rec || sha === null || !passedCheck(env, branch, sha)) return enqueue()
    if (kernelScope(scope).touchesKernel) return enqueue()
    this.#start.setChecked({ branch, sha })
    let landed = false
    try {
      const merge = await enqueue()
      landed = merge.exit === 0
      return merge
    } finally {
      if (!landed) this.#start.setChecked(null) // bounced: a repaired head re-earns its check
    }
  }
}
