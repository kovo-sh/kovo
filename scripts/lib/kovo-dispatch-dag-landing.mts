/**
 * Merge and landing helpers of the `--dag` runner (kovo-dispatch-dag.mjs `runDagDispatch`): the off-loop merge-stream
 * re-merge, the landed-upstream mark, a node's target refusal and the post-green requeue of the integration targets.
 */
import type { ChildProcess } from 'node:child_process'
import { branchLandedOnMainline } from './kovo-dispatch-dag-landed.mts'
import {
  type TargetRequeueIo,
  defaultTargetRequeueDeps,
  requeueTargetHeadsSafely,
} from './kovo-dispatch-dag-requeue.mts'
import {
  type DagTargetCliOpts,
  dagNodeTargetProblem,
  effectiveNodeTarget,
} from './kovo-dispatch-dag-targets.mts'
import { spawnCollect } from './kovo-dispatch-merge-spawn.mts'
import {
  type MergeStreamOutcome,
  MERGE_LOCK_POLL_MS,
  MERGE_LOCK_TIMEOUT_MS,
  mergeStreamOutcome,
  mergeStreamSpawnArgs,
} from './kovo-dispatch-results.mjs'
import { STREAM_BRANCH_PREFIX } from './merge-train-stream-key.mts'

type Say = (line: string) => void
type TargetNode = Parameters<typeof dagNodeTargetProblem>[1][number]
type DagTargetOpts = DagTargetCliOpts & { readonly dag: readonly TargetNode[] }
interface OffLoopDeps {
  readonly repoRoot: string
  readonly env: NodeJS.ProcessEnv
  readonly say: Say
  readonly abort: { readonly children: Set<ChildProcess> }
  /** What MERGE_START names instead of `branch=<branch>`. */
  readonly label?: string
}
interface LandingPlan {
  readonly repoRoot?: string
  readonly baseSha?: string
  readonly jobs?: readonly { readonly branch?: string | null }[]
}

/**
 * One `merge-stream.sh <branch>` run (the `--target-branch` re-merge, a `--promote-main`) as an ASYNC child in its own process
 * group: the dispatcher's event loop (pool-lease heartbeats, SIGTERM) keeps running for the whole gate, and the
 * child joins `abort.children` so a DAG abort kills its group. The finished result is parsed by the ONE
 * merge-stream outcome path (`mergeStreamOutcome`, fed by the shared async collector `spawnCollect`).
 * The child contends for the merge lock like any peer: it never receives a lease (sibling DAG chains share this pid).
 */
export async function runMergeStreamOffLoop(
  branch: string,
  { repoRoot, env, say, abort, label }: OffLoopDeps,
): Promise<MergeStreamOutcome> {
  const [file, args, opts] = mergeStreamSpawnArgs(branch, { repoRoot, env, say, label })
  let child: ChildProcess | null = null
  const onChild = (c: ChildProcess) => abort.children.add((child = c))
  const r = await spawnCollect(file, args, { ...opts, detached: true, onChild })
  abort.children.delete(child!)
  return mergeStreamOutcome(branch, r, { env, say })
}

/** A failed node whose branch already landed on the mainline still satisfies its `dependsOn` dependents. */
export function markMainlineLanding<R extends { readonly exit: number }>(
  r: R,
  node: { readonly id: string },
  plan: LandingPlan | null | undefined,
  row: { readonly branch?: string | null } | undefined,
  say: Say,
): R | (R & { readonly landedOnMainline: true }) {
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
export function nodeTargetRefusal(opts: DagTargetOpts, node: TargetNode): string | null {
  const branchesOnly = opts.dag.map(n => (n === node ? n : { id: n.id, kind: n.kind, job: n.job }))
  return dagNodeTargetProblem(opts, branchesOnly, STREAM_BRANCH_PREFIX)
}

/**
 * A green DAG's unpromoted integration targets re-enter the merge train: each target's failed ticket takes the head
 * the DAG left (merge-train-requeue-moved-head.mts; a promoted target landed through `--promote-main` instead).
 */
export async function requeueTargetHeads(opts: DagTargetOpts, io: TargetRequeueIo): Promise<void> {
  const effective = opts.dag.filter(n => n.kind === 'job').map(n => effectiveNodeTarget(opts, n))
  const refs = new Set(
    effective.filter(t => t.targetBranch && !t.promoteMain).map(t => t.targetBranch as string),
  )
  if (refs.size === 0) return
  // A green DAG stays green: per-target failures are retried (busy flock) or ledgered (kovo-dispatch-dag-requeue.mts).
  const budget = { lockTimeoutMs: MERGE_LOCK_TIMEOUT_MS, lockPollMs: MERGE_LOCK_POLL_MS }
  await requeueTargetHeadsSafely(refs, io, await defaultTargetRequeueDeps(budget))
}
