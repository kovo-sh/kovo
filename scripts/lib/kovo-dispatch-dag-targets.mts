/**
 * Per-node integration-branch targets for `kovo-dispatch --dag` (KILL-USELESS-WAKEUPS a).
 *
 * A DAG node may carry its own `targetBranch` / `promoteMain`, so `main`-bound Wave 0 jobs and
 * `agents/<cutover>`-bound Wave 2 jobs live in ONE manifest (one tracked dispatch process). Unset node fields fall
 * back to the CLI-level `--target-branch` / `--promote-main`; a manifest with no node target behaves exactly like
 * before. A TARGET_SYNC conflict always runs the bounded resolver (kovo-dispatch-target-branch.mts), so no node opts in.
 *
 * Validation is split: `parseDagNodeTarget` checks the node's own shape at manifest parse time, and
 * `dagNodeTargetProblem` checks the EFFECTIVE (node over CLI) combination once the CLI flags are known.
 * The runner (`runDagDispatch`) syncs a node's own target before it plans (`ensure`) and promotes it after a
 * green finish (`promote`), both through the host's single authoritative target primitives.
 */
import type { ChildProcess } from 'node:child_process'

export const DAG_TARGET_KEYS = Object.freeze(['targetBranch', 'promoteMain'] as const)

export interface DagNodeTarget {
  readonly targetBranch?: string
  readonly promoteMain?: boolean
}

export interface DagTargetCliOpts {
  readonly targetBranch: string | null
  readonly promoteMain: boolean
  readonly noTargetSync?: boolean
  readonly autoMerge: boolean
}

interface DagTargetNode extends DagNodeTarget {
  readonly id: string
  readonly kind: 'job' | 'cmd'
  readonly autoMerge?: boolean
  readonly job?: { readonly stream: string; readonly mode: string }
}

type UsageErrorCtor = new (message: string) => Error

/** Effective target fields for one node: its own value wins, else the CLI-level flag. */
export interface EffectiveNodeTarget {
  readonly targetBranch: string | null
  readonly promoteMain: boolean
}

/** Validate a node's own target keys (shape only) -> the fields to spread onto the parsed node. */
export function parseDagNodeTarget(
  raw: Readonly<Record<string, unknown>>,
  where: string,
  deps: {
    readonly UsageError: UsageErrorCtor
    readonly targetBranchProblem: (ref: unknown) => string | null
    readonly isCmd: boolean
    readonly mode: string | null
  },
): DagNodeTarget {
  const { UsageError } = deps
  const set = DAG_TARGET_KEYS.filter(k => raw[k] !== undefined)
  if (set.length === 0) return {}
  if (deps.isCmd) throw new UsageError(`${where}: ${set.join(', ')} do not apply to a cmd job`)
  if (deps.mode !== 'implement')
    throw new UsageError(
      `${where}: ${set.join(', ')} only apply to implement jobs (got ${deps.mode})`,
    )
  const out: { targetBranch?: string; promoteMain?: boolean } = {}
  if (raw.targetBranch !== undefined) {
    const problem = deps.targetBranchProblem(raw.targetBranch)
    if (problem) throw new UsageError(`${where}: targetBranch: ${problem}`)
    out.targetBranch = raw.targetBranch as string
  }
  if (raw.promoteMain !== undefined) {
    if (typeof raw.promoteMain !== 'boolean')
      throw new UsageError(`${where}: promoteMain must be a boolean`)
    out.promoteMain = raw.promoteMain
  }
  return out
}

export function effectiveNodeTarget(
  opts: DagTargetCliOpts,
  node: DagNodeTarget,
): EffectiveNodeTarget {
  return {
    targetBranch: node.targetBranch ?? opts.targetBranch,
    promoteMain: node.promoteMain ?? opts.promoteMain,
  }
}

/** True iff the node names any target key of its own (the runner then owns its sync + promotion). */
export const hasOwnNodeTarget = (node: DagNodeTarget): boolean =>
  DAG_TARGET_KEYS.some(k => node[k] !== undefined)

/**
 * Usage problem of the EFFECTIVE node-over-CLI target set (null when consistent). Mirrors the CLI rules:
 * promotion needs a target, promotion needs auto-merge and a sync, and a target is never a
 * DAG job's own branch.
 */
export function dagNodeTargetProblem(
  opts: DagTargetCliOpts,
  nodes: readonly DagTargetNode[],
  branchPrefix: string,
): string | null {
  const ownBranches = new Map(
    nodes.flatMap(n => (n.job ? [[`${branchPrefix}${n.job.stream}`, n.job.stream] as const] : [])),
  )
  for (const node of nodes) {
    if (!hasOwnNodeTarget(node)) continue
    const eff = effectiveNodeTarget(opts, node)
    const where = `--dag node ${node.id}`
    if (eff.targetBranch === null) {
      if (eff.promoteMain) return `${where}: promoteMain requires a targetBranch`
      continue
    }
    if (eff.promoteMain && !(node.autoMerge ?? opts.autoMerge))
      return `${where}: promoteMain cannot be combined with autoMerge false (nothing would land on ${eff.targetBranch})`
    if (eff.promoteMain && opts.noTargetSync)
      return `${where}: promoteMain cannot be combined with --no-target-sync`
    const clash = ownBranches.get(eff.targetBranch)
    if (clash !== undefined)
      return `${where}: targetBranch ${eff.targetBranch} is also job ${clash}'s own branch`
  }
  return null
}

/** One run's abort scope: a signal sets `aborted` and kills the process group of every child in `children`. */
export interface RunAbort {
  readonly aborted: boolean
  readonly children: Set<ChildProcess>
}

/** The host's single-target primitives, applied per node (kovo-dispatch.mjs ensureTarget / promoteTargetToMain). */
export interface NodeTargetPort<O> {
  /** `detail`: the job's result-line detail when its target cannot be used. */
  ensure(
    nodeOpts: O,
  ): Promise<{ readonly ok: true } | { readonly ok: false; readonly detail: string }>
  /** `abort`: the run's abort scope; the promotion's merge child joins it. */
  promote(nodeOpts: O, exitCode: number, abort: RunAbort): Promise<number>
  /** After a landing on the target: sync it now when main changed the same files (kovo-dispatch-target-early-sync.mts). */
  syncEarly(nodeOpts: O): Promise<void>
}

/**
 * Serialize per-ref target work: two concurrent nodes on one integration branch never create / sync / promote
 * it at the same time (each still syncs at its own start, so a later node sees earlier landings).
 */
export function serializedNodeTargets<O extends { readonly targetBranch: string | null }>(
  port: NodeTargetPort<O>,
): NodeTargetPort<O> {
  const tails = new Map<string, Promise<unknown>>()
  const serial = <T,>(ref: string, fn: () => Promise<T>): Promise<T> => {
    const prev = tails.get(ref) ?? Promise.resolve()
    const next = prev.then(fn, fn)
    const tail = next.then(
      () => undefined,
      () => undefined,
    )
    tails.set(ref, tail)
    void tail.then(() => {
      if (tails.get(ref) === tail) tails.delete(ref)
    })
    return next
  }
  return {
    ensure: o => serial(o.targetBranch ?? '', () => port.ensure(o)),
    promote: (o, exitCode, abort) =>
      serial(o.targetBranch ?? '', () => port.promote(o, exitCode, abort)),
    syncEarly: o => serial(o.targetBranch ?? '', () => port.syncEarly(o)),
  }
}
