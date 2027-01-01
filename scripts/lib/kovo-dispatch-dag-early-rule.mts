/**
 * `--dag` early start, the policy half: which jobs may start on an upstream that passed its pre-enqueue check but has
 * not landed, and which upstreams may release one. `nodeReadiness` (kovo-dispatch-dag-order.mts) applies it; the git
 * half (base, own-change replay, landing order) is kovo-dispatch-dag-early-start.mts.
 *
 * Both sides must be plain auto-merged implement jobs landing on main. `targetBranch`, `hold`, `exclusive`, `leaseWait`
 * and `cmd` nodes keep the landed-only rule. `"earlyStart": false` opts one job out (it needs the landed SHA); a job
 * that starts early never releases its own dependents early (kovo-dispatch-dag-run.mts).
 *
 * The kernel switches say what a job may touch, not what it touched. An upstream's finished diff decides whether it
 * releases a dependent (`NodeStart.land`). A dependent has no diff yet: it waits when its lease covers a kernel file, or
 * when it has a kernel switch and no lease to tell.
 */
import { kernelLeaseOf } from './coord-backlog-drainer-kernel.mts'
import { isKernelJob } from './kovo-dispatch-kernel-launch.mts'

/** Per-job manifest key. */
export const EARLY_START_KEY = 'earlyStart'
/** Undo rule: set to false when early-started branches need more than twice the repairs of others. */
const EARLY_START_DEFAULT = true

/** The run-wide dispatch options the rule reads (absent = not requested). */
export interface EarlyStartRunOpts {
  readonly autoMerge?: boolean
  readonly targetBranch?: string | null
  readonly allowKernel?: boolean
  readonly kernelReview?: boolean
  readonly noPreEnqueueCheck?: boolean
}
export interface EarlyStartNode {
  readonly id: string
  readonly kind: string
  readonly dependsOn: readonly string[]
  readonly leaseWait?: readonly string[]
  readonly lease?: readonly string[]
  readonly autoMerge?: boolean
  readonly targetBranch?: string | null
  readonly exclusive?: boolean
  readonly [EARLY_START_KEY]?: boolean
  readonly job?: {
    readonly mode: string
    readonly allowKernel?: boolean
    readonly kernelReview?: boolean
  }
}

/** Why a node keeps the landed-only rule on either side of an edge; null = auto-merged implement job landing on main. */
function exclusion(node: EarlyStartNode, run: EarlyStartRunOpts): string | null {
  if (node.kind === 'cmd') return 'cmd'
  if (node.job?.mode !== 'implement') return 'not-implement'
  if (!(node.autoMerge ?? run.autoMerge)) return 'hold'
  if (node.targetBranch ?? run.targetBranch) return 'target-branch'
  if (node.exclusive) return 'exclusive'
  if (node.leaseWait?.length) return 'lease-wait'
  if (run.noPreEnqueueCheck) return 'no-pre-enqueue-check'
  return null
}

const hasKernelSwitch = (node: EarlyStartNode, run: EarlyStartRunOpts): boolean =>
  node.job !== undefined && isKernelJob(node.job, run)

/** Why a job that has not run yet may change the kernel; null = its lease (or the missing switch) says it does not. */
function kernelExclusion(
  node: EarlyStartNode,
  run: EarlyStartRunOpts,
  repoRoot: string,
): string | null {
  if (!node.lease?.length)
    return hasKernelSwitch(node, run) ? 'kernel switch without a lease' : null
  try {
    return kernelLeaseOf(repoRoot)(node.lease) ? 'kernel file in the lease' : null
  } catch (err) {
    return `kernel manifest unreadable: ${err instanceof Error ? err.message : String(err)}`
  }
}

/** Why a node never starts ahead of a landing. `repoRoot`: the checkout whose kernel manifest is read. */
function startExclusion(
  node: EarlyStartNode,
  run: EarlyStartRunOpts,
  repoRoot: string,
): string | null {
  const why = exclusion(node, run)
  if (why !== null) return why
  if (!(node[EARLY_START_KEY] ?? EARLY_START_DEFAULT)) return 'opted-out'
  return kernelExclusion(node, run, repoRoot)
}

export const earlyStartRule = (run: EarlyStartRunOpts, repoRoot: string) => ({
  mayStart: (node: EarlyStartNode) => startExclusion(node, run, repoRoot) === null,
  mayRelease: (node: EarlyStartNode) => exclusion(node, run) === null,
})

/**
 * `--dry-run`: one row per job with `dependsOn`: the upstreams it could start ahead of, or why it waits.
 * `unlessKernel`: those of `aheadOf` with a kernel switch, which release it only if their change touches no kernel file.
 */
export function earlyStartPlan(
  nodes: readonly EarlyStartNode[],
  run: EarlyStartRunOpts,
  repoRoot: string,
) {
  const byId = new Map(nodes.map(n => [n.id, n]))
  const memo = new Map<string, readonly string[]>()
  /** Upstreams that could release `n`: not excluded, and not starting early themselves (one unlanded generation). */
  const releasing = (n: EarlyStartNode): readonly string[] => {
    const known = memo.get(n.id)
    if (known) return known
    const ups = startExclusion(n, run, repoRoot) === null ? n.dependsOn : []
    const out = ups.filter(d => {
      const up = byId.get(d)
      return up !== undefined && exclusion(up, run) === null && releasing(up).length === 0
    })
    memo.set(n.id, out)
    return out
  }
  return nodes
    .filter(n => n.dependsOn.length > 0)
    .map(n => {
      const aheadOf = releasing(n)
      const upstreamWhy = (d: string) => {
        const up = byId.get(d)
        const why = up ? exclusion(up, run) : 'unknown'
        return `upstream ${d}: ${why ?? 'may start early itself'}`
      }
      const waits = startExclusion(n, run, repoRoot) ?? n.dependsOn.map(upstreamWhy).join('; ')
      const unlessKernel = aheadOf.filter(d => hasKernelSwitch(byId.get(d)!, run))
      return { id: n.id, aheadOf, unlessKernel, waits: aheadOf.length ? null : waits }
    })
}

/** The text form of `earlyStartPlan` appended to the `--dag --dry-run` wave plan ('' without dependent jobs). */
export function formatEarlyStartPlan(
  nodes: readonly EarlyStartNode[],
  run: EarlyStartRunOpts,
  repoRoot: string,
): string {
  const rows = earlyStartPlan(nodes, run, repoRoot)
  if (rows.length === 0) return ''
  const unless = (ids: readonly string[]) =>
    ids.length ? `, unless the change of ${ids.join(' or ')} touches the kernel` : ''
  const line = (r: (typeof rows)[number]) =>
    r.waits === null
      ? `  ${r.id}: could start once ${r.aheadOf.join(', ')} passed the pre-enqueue check${unless(r.unlessKernel)}`
      : `  ${r.id}: waits for landing (${r.waits})`
  return `early start:\n${rows.map(line).join('\n')}\n`
}
