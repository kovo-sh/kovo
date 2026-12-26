/**
 * `--dag` early start, the policy half: which jobs may start on an upstream that passed its pre-enqueue check but has
 * not landed, and which upstreams may release one. `nodeReadiness` (kovo-dispatch-dag-order.mts) applies it; the git
 * half (base, own-change replay, landing order) is kovo-dispatch-dag-early-start.mts.
 *
 * Both sides must be plain auto-merged implement jobs landing on main. Kernel jobs, `targetBranch`, `hold`, `exclusive`,
 * `leaseWait` and `cmd` nodes keep the landed-only rule. `"earlyStart": false` opts one job out (it needs the landed
 * SHA); a job that starts early never releases its own dependents early (kovo-dispatch-dag-run.mts).
 */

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
  readonly autoMerge?: boolean
  readonly targetBranch?: string | null
  readonly exclusive?: boolean
  readonly [EARLY_START_KEY]?: boolean
  readonly job?: {
    readonly mode?: string
    readonly allowKernel?: boolean
    readonly kernelReview?: boolean
  }
}

/** Why a node keeps the landed-only rule on either side of an edge; null = plain main-landing implement job. */
function exclusion(node: EarlyStartNode, run: EarlyStartRunOpts): string | null {
  if (node.kind === 'cmd') return 'cmd'
  if (node.job?.mode !== 'implement') return 'not-implement'
  if (!(node.autoMerge ?? run.autoMerge)) return 'hold'
  if (node.targetBranch ?? run.targetBranch) return 'target-branch'
  if (node.job.allowKernel ?? run.allowKernel) return 'kernel'
  if (node.job.kernelReview ?? run.kernelReview) return 'kernel'
  if (node.exclusive) return 'exclusive'
  if (node.leaseWait?.length) return 'lease-wait'
  if (run.noPreEnqueueCheck) return 'no-pre-enqueue-check'
  return null
}

const startExclusion = (node: EarlyStartNode, run: EarlyStartRunOpts): string | null =>
  exclusion(node, run) ?? ((node[EARLY_START_KEY] ?? EARLY_START_DEFAULT) ? null : 'opted-out')

export const earlyStartRule = (run: EarlyStartRunOpts) => ({
  mayStart: (node: EarlyStartNode) => startExclusion(node, run) === null,
  mayRelease: (node: EarlyStartNode) => exclusion(node, run) === null,
})

/** `--dry-run`: one row per job with `dependsOn`: the upstreams it could start ahead of, or why it waits. */
export function earlyStartPlan(nodes: readonly EarlyStartNode[], run: EarlyStartRunOpts) {
  const byId = new Map(nodes.map(n => [n.id, n]))
  const memo = new Map<string, readonly string[]>()
  /** Upstreams that could release `n`: not excluded, and not starting early themselves (one unlanded generation). */
  const releasing = (n: EarlyStartNode): readonly string[] => {
    const known = memo.get(n.id)
    if (known) return known
    const ups = startExclusion(n, run) === null ? n.dependsOn : []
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
      const waits = startExclusion(n, run) ?? n.dependsOn.map(upstreamWhy).join('; ')
      return { id: n.id, aheadOf, waits: aheadOf.length ? null : waits }
    })
}

/** The text form of `earlyStartPlan` appended to the `--dag --dry-run` wave plan ('' without dependent jobs). */
export function formatEarlyStartPlan(
  nodes: readonly EarlyStartNode[],
  run: EarlyStartRunOpts,
): string {
  const rows = earlyStartPlan(nodes, run)
  if (rows.length === 0) return ''
  const line = (r: (typeof rows)[number]) =>
    r.waits === null
      ? `  ${r.id}: could start once ${r.aheadOf.join(', ')} passed the pre-enqueue check`
      : `  ${r.id}: waits for landing (${r.waits})`
  return `early start:\n${rows.map(line).join('\n')}\n`
}
