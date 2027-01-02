/**
 * `--dag` ordering edges: the one parser for a manifest entry's ordering keys and the one pure readiness decision the
 * eager scheduler (`runDag`, kovo-dispatch-dag.mjs) applies to every unstarted node.
 *
 *   - `dependsOn`: strict prerequisite. The node starts once every listed upstream is `ok` or landed its branch on the
 *     mainline before failing (`landedOnMainline`, kovo-dispatch-dag-landed.mts); any other terminal upstream status
 *     skips it (`skipped-upstream-failed`). A node allowed to start early (kovo-dispatch-dag-early-rule.mts) also
 *     starts on an upstream that passed its pre-enqueue check and waits to land (`ready-early`).
 *   - `leaseWait` / `softDependsOn`: a file-lease order only. `softDependsOn` is the manifest spelling of the same
 *     edge and folds into `leaseWait` at parse time, so the scheduler, append inbox, lease audit and `meta.json` see
 *     one edge kind. The node waits until every listed upstream reaches ANY terminal state (`ok`, `failed`, skipped)
 *     and is never skipped for an upstream failure.
 */

/** Manifest spelling of a lease-order-only edge (folded into `leaseWait`). */
export const SOFT_DEPENDS_ON_KEY = 'softDependsOn'

export interface OrderEdges {
  /** Strict prerequisites: an upstream failure skips the node. */
  readonly dependsOn: string[]
  /** Lease-order-only upstreams (`leaseWait` ∪ `softDependsOn`): any terminal upstream state releases the node. */
  readonly leaseWait: string[]
}

type UsageErrorCtor = new (message: string) => Error

function edgeIds(
  raw: Readonly<Record<string, unknown>>,
  key: string,
  where: string,
  UsageError: UsageErrorCtor,
) {
  const ids = raw[key] ?? []
  if (!Array.isArray(ids) || ids.some(d => typeof d !== 'string' || d === ''))
    throw new UsageError(`${where}: ${key} must be an array of job ids`)
  return ids as string[]
}

/** Ordering edges of one raw manifest entry (deduped); an id that is both strict and soft fails fast. */
export function parseOrderEdges(
  raw: Readonly<Record<string, unknown>>,
  where: string,
  UsageError: UsageErrorCtor = Error,
): OrderEdges {
  const dependsOn = [...new Set(edgeIds(raw, 'dependsOn', where, UsageError))]
  const leaseWait = [
    ...new Set([
      ...edgeIds(raw, 'leaseWait', where, UsageError),
      ...edgeIds(raw, SOFT_DEPENDS_ON_KEY, where, UsageError),
    ]),
  ]
  const both = leaseWait.find(d => dependsOn.includes(d))
  if (both !== undefined)
    throw new UsageError(
      `${where}: ${JSON.stringify(both)} is in both dependsOn and leaseWait (${SOFT_DEPENDS_ON_KEY})`,
    )
  return { dependsOn, leaseWait }
}

/** Scheduler decision for one unstarted node against the terminal results recorded so far. */
export type NodeReadiness =
  | { readonly kind: 'ready' }
  /** Every upstream not yet landed (`unlanded`) passed its pre-enqueue check. */
  | { readonly kind: 'ready-early'; readonly unlanded: readonly string[] }
  | { readonly kind: 'waiting' }
  | { readonly kind: 'skip'; readonly upstream: string }

export interface OrderedNode {
  readonly dependsOn: readonly string[]
  /** Absent on hand-built nodes and pre-leaseWait `meta.json` descriptors: no lease-order edges. */
  readonly leaseWait?: readonly string[]
}

/**
 * A terminal upstream result; `landedOnMainline` marks a failed node whose branch already landed (code present);
 * `satisfiedByRetry` names the branch (`agents/<stream>` or a retry `agents/<stream>-r<N>`) that landed the failed
 * node's work on the mainline after it failed (`retryStreamLandedOnMainline`, kovo-dispatch-dag-landed.mts).
 */
export interface TerminalResult {
  readonly status: string
  readonly landedOnMainline?: true
  readonly satisfiedByRetry?: string
}

/** A `dependsOn` upstream is satisfied by `ok`, a failed node whose branch landed, or a landed retry of its stream. */
const prerequisiteMet = (r: TerminalResult) =>
  r.status === 'ok' || r.landedOnMainline === true || r.satisfiedByRetry !== undefined

/** An upstream branch head that passed its pre-enqueue check and waits to land. */
export interface CheckedTip {
  readonly branch: string
  readonly sha: string
}
const LANDED_ONLY: ReadonlyMap<string, CheckedTip> = new Map()

/**
 * `results` holds only terminal upstreams (`ok` | `failed` | skipped); `checked` the unlanded upstream heads this node
 * may start on (default none: every upstream must land first). Pure.
 */
export function nodeReadiness(
  node: OrderedNode,
  results: Pick<ReadonlyMap<string, TerminalResult>, 'get' | 'has'>,
  checked: ReadonlyMap<string, CheckedTip> = LANDED_ONLY,
): NodeReadiness {
  const failed = node.dependsOn.find(d => {
    const r = results.get(d)
    return r !== undefined && !prerequisiteMet(r)
  })
  if (failed !== undefined) return { kind: 'skip', upstream: failed }
  const unlanded = node.dependsOn.filter(d => !results.has(d))
  if (!unlanded.every(d => checked.has(d))) return { kind: 'waiting' }
  if (!(node.leaseWait ?? []).every(d => results.has(d))) return { kind: 'waiting' }
  return unlanded.length ? { kind: 'ready-early', unlanded } : { kind: 'ready' }
}
