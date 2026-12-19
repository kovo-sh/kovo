/**
 * ENCODE-ANTI-SEQUENCING a on the live-append path: `kovo-dispatch --append <run> ...` adds nodes to a running
 * `--dag`, so the same fail-closed `dagParallelismGate` that judges a launch must judge the live DAG plus the
 * appended nodes (their `dependsOn` / `leaseWait` may name live ids). Without this an append could push a gated
 * 3-hop run past the serial-hop ceiling, or onto an oversized blocker, with no violation or audit line.
 */
import type { DagLintNode } from './dag-parallelism-lint.mts'
import {
  DAG_PARALLELISM_VIOLATION,
  analyzeDagCriticalPath,
  dagParallelismGate,
} from './dag-parallelism-lint.mts'

/** A live DAG node as the run descriptor (`meta.json`) records it. */
export interface LiveGateNode {
  readonly id: string
  readonly stream: string | null
  readonly mode: string | null
  readonly lease: readonly string[] | null
  readonly dependsOn: readonly string[]
  readonly leaseWait: readonly string[]
  readonly afterBranches: readonly string[]
}

const fromLive = (n: LiveGateNode): DagLintNode => ({
  id: n.id,
  kind: n.stream === null ? 'cmd' : 'job',
  dependsOn: n.dependsOn,
  leaseWait: n.leaseWait,
  afterBranches: n.afterBranches,
  ...(n.lease ? { lease: n.lease } : {}),
  ...(n.stream === null ? {} : { job: { stream: n.stream, mode: n.mode ?? 'implement' } }),
})

/**
 * Judge live + appended nodes; `reason` is the append's `--allow-deep-dag` / manifest `"allowDeepDagReason"`
 * (null = none). Returns the `DAG_PARALLELISM_OVERRIDE` audit line (or null when clean); throws a
 * `DAG_PARALLELISM_VIOLATION` UsageError otherwise. A live DAG launched under an override still needs a fresh
 * audited reason for every append: the earlier override never silently covers new nodes.
 */
export function gateAppendParallelism(
  live: readonly LiveGateNode[],
  appended: readonly DagLintNode[],
  reason: string | null,
  UsageError: new (msg: string) => Error,
): string | null {
  let analysis
  try {
    analysis = analyzeDagCriticalPath([...live.map(fromLive), ...appended])
  } catch (err) {
    throw new UsageError(err instanceof Error ? err.message : String(err))
  }
  const verdict = dagParallelismGate(analysis, reason ?? undefined)
  if (verdict.kind === 'reject')
    throw Object.assign(new UsageError(verdict.message), { code: DAG_PARALLELISM_VIOLATION })
  return verdict.kind === 'override' ? verdict.line : null
}
