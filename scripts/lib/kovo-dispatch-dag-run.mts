/**
 * `kovo-dispatch --dag` eager scheduler (`runDag`): node statuses, upstream skips, the live re-check for a landed retry
 * of a failed upstream, and the closing summary table (`formatDagSummary`).
 */

import { signalDrainerWake } from './drainer-wake.mts'
import { HANDOFF_OVERRIDE_DETAIL } from './gate-override.mts'
import { nodeReadiness, type OrderedNode, type TerminalResult } from './kovo-dispatch-dag-order.mts'

export const DAG_SKIPPED = 'skipped-upstream-failed'
export const DAG_ABORTED = 'skipped-aborted'
/** A node whose job settled `handoff_override` (gate-override.mts): exit 0, preserved for review, never landed. */
export const DAG_HANDOFF_OVERRIDE = 'handoff_override'
/** Period of the live-DAG re-check for a landed retry of a failed `dependsOn` upstream (one local `git log` each). */
const DAG_RETRY_POLL_MS = 30_000

type Say = (line: string) => void
interface RunNode extends OrderedNode {
  readonly id: string
  readonly kind: string
}
/** A terminal node result: the `runNode` outcome plus its scheduler status (`exit: null` = never ran). */
interface DagNodeResult extends TerminalResult {
  readonly exit: number | null
  readonly detail?: string | null
  readonly repaired?: number
  /** The failed `dependsOn` upstream of a skipped node. */
  readonly upstream?: string
}
type DagResults = Map<string, DagNodeResult>
type RetryLanded<N> = (node: N) => string | null

/** The `--append` inbox runner side (kovo-dispatch-dag-inbox.mts `openDagRun`). */
interface LiveRun<N> {
  start(run: {
    nodes: readonly N[]
    started: Set<string>
    results: DagResults
    pump: () => void
    isAborted: () => boolean
  }): void
  sync(): void
  settle(): boolean
}
interface RunDagOptions<N> {
  readonly runNode: (
    node: N,
  ) => Promise<Partial<DagNodeResult> | undefined> | Partial<DagNodeResult> | undefined
  readonly say?: Say
  readonly isAborted?: () => boolean
  readonly live?: LiveRun<N> | null
  readonly env?: NodeJS.ProcessEnv
  readonly retryLanded?: RetryLanded<N>
  readonly retryPollMs?: number
}

/**
 * Eager DAG execution. `runNode(node)` resolves `{ exit, ... }` (exit 0 = success, i.e. merged when
 * auto-merge applies). A node starts once its `dependsOn` are ok and its `leaseWait` upstreams terminated; only
 * a failed `dependsOn` upstream skips it. Resolves `Map<id, { status: ok|failed|skipped-upstream-failed, exit, ... }>`.
 */
export function runDag<N extends RunNode>(
  nodes: readonly N[],
  options: RunDagOptions<N>,
): Promise<DagResults> {
  const { runNode, say = () => {}, isAborted = () => false, live = null, env } = options
  const { retryLanded = () => null, retryPollMs = DAG_RETRY_POLL_MS } = options
  const results: DagResults = new Map()
  const started = new Set<string>()
  const skipLogged = new Set<string>()
  let running = 0
  let retryTimer: ReturnType<typeof setInterval> | null = null
  return new Promise(resolveAll => {
    const pump = () => {
      if (!isAborted()) reviveRetriedUpstreams(nodes, results, retryLanded, say)
      if (isAborted()) {
        for (const n of nodes) {
          if (started.has(n.id) || results.has(n.id)) continue
          results.set(n.id, { status: DAG_ABORTED, exit: null, detail: 'aborted' })
          say(`[kovo-dispatch] DAG_SKIP id=${n.id} reason=aborted`)
        }
      }
      for (let changed = true; changed;) {
        changed = false
        for (const n of nodes) {
          if (started.has(n.id) || results.has(n.id)) continue
          const order = nodeReadiness(n, results)
          if (order.kind !== 'skip') continue
          const bad = order.upstream
          results.set(n.id, {
            status: DAG_SKIPPED,
            exit: null,
            detail: `upstream ${bad}`,
            upstream: bad,
          })
          if (!skipLogged.has(`${n.id}\0${bad}`))
            say(`[kovo-dispatch] DAG_SKIP id=${n.id} reason=upstream-failed upstream=${bad}`)
          skipLogged.add(`${n.id}\0${bad}`)
          changed = true
        }
      }
      for (const n of nodes) {
        if (started.has(n.id) || results.has(n.id)) continue
        if (nodeReadiness(n, results).kind !== 'ready') continue
        const leaseWait = n.leaseWait ?? [] // file-lease mutex: any terminal upstream status releases it
        started.add(n.id)
        running++
        const after = n.dependsOn.length ? ` after=${n.dependsOn.join(',')}` : ''
        const waited = leaseWait.length
          ? ` lease_wait=${leaseWait.map(d => `${d}:${results.get(d)!.status}`).join(',')}`
          : ''
        say(`[kovo-dispatch] DAG_START id=${n.id}${after}${waited}`)
        Promise.resolve()
          .then(() => runNode(n))
          .catch((err): Partial<DagNodeResult> => ({
            exit: 1,
            detail: `error: ${String(err?.message ?? err).slice(0, 200)}`,
          }))
          .then(r => {
            running--
            const exit = Number.isInteger(r?.exit) ? r!.exit! : 1
            // handoff_override never landed: strict `dependsOn` dependents skip, `leaseWait` ones are released.
            const status =
              exit !== 0
                ? 'failed'
                : r?.detail === HANDOFF_OVERRIDE_DETAIL
                  ? DAG_HANDOFF_OVERRIDE
                  : 'ok'
            results.set(n.id, { ...r, exit, status })
            say(`[kovo-dispatch] DAG_DONE id=${n.id} exit=${exit}`)
            pump() // publishes the terminal state before the drainer re-reads it
            signalDrainerWake({ reason: `dag-node-done:${n.id}`, env })
          })
      }
      live?.sync() // --append inbox (kovo-dispatch-dag-inbox.mts): meta.json mirrors node states
      // While the DAG is alive, re-check skipped dependents periodically: a retry of their failed upstream may land.
      if (running > 0 && retryTimer === null && retryableUpstreams(results).size)
        retryTimer = setInterval(pump, retryPollMs)
      if (running > 0) return
      if (retryTimer !== null) clearInterval(retryTimer)
      retryTimer = null
      if (live?.settle()) return pump() // final inbox drain closes the last-millisecond append race
      for (const n of nodes) {
        if (!results.has(n.id))
          results.set(n.id, {
            status: isAborted() ? DAG_ABORTED : DAG_SKIPPED,
            exit: null,
            detail: isAborted() ? 'aborted' : 'unreachable',
          })
      }
      resolveAll(results)
    }
    live?.start({ nodes, started, results, pump, isAborted })
    pump()
  })
}

/** Failed upstreams that skipped >= 1 dependent and are not yet satisfied: the retry-landing re-check's targets. */
function retryableUpstreams(results: DagResults): Set<string> {
  const ids = new Set<string>()
  for (const r of results.values()) {
    if (r.status !== DAG_SKIPPED || r.upstream === undefined) continue
    const up = results.get(r.upstream)
    if (up?.status === 'failed' && up.satisfiedByRetry === undefined) ids.add(r.upstream)
  }
  return ids
}

/**
 * Auto-unskip: a failed upstream whose stream (or a numbered retry `<stream>-r<N>`) landed on the mainline since the
 * DAG started satisfies its `dependsOn` edges (DAG_PREREQ_SATISFIED_BY_RETRY). Every upstream-skipped result is then
 * dropped so the pump re-derives readiness (transitive dependents unblock; still-blocked ones re-skip, logged once).
 */
function reviveRetriedUpstreams<N extends RunNode>(
  nodes: readonly N[],
  results: DagResults,
  retryLanded: RetryLanded<N>,
  say: Say,
): void {
  let revived = false
  for (const id of retryableUpstreams(results)) {
    const node = nodes.find(n => n.id === id)
    const branch = node ? retryLanded(node) : null
    if (!branch) continue
    results.set(id, { ...results.get(id)!, satisfiedByRetry: branch })
    say(`[kovo-dispatch] DAG_PREREQ_SATISFIED_BY_RETRY id=${id} branch=${branch}`)
    revived = true
  }
  if (!revived) return
  for (const [id, r] of [...results])
    if (r.status === DAG_SKIPPED && r.upstream !== undefined) results.delete(id)
}

export function formatDagSummary(
  nodes: readonly RunNode[],
  results: DagResults,
  exitCode: number,
): string {
  const never: DagNodeResult = { status: DAG_SKIPPED, exit: null }
  const rows = nodes.map(n => ({ n, r: results.get(n.id) ?? never }))
  const count = (s: string) => rows.filter(x => x.r.status === s).length
  const lines = [
    `[kovo-dispatch] DAG_DONE exit=${exitCode} jobs=${nodes.length} ok=${count('ok')} ` +
      `handoff_override=${count(DAG_HANDOFF_OVERRIDE)} failed=${count('failed')} ` +
      `skipped=${count(DAG_SKIPPED) + count(DAG_ABORTED)}`,
    'ID | KIND | STATUS | EXIT | REPAIRED | DETAIL',
  ]
  for (const { n, r } of rows) {
    const detail = String(r.detail ?? '-').slice(0, 200)
    lines.push(
      `${n.id} | ${n.kind} | ${r.status} | ${r.exit ?? '-'} | ${r.repaired ?? 0} | ${detail}`,
    )
  }
  return `${lines.join('\n')}\n`
}
