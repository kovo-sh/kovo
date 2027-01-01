/**
 * `kovo-dispatch --dag` eager scheduler (`runDag`): node statuses, upstream skips, the live re-check for a landed retry
 * of a failed upstream, and the closing summary table (`formatDagSummary`).
 */

import type { Result } from '../../src/server/core/fx/result.ts'
import {
  DAG_SKIPPED,
  type DagJobs,
  type DagNodeResult,
  type DagRunFailure,
  keepDagJobs,
  OnDagJob,
  published,
} from './dag-job-state.mts'
import { signalDrainerWake } from './drainer-wake.mts'
import { HANDOFF_OVERRIDE_DETAIL } from './gate-override.mts'
import { nodeReadiness, type CheckedTip, type OrderedNode } from './kovo-dispatch-dag-order.mts'

export { DAG_SKIPPED } from './dag-job-state.mts'
export const DAG_ABORTED = 'skipped-aborted'
/** A node whose job settled `handoff_override` (gate-override.mts): exit 0, preserved for review, never landed. */
export const DAG_HANDOFF_OVERRIDE = 'handoff_override'
/** Period of the live-DAG re-check for a landed retry of a failed `dependsOn` upstream (one local `git log` each). */
const DAG_RETRY_POLL_MS = 30_000

type Say = (line: string) => void
interface RunNode extends OrderedNode {
  readonly id: string
  readonly kind: string
  /** Branches of other runs it waits for once it has started. */
  readonly afterBranches?: readonly string[]
}
type DagResults = Map<string, DagNodeResult>
type RetryLanded<N> = (node: N) => string | null

/** How the unlanded upstreams of an early-started node ended. */
export type UpstreamsSettled =
  | { readonly kind: 'landed' }
  | { readonly kind: 'failed'; readonly upstream: string }
  | { readonly kind: 'aborted' }

/** The scheduler facts one node run starts with. */
export interface DagNodeStart {
  /** Upstreams the node started ahead of (empty = every upstream landed). */
  readonly unlanded: readonly (CheckedTip & { readonly id: string })[]
  /**
   * The upstreams' state as of this read, once none is pending: landed (a landed retry counts), one failed, or the DAG
   * aborted. A failure may be followed by a landed retry, so read it again when the answer is acted on.
   */
  readonly upstreams: Promise<UpstreamsSettled>
  /** This node's head passed its pre-enqueue check and waits to land; null = it no longer does. */
  readonly setChecked: (tip: CheckedTip | null) => void
}
export interface DagNodeRun extends DagNodeStart {
  /** The node waits for no branch any more. `ok` = every other run can read that it is `active`. */
  readonly working: () => Result<void, DagRunFailure>
}

/** Which nodes may start on a checked upstream, and which upstreams may release one (kovo-dispatch-dag-early-rule.mts). */
export interface EarlyStartRule<N> {
  readonly mayStart: (node: N) => boolean
  readonly mayRelease: (node: N) => boolean
}
const NO_EARLY_START = { mayStart: () => false, mayRelease: () => false }

/** The `--append` inbox runner side (kovo-dispatch-dag-inbox.mts `openDagRun`). */
interface LiveRun<N> {
  start(run: {
    nodes: readonly N[]
    wordOf: (id: string) => string
    pump: () => void
    isAborted: () => boolean
  }): void
  sync(): Result<void, DagRunFailure>
  settle(): boolean
}
interface RunDagOptions<N> {
  readonly runNode: (
    node: N,
    start: DagNodeRun,
  ) => Promise<Partial<DagNodeResult> | undefined> | Partial<DagNodeResult> | undefined
  readonly say?: Say
  readonly isAborted?: () => boolean
  readonly live?: LiveRun<N> | null
  readonly env?: NodeJS.ProcessEnv
  readonly retryLanded?: RetryLanded<N>
  readonly retryPollMs?: number
  readonly earlyStart?: EarlyStartRule<N>
}

/**
 * Eager DAG execution. `runNode(node)` resolves `{ exit, ... }` (exit 0 = success, i.e. merged when
 * auto-merge applies). A node starts once its `dependsOn` are ok and its `leaseWait` upstreams terminated; only
 * a failed `dependsOn` upstream skips it. Under `earlyStart` a node may start once its unlanded upstreams passed their
 * pre-enqueue check; a node that did never releases its own dependents early (one unlanded generation), and one whose
 * upstream then fails for good ends skipped like any other. Resolves `Map<id, { status: ok|failed|skipped-upstream-failed, exit, ... }>`.
 */
export function runDag<N extends RunNode>(
  nodes: readonly N[],
  options: RunDagOptions<N>,
): Promise<DagResults> {
  const { runNode, say = () => {}, isAborted = () => false, live = null, env } = options
  const { retryLanded = () => null, retryPollMs = DAG_RETRY_POLL_MS } = options
  const earlyRule: EarlyStartRule<N> = options.earlyStart ?? NO_EARLY_START
  const jobs = keepDagJobs()
  const { results, send } = jobs
  const skipLogged = new Set<string>()
  const checked = new Map<string, CheckedTip>() // unlanded heads that passed their pre-enqueue check
  const startedEarly = new Set<string>()
  const upstreamWaits = new Map<string, Array<(o: UpstreamsSettled) => void>>()
  /** Failed upstreams of the early-started nodes still running: a landed retry must reach them too. */
  const failedUnderRunning = () =>
    nodes.flatMap(n => {
      if (!startedEarly.has(n.id) || !jobs.isStarted(n.id)) return []
      const order = nodeReadiness(n, results)
      return order.kind === 'skip' ? [order.upstream] : []
    })
  const retryable = () => retryableUpstreams(nodes, results, failedUnderRunning())
  const revive = () => {
    if (!isAborted()) reviveRetriedUpstreams(nodes, jobs, retryable(), retryLanded, say)
  }
  const readiness = (n: N) => nodeReadiness(n, results, earlyRule.mayStart(n) ? checked : undefined)
  let retryTimer: ReturnType<typeof setInterval> | null = null
  return new Promise(resolveAll => {
    /** null = an upstream is still pending. */
    const upstreamsNow = (n: N): UpstreamsSettled | null => {
      if (isAborted()) return { kind: 'aborted' }
      const order = nodeReadiness(n, results) // landed upstreams only
      if (order.kind === 'skip') return { kind: 'failed', upstream: order.upstream }
      return order.kind === 'ready' ? { kind: 'landed' } : null
    }
    const settleUpstreamWaits = () => {
      for (const n of nodes) {
        const waits = upstreamWaits.get(n.id)
        const now = waits ? upstreamsNow(n) : null
        if (!waits || !now) continue
        upstreamWaits.delete(n.id)
        for (const settle of waits) settle(now)
      }
    }
    const readUpstreams = (n: N): Promise<UpstreamsSettled> => {
      revive()
      const now = upstreamsNow(n)
      if (now) return Promise.resolve(now)
      return new Promise(settle => {
        upstreamWaits.set(n.id, [...(upstreamWaits.get(n.id) ?? []), settle])
      })
    }
    const startOf = (n: N, unlanded: readonly string[]): DagNodeRun => ({
      unlanded: unlanded.map(id => ({ id, ...checked.get(id)! })),
      get upstreams() {
        return unlanded.length ? readUpstreams(n) : Promise.resolve({ kind: 'landed' as const })
      },
      setChecked: tip => {
        if (tip === null) checked.delete(n.id)
        else if (startedEarly.has(n.id) || !earlyRule.mayRelease(n)) return
        else checked.set(n.id, tip)
        pump()
      },
      working: () => {
        send(n.id, OnDagJob.Work())
        return live ? live.sync() : published
      },
    })
    const pump = () => {
      revive()
      if (isAborted()) {
        for (const n of nodes) {
          if (!jobs.isWaiting(n.id)) continue
          const result = { status: DAG_ABORTED, exit: null, detail: 'aborted' }
          send(n.id, OnDagJob.End({ result }))
          say(`[kovo-dispatch] DAG_SKIP id=${n.id} reason=aborted`)
        }
      }
      for (let changed = true; changed;) {
        changed = false
        for (const n of nodes) {
          if (!jobs.isWaiting(n.id)) continue
          const order = readiness(n)
          if (order.kind !== 'skip') continue
          const bad = order.upstream
          const detail = `upstream ${bad}`
          const result = { status: DAG_SKIPPED, exit: null, detail, upstream: bad }
          send(n.id, OnDagJob.End({ result }))
          if (!skipLogged.has(`${n.id}\0${bad}`))
            say(`[kovo-dispatch] DAG_SKIP id=${n.id} reason=upstream-failed upstream=${bad}`)
          skipLogged.add(`${n.id}\0${bad}`)
          changed = true
        }
      }
      for (const n of nodes) {
        if (!jobs.isWaiting(n.id)) continue
        const order = readiness(n)
        if (order.kind !== 'ready' && order.kind !== 'ready-early') continue
        const unlanded = order.kind === 'ready-early' ? order.unlanded : []
        if (unlanded.length) startedEarly.add(n.id)
        const start = startOf(n, unlanded)
        const leaseWait = n.leaseWait ?? [] // file-lease mutex: any terminal upstream status releases it
        send(n.id, n.afterBranches?.length ? OnDagJob.Park() : OnDagJob.Work())
        const after = n.dependsOn.length ? ` after=${n.dependsOn.join(',')}` : ''
        const waited = leaseWait.length
          ? ` lease_wait=${leaseWait.map(d => `${d}:${results.get(d)!.status}`).join(',')}`
          : ''
        const early = unlanded.length ? ` unlanded=${unlanded.join(',')}` : ''
        say(`[kovo-dispatch] DAG_START id=${n.id}${after}${early}${waited}`)
        Promise.resolve()
          .then(() => runNode(n, start))
          .catch((err): Partial<DagNodeResult> => ({
            exit: 1,
            detail: `error: ${String(err?.message ?? err).slice(0, 200)}`,
          }))
          .then(r => {
            const exit = Number.isInteger(r?.exit) ? r!.exit! : 1
            // handoff_override never landed: strict `dependsOn` dependents skip, `leaseWait` ones are released.
            const status =
              exit !== 0
                ? 'failed'
                : r?.detail === HANDOFF_OVERRIDE_DETAIL
                  ? DAG_HANDOFF_OVERRIDE
                  : 'ok'
            const lost = startedEarly.has(n.id) && !isAborted() ? nodeReadiness(n, results) : null
            checked.delete(n.id)
            // What the job said about its branch after `DAG_SKIPPED: `; null = it did not end on a failed upstream.
            const skipNote = r?.detail?.startsWith(DAG_SKIPPED)
              ? r.detail.slice(DAG_SKIPPED.length)
              : null
            if (lost?.kind === 'skip') {
              // its upstream failed for good: skipped like a never-started dependent (a landed retry restarts it)
              const upstream = lost.upstream
              const detail = `upstream ${upstream}${skipNote ?? ''}`
              const result = { status: DAG_SKIPPED, exit: null, detail, upstream }
              send(n.id, OnDagJob.End({ result }))
              say(
                `[kovo-dispatch] DAG_SKIP id=${n.id} reason=upstream-failed upstream=${upstream} started_early=1`,
              )
            } else if (lost && skipNote !== null) {
              // the retry landed after the job had read the failure: the pump starts it again
              send(n.id, OnDagJob.StartAgain())
              say(`[kovo-dispatch] DAG_RESTART id=${n.id} reason=upstream-retry-landed`)
            } else {
              send(n.id, OnDagJob.End({ result: { ...r, exit, status } }))
              say(`[kovo-dispatch] DAG_DONE id=${n.id} exit=${exit}`)
            }
            pump() // publishes the terminal state before the drainer re-reads it
            signalDrainerWake({ reason: `dag-node-done:${n.id}`, env })
          })
      }
      settleUpstreamWaits()
      live?.sync() // --append inbox (kovo-dispatch-dag-inbox.mts): meta.json mirrors node states
      // While the DAG is alive, re-check skipped dependents periodically: a retry of their failed upstream may land.
      const running = nodes.some(n => jobs.isStarted(n.id))
      if (running && retryTimer === null && retryable().size)
        retryTimer = setInterval(pump, retryPollMs)
      if (running) return
      if (retryTimer !== null) clearInterval(retryTimer)
      retryTimer = null
      if (live?.settle()) return pump() // final inbox drain closes the last-millisecond append race
      const unreachable = isAborted()
        ? { status: DAG_ABORTED, exit: null, detail: 'aborted' }
        : { status: DAG_SKIPPED, exit: null, detail: 'unreachable' }
      for (const n of nodes)
        if (!results.has(n.id)) send(n.id, OnDagJob.End({ result: unreachable }))
      resolveAll(new Map(nodes.map(n => [n.id, results.get(n.id)!])))
    }
    live?.start({ nodes, wordOf: jobs.wordOf, pump, isAborted })
    pump()
  })
}

/**
 * Failed upstreams that skipped >= 1 dependent, or that a running node started ahead of (`underRunning`), and are not
 * yet satisfied: the retry-landing re-check's targets.
 */
function retryableUpstreams(
  nodes: readonly RunNode[],
  results: DagJobs['results'],
  underRunning: readonly string[],
): Set<string> {
  const skippedBy = nodes.flatMap(n => {
    const r = results.get(n.id)
    return r?.status === DAG_SKIPPED && r.upstream !== undefined ? [r.upstream] : []
  })
  return new Set(
    [...skippedBy, ...underRunning].filter(id => {
      const up = results.get(id)
      return up?.status === 'failed' && up.satisfiedByRetry === undefined
    }),
  )
}

/**
 * Auto-unskip: a failed upstream whose stream (or a numbered retry `<stream>-r<N>`) landed on the mainline since the
 * DAG started satisfies its `dependsOn` edges (DAG_PREREQ_SATISFIED_BY_RETRY). Every upstream-skipped node then
 * waits again, so the pump re-derives readiness (transitive dependents unblock; still-blocked ones re-skip, logged once).
 */
function reviveRetriedUpstreams<N extends RunNode>(
  nodes: readonly N[],
  jobs: DagJobs,
  candidates: ReadonlySet<string>,
  retryLanded: RetryLanded<N>,
  say: Say,
): void {
  let revived = false
  for (const id of candidates) {
    const node = nodes.find(n => n.id === id)
    const branch = node ? retryLanded(node) : null
    if (!branch) continue
    jobs.send(id, OnDagJob.RetryLanded({ branch }))
    say(`[kovo-dispatch] DAG_PREREQ_SATISFIED_BY_RETRY id=${id} branch=${branch}`)
    revived = true
  }
  if (revived) for (const n of nodes) jobs.send(n.id, OnDagJob.LookAgain())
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
