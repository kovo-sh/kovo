/**
 * Drainer auto-requeue of non-zero dispatch exits (KILL-USELESS-WAKEUPS b): the drainer settles two recurring,
 * self-healing dispatch outcomes itself instead of waking the coordinator with a `dispatch-failed` event.
 *
 *   exit 75   kovo-dispatch QUEUE_WAIT_TIMEOUT: an `afterBranches` / lease wait hit its 2h budget (the budget itself,
 *             `QUEUE_WAIT_BUDGET_SEC`, is untouched). The exit code alone proves nothing (the batch exit is the FIRST
 *             failure, so a later genuine node failure hides behind it): the DAG summary must show every non-ok node
 *             as a queue / exclusive wait timeout or a skipped dependent. While every upstream branch is still alive
 *             (a local / origin ref or a merge-train landing record) those claims go back to `open` after a backoff,
 *             up to `maxExit75Requeues` times per item; any other node outcome, a vanished upstream or an exhausted
 *             budget escalates once.
 *   exit 1    parsed from the dispatcher's own DAG summary (`DAG_DONE` table + per-job summary rows on stdout):
 *             - every failed node `still-queued` (its ticket is owned by the standing merge train): `delegated`,
 *               the claims stay held for the landing reconcile and nobody is woken;
 *             - failed nodes refused only for an unattested head (`premerge-head-unattested`) or a merge
 *               `PRECHECK_CONFLICT` (plus still-queued ones): those streams are released for a re-dispatch (which
 *               resumes their branch) up to `maxTransientRetries` times; their skipped dependents are released when
 *               unstarted;
 *             - anything else (a coding / test failure, an unparseable summary) escalates exactly as before.
 *   other     (exit 2 usage, exit 42 safeguard, a signal, ...) never requeue.
 *
 * A requeue never strands a claim: a requeued id that is not a drainer transient retry yet already has an
 * `agents/<id>` branch escalates instead (nothing is released), since the planner would never relaunch it.
 *
 * Retry counts and backoffs persist in `<state>/drainer-requeue.json` (survives a self-reload successor); an
 * item's entry is dropped once its dispatch exits 0 or escalates.
 */
import { spawnSync } from 'node:child_process'
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { writeFileAtomic } from './coord-backlog.mts'
import { releaseClaims } from './coord-backlog-drainer.mts'
import { QUEUE_WAIT_TIMEOUT_EXIT_CODE } from './kovo-dispatch-lease-queue.mts'
import { readTrainLandingRecords } from './landed-on-main.mts'
import type { LandingRecord } from './landed-on-main.mts'

const DAG_MOD = new URL('./kovo-dispatch-dag.mjs', import.meta.url).href
const RESULTS_MOD = new URL('./kovo-dispatch-results.mjs', import.meta.url).href
const REVIEW_MOD = new URL('./kovo-dispatch-preflight-review.mjs', import.meta.url).href
const { DAG_SKIPPED, DAG_ABORTED } = (await import(DAG_MOD)) as {
  DAG_SKIPPED: string
  DAG_ABORTED: string
}
const { STILL_QUEUED } = (await import(RESULTS_MOD)) as { STILL_QUEUED: string }
const { PREMERGE_HEAD_UNATTESTED } = (await import(REVIEW_MOD)) as {
  PREMERGE_HEAD_UNATTESTED: string
}

/** Operator-approved requeue policy (KILL-USELESS-WAKEUPS brief): per-item retry budgets and the re-plan backoff. */
export const REQUEUE_POLICY = {
  maxExit75Requeues: 4,
  maxTransientRetries: 2,
  backoffMs: 60_000,
} as const
export type RequeuePolicy = { readonly [K in keyof typeof REQUEUE_POLICY]: number }

const STATE_SCHEMA = 'kovo.drainer-requeue.v1'
const STATE_FILE = 'drainer-requeue.json'
/** Merge-stage precheck marker the merge-stream summary carries into the per-job summary row. */
const PRECHECK_CONFLICT_MARKER = 'PRECHECK_CONFLICT'
/** DAG node details of a wait that hit its budget before the node body ran (kovo-dispatch-dag.mjs runNode). */
const QUEUE_WAIT_TIMEOUT_DETAILS: ReadonlySet<string> = new Set([
  'queue-wait-timeout',
  'exclusive-wait-timeout',
])
const DAG_DONE_PREFIX = '[kovo-dispatch] DAG_DONE exit='
const DAG_HEADER_PREFIX = 'ID | KIND | '
const SUMMARY_SEPARATOR = ' | '

export interface RequeueEntry {
  readonly exit75: number
  readonly transient: number
  /** Epoch ms before which the drainer does not plan this item again. */
  readonly notBefore: number
}
export type RequeueState = Readonly<Record<string, RequeueEntry>>

export const requeueStatePath = (stateDir: string): string => join(stateDir, STATE_FILE)

const isCount = (v: unknown): v is number => Number.isSafeInteger(v) && (v as number) >= 0

/** The persisted retry state (empty when absent); a malformed file throws (the tick reports it loudly). */
export function readRequeueState(path: string): RequeueState {
  if (!existsSync(path)) return {}
  const doc = JSON.parse(readFileSync(path, 'utf8')) as { schema?: unknown; items?: unknown }
  const items = doc?.items
  if (doc?.schema !== STATE_SCHEMA || items === null || typeof items !== 'object')
    throw new Error(`${path}: not a ${STATE_SCHEMA} document`)
  for (const [id, e] of Object.entries(items as Record<string, Partial<RequeueEntry>>))
    if (!isCount(e?.exit75) || !isCount(e?.transient) || !isCount(e?.notBefore))
      throw new Error(`${path}: malformed entry ${JSON.stringify(id)}`)
  return items as RequeueState
}

export function writeRequeueState(path: string, state: RequeueState): void {
  writeFileAtomic(path, `${JSON.stringify({ schema: STATE_SCHEMA, items: state }, null, 2)}\n`)
}

/** Items still inside their requeue backoff at `now` (never planned this tick). */
export const backedOffIds = (state: RequeueState, now: number): ReadonlySet<string> =>
  new Set(
    Object.entries(state)
      .filter(([, e]) => e.notBefore > now)
      .map(([id]) => id),
  )

/** Wave streams released for a transient retry: their `agents/<id>` branch exists, yet they launch again. */
export const transientRetryIds = (state: RequeueState): ReadonlySet<string> =>
  new Set(
    Object.entries(state)
      .filter(([, e]) => e.transient > 0)
      .map(([id]) => id),
  )

/** One `DAG_DONE` table row. */
export interface DagSummaryRow {
  readonly id: string
  readonly status: string
  readonly exit: string
  readonly detail: string
}

/** The last `DAG_DONE` table of a dispatch's stdout (null: the dispatcher never printed one). */
export function parseDagSummary(stdout: string): Map<string, DagSummaryRow> | null {
  const lines = stdout.split('\n')
  const start = lines.findLastIndex(l => l.startsWith(DAG_DONE_PREFIX))
  if (start < 0) return null
  const rows = new Map<string, DagSummaryRow>()
  for (const line of lines.slice(start + 1)) {
    if (line.startsWith(DAG_HEADER_PREFIX)) continue // the dispatcher's compact output leaves it out
    const cells = line.split(SUMMARY_SEPARATOR)
    if (cells.length < 6) break
    const [id, , status, exit, , ...detail] = cells
    rows.set(id!, { id: id!, status: status!, exit: exit!, detail: detail.join(SUMMARY_SEPARATOR) })
  }
  return rows
}

const isSkipped = (row: DagSummaryRow): boolean =>
  row.status === DAG_SKIPPED || row.status === DAG_ABORTED
const waitTimedOut = (row: DagSummaryRow): boolean =>
  row.exit === String(QUEUE_WAIT_TIMEOUT_EXIT_CODE) && QUEUE_WAIT_TIMEOUT_DETAILS.has(row.detail)
/** The node ended before its job began: skipped, aborted, or still waiting for its turn. */
export const neverRan = (row: DagSummaryRow): boolean => isSkipped(row) || waitTimedOut(row)

/** Each stream's per-job summary block (its `stream | mode | ...` row and the indented tail lines under it). */
function jobSummaryBlocks(stdout: string, streams: ReadonlySet<string>): Map<string, string> {
  const blocks = new Map<string, string>()
  let current: string | null = null
  for (const line of stdout.split('\n')) {
    const stream = line.split(SUMMARY_SEPARATOR)[0] ?? ''
    if (streams.has(stream) && line.startsWith(`${stream}${SUMMARY_SEPARATOR}`)) current = stream
    else if (!line.startsWith('    ')) current = null
    if (current !== null) blocks.set(current, `${blocks.get(current) ?? ''}${line}\n`)
  }
  return blocks
}

export type ExitOneClass =
  | { readonly kind: 'genuine'; readonly why: string }
  | { readonly kind: 'delegated'; readonly inFlight: readonly string[] }
  | {
      readonly kind: 'transient'
      readonly transient: readonly string[]
      readonly inFlight: readonly string[]
      /** Skipped dependents of the transient nodes (released only while their branch does not exist). */
      readonly skipped: readonly string[]
    }

/** Classify a dispatch exit 1 from its stdout summary; anything not provably transient / in flight is genuine. */
export function classifyExitOne(stdout: string, ids: readonly string[]): ExitOneClass {
  const rows = parseDagSummary(stdout)
  if (rows === null) return { kind: 'genuine', why: 'no DAG_DONE summary' }
  const blocks = jobSummaryBlocks(stdout, new Set(ids))
  const inFlight: string[] = []
  const transient: string[] = []
  const skipped: string[] = []
  for (const id of ids) {
    const row = rows.get(id)
    if (row === undefined) return { kind: 'genuine', why: `${id} missing from the DAG summary` }
    if (row.status === 'ok') continue
    if (isSkipped(row)) skipped.push(id)
    else if (row.detail === STILL_QUEUED) inFlight.push(id)
    else if (row.detail === PREMERGE_HEAD_UNATTESTED) transient.push(id)
    else if (blocks.get(id)?.split(/\s+/).includes(PRECHECK_CONFLICT_MARKER)) transient.push(id)
    else return { kind: 'genuine', why: `${id} ${row.status} (${row.detail})` }
  }
  if (transient.length) return { kind: 'transient', transient, inFlight, skipped }
  if (skipped.length)
    return { kind: 'genuine', why: `skipped ${skipped.join(', ')} with no transient cause` }
  if (inFlight.length) return { kind: 'delegated', inFlight }
  return { kind: 'genuine', why: 'exit 1 with every node ok' }
}

export type QueueWaitExitClass =
  | { readonly kind: 'genuine'; readonly why: string }
  | {
      readonly kind: 'timeout'
      /** Nodes whose wait timed out before their body ran. */
      readonly timedOut: readonly string[]
      /** Their skipped dependents. */
      readonly skipped: readonly string[]
    }

/** Classify a dispatch exit 75 from its DAG summary; any node outcome but a wait timeout / skip is genuine. */
export function classifyQueueWaitExit(stdout: string, ids: readonly string[]): QueueWaitExitClass {
  const rows = parseDagSummary(stdout)
  if (rows === null) return { kind: 'genuine', why: 'no DAG_DONE summary' }
  const timedOut: string[] = []
  const skipped: string[] = []
  for (const id of ids) {
    const row = rows.get(id)
    if (row === undefined) return { kind: 'genuine', why: `${id} missing from the DAG summary` }
    if (row.status === 'ok') continue
    if (isSkipped(row)) skipped.push(id)
    else if (waitTimedOut(row)) timedOut.push(id)
    else return { kind: 'genuine', why: `${id} ${row.status} exit ${row.exit} (${row.detail})` }
  }
  if (timedOut.length === 0) return { kind: 'genuine', why: 'exit 75 with no timed-out wait' }
  return { kind: 'timeout', timedOut, skipped }
}

export type DispatchExitDecision =
  | {
      readonly kind: 'requeue'
      readonly cause: 'queue-wait-timeout' | 'transient'
      /** Released even though their branch exists (the re-dispatch resumes it). */
      readonly force: readonly string[]
      /** Released only while no `agents/<id>` branch exists. */
      readonly unstarted: readonly string[]
      readonly state: RequeueState
    }
  | { readonly kind: 'delegated'; readonly inFlight: readonly string[] }
  | { readonly kind: 'escalate'; readonly why: string | null; readonly state: RequeueState }
  | { readonly kind: 'complete'; readonly state: RequeueState }

export interface DispatchExitInput {
  readonly code: number | null
  readonly ids: readonly string[]
  readonly stdout: string
  readonly state: RequeueState
  readonly now: number
  /** The first dead upstream (`afterBranches`) of these ids, null while every upstream is alive. */
  readonly deadUpstream: () => string | null
  readonly policy?: RequeuePolicy
}

const without = (state: RequeueState, ids: readonly string[]): RequeueState =>
  Object.fromEntries(Object.entries(state).filter(([id]) => !ids.includes(id)))

const ZERO: RequeueEntry = { exit75: 0, transient: 0, notBefore: 0 }

/** Push `ids` past `notBefore`, spending one `key` retry each (`key` null: the backoff alone). */
const deferred = (
  state: RequeueState,
  ids: readonly string[],
  key: 'exit75' | 'transient' | null,
  notBefore: number,
): RequeueState => ({
  ...state,
  ...Object.fromEntries(
    ids.map(id => {
      const prev = state[id] ?? ZERO
      return [
        id,
        key === null ? { ...prev, notBefore } : { ...prev, [key]: prev[key] + 1, notBefore },
      ]
    }),
  ),
})

/** Pure: what the drainer does with one closed dispatch child (and the retry state it persists). */
export function decideDispatchExit(input: DispatchExitInput): DispatchExitDecision {
  const { code, ids, state, now } = input
  const policy = input.policy ?? REQUEUE_POLICY
  const escalate = (why: string | null): DispatchExitDecision => ({
    kind: 'escalate',
    why,
    state: without(state, ids),
  })
  if (code === 0) return { kind: 'complete', state: without(state, ids) }
  const notBefore = now + policy.backoffMs
  if (code === QUEUE_WAIT_TIMEOUT_EXIT_CODE) {
    const cls = classifyQueueWaitExit(input.stdout, ids)
    if (cls.kind === 'genuine') return escalate(cls.why)
    const dead = input.deadUpstream()
    if (dead !== null) return escalate(`upstream ${dead} is gone`)
    const spent = cls.timedOut.filter(id => (state[id]?.exit75 ?? 0) >= policy.maxExit75Requeues)
    if (spent.length)
      return escalate(
        `exit 75 requeues exhausted (${policy.maxExit75Requeues}) for ${spent.join(', ')}`,
      )
    // A timed-out transient retry never ran its body: it relaunches over its existing branch again.
    const resumable = transientRetryIds(state)
    const next = deferred(
      deferred(state, cls.timedOut, 'exit75', notBefore),
      cls.skipped,
      null,
      notBefore,
    )
    return {
      kind: 'requeue',
      cause: 'queue-wait-timeout',
      force: cls.timedOut.filter(id => resumable.has(id)),
      unstarted: [...cls.timedOut.filter(id => !resumable.has(id)), ...cls.skipped],
      state: next,
    }
  }
  if (code !== 1) return escalate(null)
  const cls = classifyExitOne(input.stdout, ids)
  if (cls.kind === 'genuine') return escalate(null)
  if (cls.kind === 'delegated') return { kind: 'delegated', inFlight: cls.inFlight }
  const spent = cls.transient.filter(
    id => (state[id]?.transient ?? 0) >= policy.maxTransientRetries,
  )
  if (spent.length)
    return escalate(
      `transient retries exhausted (${policy.maxTransientRetries}) for ${spent.join(', ')}`,
    )
  // A skipped dependent only waits out the backoff: it spends none of its own transient budget.
  const next = deferred(
    deferred(state, cls.transient, 'transient', notBefore),
    cls.skipped,
    null,
    notBefore,
  )
  return {
    kind: 'requeue',
    cause: 'transient',
    force: cls.transient,
    unstarted: cls.skipped,
    state: next,
  }
}

/** 0 = present, 1 = absent; anything else (missing repo, bad ref syntax) throws. */
function refExists(repoDir: string, ref: string): boolean {
  const r = spawnSync('git', ['-C', repoDir, 'show-ref', '--verify', '--quiet', ref])
  if (r.error) throw new Error(`git show-ref ${ref}: ${r.error.message}`)
  if (r.status !== 0 && r.status !== 1) throw new Error(`git show-ref ${ref} exited ${r.status}`)
  return r.status === 0
}

/** Every ref or landing record that keeps an upstream branch alive (bare and `agents/` names). */
function upstreamAlive(
  repoDir: string,
  branch: string,
  records: readonly LandingRecord[],
): boolean {
  const names = branch.startsWith('agents/') ? [branch] : [branch, `agents/${branch}`]
  if (records.some(r => names.includes(r.branch))) return true
  return names.some(name =>
    [`refs/heads/${name}`, `refs/remotes/origin/${name}`].some(ref => refExists(repoDir, ref)),
  )
}

/** The first upstream branch of `branches` with no ref and no landing record (null: all alive). */
export function firstDeadUpstream(
  repoDir: string,
  branches: readonly string[],
  records: readonly LandingRecord[],
): string | null {
  return branches.find(b => !upstreamAlive(repoDir, b, records)) ?? null
}

export type SettledDispatchExit = DispatchExitDecision & { readonly released: readonly string[] }

/**
 * Settle one closed drainer dispatch child: decide (decideDispatchExit), persist the retry state, and release the
 * requeued claims (lock holder only). The caller still reports an `escalate` exactly as a plain dispatch failure.
 */
export function settleDispatchExit(o: {
  readonly code: number | null
  readonly ids: readonly string[]
  readonly stdout: string
  readonly backlog: string
  readonly repoDir: string
  readonly launches: Parameters<typeof releaseClaims>[2]
  readonly stateDir: string
  readonly trainQueue: string
  readonly now: number
}): SettledDispatchExit {
  const statePath = requeueStatePath(o.stateDir)
  const state = readRequeueState(statePath)
  const afterBranches = (o.launches?.claims ?? [])
    .filter(claim => o.ids.includes(claim.stream))
    .flatMap(claim => claim.job.afterBranches ?? [])
  const decision = decideDispatchExit({
    code: o.code,
    ids: o.ids,
    stdout: o.stdout,
    state,
    now: o.now,
    deadUpstream: () =>
      firstDeadUpstream(o.repoDir, afterBranches, readTrainLandingRecords(o.trainQueue)),
  })
  // Fail closed before anything persists or reopens: a started stream outside a transient retry is never requeued.
  const stranded =
    decision.kind === 'requeue'
      ? decision.unstarted.filter(id => refExists(o.repoDir, `refs/heads/agents/${id}`))
      : []
  const settled: DispatchExitDecision = stranded.length
    ? {
        kind: 'escalate',
        why: `requeue would strand started ${stranded.join(', ')} (agents/<id> exists)`,
        state: without(state, o.ids),
      }
    : decision
  // The backoff is on disk before any claim reopens, so the next tick can never plan it early.
  if ('state' in settled && JSON.stringify(settled.state) !== JSON.stringify(state))
    writeRequeueState(statePath, settled.state)
  if (settled.kind !== 'requeue') return { ...settled, released: [] }
  const released = releaseClaims(o.backlog, [...settled.force, ...settled.unstarted], o.launches)
  return { ...settled, released }
}
