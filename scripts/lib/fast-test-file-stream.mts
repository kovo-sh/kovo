/**
 * The fast-test runner's ONE unit pool (`run-fast-tests.sh`), fed by a unit source: the static selection, or the
 * merge gate's incremental batch stream (`run-fast-tests.sh --files-stream <token>`, coordinator:
 * `gate-batch-dispatch.mts`).
 *
 * Pool (`runUnitPool`): up to `jobs` workers take planned units from one queue kept in `unitOrder` (affected first, then
 * longest-expected first) across every group the source delivered, so a long file from a later batch starts before
 * short files still queued from an earlier one, and a slot that frees never waits for a batch boundary. Units a run
 * hands back (`requeue`: a warm file the warm run could not settle, re-run isolated) go to the front. While fewer than `jobs`
 * units are queued the pool asks the source for its next group, so the next batch's delivery overlaps the work in
 * flight. A group is settled once every unit it holds (requeued ones included) finished. `jobs` is a fixed budget, or
 * a `PoolSchedule` (GATE-SLOTS-6 a): `ceiling` workers, of which at most `liveSlots(inflight)` (re-read before every
 * unit start: the node's free cores right now) run at once, and `orderSeed` (`KOVO_TEST_ORDER_SEED`) rotating the
 * order of equal-priority units by a seeded hash instead of the path. Lookahead pulls stop once the queue holds the
 * live allowance (GATE-LIVE-CLAMP b), not the ceiling: a clamped shard leaves undelivered batches to its siblings.
 *
 * Failures (`onFailure`): `run-all` runs every unit and the caller retries at the end. `settle` stops asking the source
 * for groups at the first failing result and runs `settle(failed)` (the runner's isolated flake retry) with nothing in
 * flight: true = every failure was a contention flake, the pool resumes; false = a real failure, the pool stops and
 * later batches never run. `after` says what still runs first: `in-flight` (the merge gate's fail-fast) abandons the
 * queued units; `delivered` (a `--json` stream: pre-enqueue reports every failing file) finishes every unit already
 * delivered, a batch asked for before the failure included.
 *
 * Gate batch source (`openGateBatchSource`): the static head is group 0; for batch n it announces
 * `[gate-batch] WANT <token> <n> <inbox>`, waits for `<inbox>/<n>` (written atomically by the coordinator over ssh)
 * and delivers it as group n; a batch whose first line is `END` ends the source (`[gate-batch] END <token> <n>`).
 * A settled group is announced `HEAD <token> files=<k> rc=<rc>` (head) or `DONE <token> <n> files=<k> rc=<rc>`
 * (the coordinator's ledger); a delivered batch still open when the pool stops is `KILLED` (never DONE). Markers go to
 * stdout and, when `KOVO_GATE_BATCH_SIGNAL` names a file, are appended there too: worker-gate relays that file to the
 * gate's own stdout, because the runner's stdout is a phase log only read after the run. The inbox is
 * `<cwd>/.kovo/gate-batches/<token>` (inside the gate worktree, removed on close and by the remote cleanup trap).
 * No batch within BATCH_WAIT_MS (coordinator gone, or its delivery failed) is announced `STARVED <token> <n>` and
 * rejects `next()`: the runner exits 1, and the marker tells the coordinator that exit is no verdict on the tests.
 * A coordinator that has no batch for it yet says so again and again (`batchHoldPath`): each time the wait starts anew.
 * A pool that stops during a wait announces `END <token> <n>` before its inbox goes: no batch can reach it any more.
 *
 * Idle telemetry (`PoolTiming`, handed to `close`): over `slots` = max(1, jobs) worker slots for `wallMs`,
 * `busyWorkerMs` (slot-ms inside `run`, child spawn included) + `idleWorkerMs` = slots x wall. Idle slot-ms split
 * (disjoint, sums to idle): `settleMs` (a failure paused the pool: waiting for in-flight units, then `settle`),
 * `drainMs` (after the last unit started: the tail), `waitBatchMs` (nothing queued, a `next()` outstanding) and
 * `blockedMs` (the rest), itself split against the live allowance (GATE-LIVE-CLAMP c, disjoint, sums to blocked):
 * `liveClampMs` (slots above the allowance), `limitedMs` (slots under it, units queued but held back by the `limited`
 * cap) and `emptyQueueMs` (slots under it, nothing queued nor being pulled). The gate source
 * prints it once as `GATE_POOL_TIMING {json}` and stamps every marker with ` t=<ms since the first next()>` (the
 * pool's start), appended last so field-position parsers keep working. The record's `hostSlots` is the host slot pool
 * at that moment (capacity now / lowest, and what a merge gate left out). Telemetry only: it never steers the pool.
 */
import { appendFileSync, existsSync, mkdirSync, readFileSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import type { GateRankStats } from './dynamic-test-slots.mts'

/** A planned unit: one warm or isolated file (fields read by the pool). */
export interface PoolUnit {
  readonly files: readonly string[]
  readonly expectedMs: number
  readonly affected: boolean
}
/** A settled per-file result. */
export interface PoolResult {
  readonly file: string
  readonly ok: boolean
}
/** What the pool hands each run: `overlapped` turns true once any other unit ran beside it. */
export interface PoolSlot {
  overlapped: boolean
}
export interface UnitGroup<U> {
  readonly id: number
  readonly units: readonly U[]
}
/** Where a run's worker-slot time went (see the header); integer ms. */
export interface PoolTiming {
  readonly slots: number
  readonly units: number
  readonly wallMs: number
  readonly busyWorkerMs: number
  readonly idleWorkerMs: number
  readonly waitBatchMs: number
  readonly drainMs: number
  readonly settleMs: number
  readonly blockedMs: number
  readonly liveClampMs: number
  readonly limitedMs: number
  readonly emptyQueueMs: number
}
export interface UnitSource<R> {
  /** The next group, or null once the source is exhausted. The pool keeps at most one call outstanding. */
  next(): Promise<UnitGroup<PoolUnit & object> | null>
  /** Every unit of group `id` finished; `ok` = no unsettled failing result among `results`. */
  settled(id: number, results: readonly R[], ok: boolean): void
  /** The pool is done (`stopped`: fail-fast or a source error); open groups are abandoned. */
  close(stopped: boolean, timing: PoolTiming): void
}
export interface PoolRun<U, R> {
  readonly results: readonly R[]
  readonly requeue: readonly U[]
}
/** A live pool schedule (see the header); a bare `jobs` number is the fixed `{ ceiling: jobs }` schedule. */
export interface PoolSchedule {
  readonly ceiling: number
  /** Slots allowed for the next unit start given the units in flight (>= 1). */
  readonly liveSlots: (inflight: number) => number
  readonly orderSeed: string | null
}
/** What a failing result does to the pool (see the header). */
export type FailurePolicy<R> =
  | { readonly kind: 'run-all' }
  | {
      readonly kind: 'settle'
      readonly after: 'in-flight' | 'delivered'
      readonly settle: (failed: readonly R[]) => Promise<boolean>
    }
export interface PoolOptions<U extends PoolUnit, R extends PoolResult> {
  readonly jobs: number | PoolSchedule
  /** At most `max` concurrent units for which `test` holds (tests/ui Chromium suites). */
  readonly limited: { readonly test: (unit: U) => boolean; readonly max: number }
  readonly source: UnitSource<R>
  readonly run: (unit: U, slot: PoolSlot) => Promise<PoolRun<U, R>>
  readonly onFailure: FailurePolicy<R>
}
export interface PoolOutcome<R> {
  readonly results: R[]
  /** A real failure or an error stopped the pool: later groups (and, failing fast, queued units) never ran. */
  readonly stopped: boolean
}

/** Queue order: affected first (fail fast), then longest expected first (LPT), stable tie-break by path. */
export function unitOrder(a: PoolUnit, b: PoolUnit): number {
  return (
    Number(b.affected) - Number(a.affected) ||
    b.expectedMs - a.expectedMs ||
    a.files[0].localeCompare(b.files[0])
  )
}

/** 32-bit FNV-1a: the seeded tie-break key (deterministic per seed, uncorrelated with the path order). */
function fnv1a(text: string): number {
  let h = 0x811c9dc5
  for (let i = 0; i < text.length; i += 1) h = Math.imul(h ^ text.charCodeAt(i), 0x01000193)
  return h >>> 0
}

/** `unitOrder` whose equal-priority ties break by `fnv1a(seed, path)`: each seed runs neighbours in a new order. */
function seededUnitOrder(seed: string | null): (a: PoolUnit, b: PoolUnit) => number {
  if (seed === null) return unitOrder
  const key = (u: PoolUnit) => fnv1a(`${seed}\0${u.files[0]}`)
  return (a, b) =>
    Number(b.affected) - Number(a.affected) ||
    b.expectedMs - a.expectedMs ||
    key(a) - key(b) ||
    a.files[0].localeCompare(b.files[0])
}

/** A source over one fixed group (the static selection): group 0, then exhausted. */
export function staticUnitSource<R>(units: readonly (PoolUnit & object)[]): UnitSource<R> {
  let given = false
  return {
    next: async () => (given ? null : ((given = true), { id: 0, units })),
    settled: () => {},
    close: () => {},
  }
}

/** What the pool sat in since the last change; `blocked` carries the live allowance and whether units were queued. */
type IdleState =
  | { readonly kind: 'settle' }
  | { readonly kind: 'waitBatch' }
  | { readonly kind: 'blocked'; readonly queued: boolean; readonly allowance: number }
type TailBucket = 'waitBatch' | 'liveClamp' | 'limited' | 'emptyQueue'
const emptyTail = (): Record<TailBucket, number> => ({
  waitBatch: 0,
  liveClamp: 0,
  limited: 0,
  emptyQueue: 0,
})
/** Integrates idle and busy worker-slot time between pool state changes (`tick` before every change). */
function slotMeter(slots: number) {
  const t0 = performance.now()
  let last = t0
  let busy = 0
  let units = 0
  const idle = { settle: 0, ...emptyTail() }
  // Idle slot-ms since the latest unit start: the drain once no unit starts again (settle stays settle).
  let tail = emptyTail()
  const add = (bucket: TailBucket, slotMs: number) => {
    idle[bucket] += slotMs
    tail[bucket] += slotMs
  }
  return {
    tick(inflight: number, state: IdleState) {
      const now = performance.now()
      const dt = now - last
      last = now
      busy += inflight * dt
      const free = Math.max(0, slots - inflight)
      switch (state.kind) {
        case 'settle':
          idle.settle += free * dt
          return
        case 'waitBatch':
          return add('waitBatch', free * dt)
        case 'blocked': {
          const clamped = Math.max(0, slots - Math.max(inflight, state.allowance))
          add('liveClamp', clamped * dt)
          return add(state.queued ? 'limited' : 'emptyQueue', (free - clamped) * dt)
        }
        default:
          return assertNever(state)
      }
    },
    started() {
      units += 1
      tail = emptyTail()
    },
    finish(): PoolTiming {
      const ms = (n: number) => Math.round(n)
      const split = {
        liveClampMs: ms(idle.liveClamp - tail.liveClamp),
        limitedMs: ms(idle.limited - tail.limited),
        emptyQueueMs: ms(idle.emptyQueue - tail.emptyQueue),
      }
      const parts = {
        waitBatchMs: ms(idle.waitBatch - tail.waitBatch),
        drainMs: ms(tail.waitBatch + tail.liveClamp + tail.limited + tail.emptyQueue),
        settleMs: ms(idle.settle),
        blockedMs: split.liveClampMs + split.limitedMs + split.emptyQueueMs,
      }
      return {
        slots,
        units,
        wallMs: ms(last - t0),
        busyWorkerMs: ms(busy),
        idleWorkerMs: parts.waitBatchMs + parts.drainMs + parts.settleMs + parts.blockedMs,
        ...parts,
        ...split,
      }
    },
  }
}

function assertNever(x: never): never {
  throw new Error(`unreachable: ${JSON.stringify(x)}`)
}

interface Entry<U> {
  readonly unit: U
  readonly group: number
}
interface GroupState<R> {
  remaining: number
  readonly results: R[]
  done: boolean
}

const fixedSchedule = (jobs: number): PoolSchedule => ({
  ceiling: jobs,
  liveSlots: () => jobs,
  orderSeed: null,
})

export async function runUnitPool<U extends PoolUnit, R extends PoolResult>(
  o: PoolOptions<U, R>,
): Promise<PoolOutcome<R>> {
  const plan: PoolSchedule = typeof o.jobs === 'number' ? fixedSchedule(o.jobs) : o.jobs
  const jobs = Math.max(1, plan.ceiling)
  const order = seededUnitOrder(plan.orderSeed)
  const front: Entry<U>[] = []
  const queue: Entry<U>[] = []
  const results: R[] = []
  const groups = new Map<number, GroupState<R>>()
  const unsettled = new Set<R>()
  const running = new Set<PoolSlot>()
  let inflight = 0
  let limitedInflight = 0
  let pulling = false
  let ended = false
  let failing = false
  let settling = false
  let stopped = false
  let error: unknown = null
  const waiters: (() => void)[] = []
  const policy = o.onFailure
  const finishesDelivered = policy.kind === 'settle' && policy.after === 'delivered'
  const wake = () => waiters.splice(0).forEach(w => w())
  const meter = slotMeter(jobs)
  // The latest live allowance the pool acted on (telemetry reads it; only take / pull ask the schedule).
  let allowance = jobs
  /** Account the time since the last change to the bucket the pool sat in (call BEFORE mutating its state). */
  const tick = () => {
    const queued = front.length + queue.length > 0
    meter.tick(
      inflight,
      settling || (failing && !(finishesDelivered && queued))
        ? { kind: 'settle' }
        : !queued && pulling
          ? { kind: 'waitBatch' }
          : { kind: 'blocked', queued, allowance },
    )
  }
  /** Re-read the live allowance; a change closes the interval spent under the previous one. */
  const liveAllowance = () => {
    const next = Math.max(1, Math.min(jobs, plan.liveSlots(inflight)))
    if (next !== allowance) tick()
    allowance = next
    return next
  }

  const finishGroup = (id: number, g: GroupState<R>) => {
    g.done = true
    o.source.settled(id, g.results, !g.results.some(r => unsettled.has(r)))
  }
  const maybeSettle = (id: number) => {
    const g = groups.get(id) as GroupState<R>
    if (!g.done && g.remaining === 0 && !g.results.some(r => unsettled.has(r))) finishGroup(id, g)
  }
  const pull = () => {
    if (pulling || ended || stopped || failing) return
    // Look ahead only up to the live allowance: a clamped pool leaves later batches to sibling shards.
    if (front.length + queue.length >= liveAllowance()) return
    tick()
    pulling = true
    o.source.next().then(
      g => {
        tick()
        pulling = false
        if (g === null) ended = true
        else {
          groups.set(g.id, { remaining: g.units.length, results: [], done: false })
          queue.push(...g.units.map(unit => ({ unit: unit as U, group: g.id })))
          queue.sort((a, b) => order(a.unit, b.unit))
          maybeSettle(g.id)
          pull()
        }
        wake()
      },
      (err: unknown) => {
        tick()
        pulling = false
        error ??= err
        stopped = true
        wake()
      },
    )
  }
  const takeFrom = (list: Entry<U>[]): Entry<U> | undefined => {
    const idx = limitedInflight < o.limited.max ? 0 : list.findIndex(e => !o.limited.test(e.unit))
    return idx === -1 || idx >= list.length ? undefined : list.splice(idx, 1)[0]
  }
  const take = (): Entry<U> | undefined => {
    if (stopped || (failing && !finishesDelivered)) return undefined
    // Live sizing: a slot the node's free cores cannot back right now stays idle until a unit finishes.
    if (inflight > 0 && inflight >= liveAllowance()) {
      pull() // keep the lookahead under the clamp too: the next batch lands before a slot frees
      return undefined
    }
    tick()
    const e = takeFrom(front) ?? takeFrom(queue)
    pull()
    return e
  }
  const resolveFailures = async () => {
    tick()
    settling = true
    try {
      const failed = [...unsettled]
      if (policy.kind === 'settle' && (await policy.settle(failed))) {
        failed.forEach(r => unsettled.delete(r))
        failing = false
        for (const id of groups.keys()) maybeSettle(id)
        pull()
      } else {
        stopped = true
        for (const [id, g] of groups) if (!g.done && g.remaining === 0) finishGroup(id, g)
      }
    } catch (err) {
      error ??= err
      stopped = true
    } finally {
      tick()
      settling = false
      wake()
    }
  }
  const runEntry = async (e: Entry<U>) => {
    const isLimited = o.limited.test(e.unit)
    const g = groups.get(e.group) as GroupState<R>
    meter.started()
    inflight += 1
    if (isLimited) limitedInflight += 1
    const slot: PoolSlot = { overlapped: running.size > 0 }
    for (const other of running) other.overlapped = true
    running.add(slot)
    try {
      const out = await o.run(e.unit, slot)
      tick()
      results.push(...out.results)
      g.results.push(...out.results)
      for (const r of out.results) {
        if (r.ok || policy.kind === 'run-all') continue
        unsettled.add(r)
        failing = true
      }
      front.unshift(...out.requeue.map(unit => ({ unit, group: e.group })))
      g.remaining += out.requeue.length
    } catch (err) {
      tick()
      error ??= err
      stopped = true
    } finally {
      tick()
      running.delete(slot)
      inflight -= 1
      if (isLimited) limitedInflight -= 1
      g.remaining -= 1
      maybeSettle(e.group)
      wake()
    }
  }
  const worker = async () => {
    for (;;) {
      const e = take()
      if (e !== undefined) {
        await runEntry(e)
        continue
      }
      if (inflight === 0 && !settling) {
        if (failing && !stopped) {
          // A batch asked for before the failure is claimed by this shard: its files run before the settle.
          if (!(finishesDelivered && pulling)) {
            await resolveFailures()
            continue
          }
        } else if (stopped || (ended && front.length + queue.length === 0)) return
      }
      await new Promise<void>(res => waiters.push(res))
    }
  }

  pull()
  await Promise.all(Array.from({ length: jobs }, worker))
  tick()
  o.source.close(stopped, meter.finish())
  if (error !== null) throw error
  return { results, stopped }
}

const POLL_MS = 50

/** The runner's host slot pool in `GATE_POOL_TIMING` (run-fast-tests.d.mts TestSlotStats). */
export interface HostSlotTelemetry {
  readonly capacity: number
  readonly minCapacity: number
  readonly rank: GateRankStats | null
}

export interface GateBatchSourceOptions {
  readonly token: string
  /** The static head (`--file` / `--files-from`), already planned into units; no head when `headFiles` is 0. */
  readonly head: readonly (PoolUnit & object)[]
  readonly headFiles: number
  /** A delivered batch's files -> planned units (the runner validates, classifies, builds for and plans them). */
  readonly plan: (
    files: readonly string[],
  ) => readonly (PoolUnit & object)[] | Promise<readonly (PoolUnit & object)[]>
  /** Gate worktree root (the runner's cwd). */
  readonly root: string
  readonly env: NodeJS.ProcessEnv
  readonly write: (line: string) => void
  /** Longest wait for the next batch without a sign of life (default BATCH_WAIT_MS). */
  readonly waitMs: number | null
  /** The host slot pool when the pool drained; null: this runner is not metered. */
  readonly hostSlots: () => HostSlotTelemetry | null
}

/** The merge gate's incremental batch stream as a pool source (see the header). */
export async function openGateBatchSource<R extends PoolResult>(
  o: GateBatchSourceOptions,
): Promise<UnitSource<R>> {
  const { BATCH_END, BATCH_WAIT_MS, GATE_BATCH_TOKEN_RE, batchHoldPath, gateBatchInbox } =
    await import('./gate-batch-dispatch.mts')
  const { SAFE_TEST_PATH_RE } = await import('./gate-shard-balance.mts')
  if (!GATE_BATCH_TOKEN_RE.test(o.token))
    throw new Error(`--files-stream token must match ${GATE_BATCH_TOKEN_RE}`)
  const inbox = gateBatchInbox(o.root, o.token)
  rmSync(inbox, { recursive: true, force: true })
  mkdirSync(inbox, { recursive: true, mode: 0o700 })
  const sink = o.env.KOVO_GATE_BATCH_SIGNAL ?? ''
  const waitMs = o.waitMs ?? BATCH_WAIT_MS
  let origin: number | null = null // the pool's start: its first next() call
  const signal = (fields: string) => {
    const line = `[gate-batch] ${fields} t=${Math.round(performance.now() - (origin ?? performance.now()))}`
    o.write(line)
    if (sink) appendFileSync(sink, `${line}\n`)
  }
  /** Batch file -> its test files, or null for END. A malformed batch is a coordinator bug: thrown. */
  const readBatch = (path: string): string[] | null => {
    const lines = readFileSync(path, 'utf8').split('\n').filter(Boolean)
    if (lines[0] === BATCH_END) return null
    const bad = lines.find(l => !SAFE_TEST_PATH_RE.test(l))
    if (bad !== undefined || lines.length === 0)
      throw new Error(`malformed batch ${path}: ${JSON.stringify(bad ?? '<empty>')}`)
    return lines
  }
  const open = new Map<number, number>() // delivered, unsettled batch -> its file count
  let n = 1
  let headGiven = o.headFiles === 0
  let closed = false
  let waiting = false
  return {
    async next() {
      origin ??= performance.now()
      if (!headGiven) {
        headGiven = true
        return { id: 0, units: o.head }
      }
      signal(`WANT ${o.token} ${n} ${inbox}`)
      const path = join(inbox, String(n))
      const hold = batchHoldPath(path)
      let since = Date.now()
      waiting = true
      while (!existsSync(path)) {
        if (closed) return null
        if (existsSync(hold)) {
          rmSync(hold, { force: true })
          since = Date.now()
        }
        if (Date.now() - since > waitMs) {
          waiting = false
          signal(`STARVED ${o.token} ${n}`)
          throw new Error(`no batch ${n} within ${waitMs}ms`)
        }
        await new Promise(res => setTimeout(res, POLL_MS))
      }
      waiting = false
      const files = readBatch(path)
      const id = n++
      if (files === null) {
        signal(`END ${o.token} ${id}`)
        return null
      }
      open.set(id, files.length)
      return { id, units: await o.plan(files) }
    },
    settled(id, results, ok) {
      const rc = ok ? 0 : 1
      if (id === 0) return signal(`HEAD ${o.token} files=${o.headFiles} rc=${rc}`)
      signal(`DONE ${o.token} ${id} files=${open.get(id) ?? results.length} rc=${rc}`)
      open.delete(id)
    },
    close(_stopped, timing) {
      closed = true
      for (const [id, files] of open) signal(`KILLED ${o.token} ${id} files=${files} rc=143`)
      open.clear()
      if (waiting) signal(`END ${o.token} ${n}`)
      const record = { token: o.token, ...timing, hostSlots: o.hostSlots() }
      o.write(`GATE_POOL_TIMING ${JSON.stringify(record)}`)
      rmSync(inbox, { recursive: true, force: true })
    },
  }
}
