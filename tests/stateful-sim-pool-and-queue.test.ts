/**
 * Worker-registry + merge-train queue stateful concurrency simulation (`tests/sim/stateful-sim.ts`) over the REAL
 * `scripts/lib/worker-registry.mjs` (owner-checked `<registry>.lock` read-modify-write) and the REAL
 * `scripts/lib/merge-train-queue.mjs` (`flock` + tmp/rename queue), each in a per-world temp dir.
 *
 *   - registry: 2..4 concurrent worker lifecycles (start -> model switch -> exit) interleaved by recorded schedule
 *     picks, orphaned exits from superseded handles, crashes (dead PIDs), clock jumps past the stale / finished prune
 *     windows and stale `<registry>.lock` files (dead holder, token-less) that must be reclaimed.
 *     `inv:registry_no_lost_upsert`: every acknowledged upsert survives with its latest patch unless legitimately
 *     pruned; `inv:registry_owner_guard`: a refused owner-checked upsert really faced a foreign owner.
 *   - queue: concurrent producers (fresh-SHA / same-SHA re-enqueues), live consumers (claim -> settle via
 *     merge-batch results / landed / failed / release), crashed consumers (dead-PID claims reclaimed), main moving
 *     (failed tickets re-armed) and stale lock-owner files.
 *     `inv:queue_no_duplicate_active_claim`: a ticket is never claimed while another live claim on it is unsettled;
 *     `inv:queue_merged_never_regresses`: a landed SHA stays landed (only a brand-new SHA re-queues the branch).
 *
 * Planted-bug self-validation: a non-atomic registry read-modify-write and an out-of-lock queue claim are caught,
 * shrunk to <= 3 steps and replayed from their `ksim1_` tokens.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, utimesSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  check,
  decodeReplayToken,
  runStatefulSim,
  type SimAction,
  type SimReport,
  type SimTask,
  type StatefulModel,
  type StepContext,
} from './sim/stateful-sim.ts'

const SCRIPTS = join(resolve(dirname(fileURLToPath(import.meta.url)), '..'), 'scripts')
const load = (rel: string): Promise<unknown> => import(pathToFileURL(join(SCRIPTS, rel)).href)

type Row = Record<string, unknown> & { seq?: number; pid?: number }
interface Registry {
  readonly workers: Record<string, Row>
}
interface RegistryModule {
  upsertWorkerRegistry(
    path: string,
    key: string,
    patch: Row,
    opts: { now: number; isAlive: (pid: unknown) => boolean; ownerPid?: number },
  ): Row | null
  workerRegistryKey(worktree: string, branch: string, env: Record<string, string>): string
}
interface SyncPrioritiesModule {
  readJson(path: string): Registry | null
  reconcileRegistry(
    raw: unknown,
    opts: { now: number; isAlive: (pid: unknown) => boolean },
  ): Registry
  writeFileAtomic(path: string, text: string): void
  STALE_PRUNE_MS: number
  FINISHED_PRUNE_MS: number
}
interface Ticket {
  readonly branch: string
  readonly sha: string
  readonly state: string
  readonly claimedBy?: number | null
  readonly enqueuedAt?: string
}
interface QueueFile {
  entries: Ticket[]
}
interface QueueModule {
  enqueueBranch(
    ticket: { branch: string; sha: string; mainSha?: string },
    o: { file: string },
  ): Ticket
  dequeueReadyBatch(o: { file: string; max: number; claimant: number }): Ticket[]
  applyBatchResults(
    claimed: readonly Ticket[],
    results: readonly { branch: string; status: string }[],
    o: { file: string; mainSha: string },
  ): unknown
  markLanded(branch: string, sha: string, o: { file: string }): boolean
  markFailed(branch: string, sha: string, o: { file: string; mainSha: string }): boolean
  releaseClaims(claimed: readonly Ticket[], o: { file: string }): unknown
  readQueue(file: string): QueueFile
  withQueue<T>(file: string, mutate: (q: QueueFile) => T): T
}

const registry = (await load('lib/worker-registry.mjs')) as RegistryModule
const sync = (await load('sync-priorities.mjs')) as SyncPrioritiesModule
const queue = (await load('lib/merge-train-queue.mjs')) as QueueModule

/**
 * A PID the kernel can never allocate, so `kill(pid, 0)` always reports ESRCH: crashed consumers and dead lock holders.
 * Never a reaped child's PID: under gate load the kernel recycles it, the "dead" holder looks alive and every upsert
 * blocks for the full lock timeout. Linux caps PIDs at PID_MAX_LIMIT (2^22); macOS / BSD stay far below that.
 */
const DEAD_PID = 2 ** 30
const T0 = Date.parse('2026-12-11T00:00:00.000Z')
const iso = (ms: number) => new Date(ms).toISOString()
const pick = <T>(ctx: StepContext, xs: readonly T[]): T => xs[ctx.draw(xs.length)]!
const tempDir = (tag: string) => mkdtempSync(join(tmpdir(), `kovo-ssim-${tag}-`))

// ==== worker registry ==============================================================================================

type RegistryPlant = 'non_atomic_rmw'
const STREAMS = ['alpha', 'bravo', 'charlie', 'delta', 'echo', 'foxtrot'] as const
const CLOCK_JUMPS = [60_000, sync.STALE_PRUNE_MS + 1, sync.FINISHED_PRUNE_MS + 1] as const

interface Acked {
  readonly seq: number
  readonly pid: number
  readonly running: boolean
  readonly touched: number
}
interface Handle {
  readonly key: string
  readonly pid: number
}
interface RegistryWorld {
  readonly dir: string
  readonly path: string
  readonly plant: RegistryPlant | null
  readonly dead: Set<number>
  /** Model: the last acknowledged upsert per key (never mutated by the registry under test). */
  readonly acked: Map<string, Acked>
  /** Exited handles kept around so a superseded worker can try a late (orphaned) exit. */
  readonly handles: Handle[]
  readonly stats: Map<string, number>
  clock: number
  seq: number
  nextPid: number
}

/** Remote `pool-exec` worktrees share the basename `wt`: their row key is the target stream (`KOVO_REMOTE_BRANCH`). */
function workerKey(stream: string, remote: boolean): string {
  if (!remote) return registry.workerRegistryKey(`/srv/worktrees/${stream}`, `agents/${stream}`, {})
  const env = { KOVO_REMOTE_BRANCH: `agents/${stream}` }
  return registry.workerRegistryKey(`/tmp/kovo-remote-${stream}/wt`, 'kovo-job-1', env)
}

const bump = (stats: Map<string, number>, k: string) => stats.set(k, (stats.get(k) ?? 0) + 1)

/** One upsert through the production path (or the planted non-atomic read-modify-write); acks into the model. */
async function upsert(
  w: RegistryWorld,
  key: string,
  patch: Row,
  ownerPid: number | null,
  yieldPoint: () => Promise<void>,
): Promise<Row | null> {
  const isAlive = (pid: unknown) => typeof pid === 'number' && !w.dead.has(pid)
  const now = w.clock
  const seq = ++w.seq
  const full: Row = { ...patch, seq }
  let row: Row | null
  if (w.plant === 'non_atomic_rmw') {
    const reg = sync.reconcileRegistry(sync.readJson(w.path), { now, isAlive })
    await yieldPoint() // the planted bug: another writer may publish between this read and our write
    row = { ...reg.workers[key], ...full, updatedAt: iso(now) }
    reg.workers[key] = row
    sync.writeFileAtomic(w.path, `${JSON.stringify(reg, null, 2)}\n`)
  } else {
    const opts = { now, isAlive, ...(ownerPid === null ? {} : { ownerPid }) }
    row = registry.upsertWorkerRegistry(w.path, key, full, opts)
  }
  if (row === null) {
    const current = sync.readJson(w.path)?.workers[key]
    check(
      current?.pid !== undefined && current.pid !== ownerPid,
      'inv:registry_owner_guard',
      () => `${key}: upsert by owner ${ownerPid} refused, but the row is owned by ${current?.pid}`,
    )
    bump(w.stats, 'ownerRefusals')
    return null
  }
  const touched = Date.parse(String(row.finishedAt ?? row.updatedAt ?? row.startedAt ?? '')) || 0
  w.acked.set(key, { seq, pid: Number(row.pid), running: row.status === 'running', touched })
  return row
}

/** A legitimately prunable row (dead running PID past the stale window, finished past the finished window). */
function prunable(w: RegistryWorld, a: Acked): boolean {
  const age = w.clock - a.touched
  if (a.running) return w.dead.has(a.pid) && age > sync.STALE_PRUNE_MS
  return age > sync.FINISHED_PRUNE_MS
}

function lifecycle(w: RegistryWorld, key: string, ctx: StepContext): SimTask {
  const pid = w.nextPid++
  const model = ctx.draw(2) === 0
  const exitStatus = pick(ctx, ['done', 'failed', 'handoff'] as const)
  return async yieldPoint => {
    const started = { stream: key, pid, status: 'running', startedAt: iso(w.clock) }
    await upsert(w, key, { ...started, exitCode: null, finishedAt: null }, null, yieldPoint)
    await yieldPoint()
    if (model) {
      await upsert(w, key, { model: 'fallback-model' }, pid, yieldPoint)
      await yieldPoint()
    }
    const exit = { status: exitStatus, exitCode: exitStatus === 'done' ? 0 : 1 }
    await upsert(w, key, { ...exit, finishedAt: iso(w.clock) }, pid, yieldPoint)
    w.handles.push({ key, pid })
  }
}

function registryModel(
  plant: RegistryPlant | null,
  stats = new Map<string, number>(),
): StatefulModel<RegistryWorld> {
  const actions: SimAction<RegistryWorld>[] = [
    {
      name: 'concurrentWorkerLifecycles',
      run: (w, ctx) => {
        const n = 2 + ctx.draw(3)
        const base = ctx.draw(STREAMS.length)
        const remote = ctx.draw(2) === 1
        // Distinct worker ids per batch (the property: distinct ids never lose a row).
        const keys = Array.from({ length: n }, (_, i) =>
          workerKey(STREAMS[(base + i) % STREAMS.length]!, remote),
        )
        bump(stats, 'batches')
        return ctx.concurrently(keys.map(key => lifecycle(w, key, ctx)))
      },
    },
    {
      name: 'crashRunningWorker',
      run: async (w, ctx) => {
        const key = workerKey(pick(ctx, STREAMS), false)
        const pid = w.nextPid++
        const start = { stream: key, pid, status: 'running', startedAt: iso(w.clock) }
        await upsert(w, key, start, null, async () => undefined)
        w.dead.add(pid) // the worker dies without registering its exit
        bump(stats, 'crashes')
      },
    },
    {
      name: 'orphanedExit',
      run: async (w, ctx) => {
        if (w.handles.length === 0) return
        const h = pick(ctx, w.handles)
        const patch = { status: 'failed', exitCode: 1, finishedAt: iso(w.clock) }
        const row = await upsert(w, h.key, patch, h.pid, async () => undefined)
        bump(stats, row === null ? 'orphansRefused' : 'orphansAccepted')
      },
    },
    {
      name: 'advanceClock',
      run: (w, ctx) => {
        w.clock += pick(ctx, CLOCK_JUMPS)
        bump(stats, 'clockJumps')
      },
    },
    {
      name: 'staleLockLeftBehind',
      run: (w, ctx) => {
        // A dead holder's lock, or a token-less lock stale by mtime: the next upsert must reclaim it, never wedge.
        const lock = `${w.path}.lock`
        const deadHolder = ctx.draw(2) === 0
        writeFileSync(lock, deadHolder ? `${DEAD_PID}:deadbeef0000` : '')
        if (!deadHolder)
          utimesSync(lock, new Date(Date.now() - 60_000), new Date(Date.now() - 60_000))
        bump(stats, 'staleLocks')
      },
    },
  ]
  return {
    name: `worker-registry${plant ? `[${plant}]` : ''}`,
    actions,
    setup: () => {
      const dir = tempDir('registry')
      return {
        ...{ dir, path: join(dir, 'worker-registry.json'), plant, dead: new Set<number>() },
        ...{ acked: new Map(), handles: [], stats, clock: T0, seq: 0, nextPid: 900_000 },
      }
    },
    teardown: w => rmSync(w.dir, { recursive: true, force: true }),
    invariants: w => {
      const rows = sync.readJson(w.path)?.workers ?? {}
      for (const [key, a] of w.acked) {
        const row = rows[key]
        if (row === undefined && prunable(w, a)) continue
        check(
          row?.seq === a.seq,
          'inv:registry_no_lost_upsert',
          () => `${key}: acknowledged upsert #${a.seq} lost (row holds #${row?.seq ?? 'nothing'})`,
        )
      }
    },
  }
}

// ==== merge-train queue ============================================================================================

type QueuePlant = 'claim_outside_lock'
const BRANCHES = ['agents/stream-a', 'agents/stream-b', 'agents/stream-c'] as const
const VERDICTS = ['MERGED', 'GATE_FAILED', 'BASE_MOVED', 'MAIN_RED'] as const
const sha40 = (n: number) => n.toString(16).padStart(40, '0')

interface QueueWorld {
  readonly dir: string
  readonly file: string
  readonly plant: QueuePlant | null
  /** Live consumers' unsettled claims (`branch@sha` -> consumer). Dead-PID claims are reclaimable, never tracked. */
  readonly active: Map<string, string>
  /** Every SHA that ever landed, per branch. */
  readonly landed: Map<string, Set<string>>
  /** The SHA each producer last pushed, per branch. */
  readonly heads: Map<string, string>
  readonly stats: Map<string, number>
  mainSha: string
  shaCounter: number
}

const claimKey = (t: Pick<Ticket, 'branch' | 'sha'>) => `${t.branch}@${t.sha.slice(-6)}`

/** Claim through the production path (or the planted read-then-claim race); checks the no-duplicate invariant. */
async function claim(
  w: QueueWorld,
  consumer: string,
  claimant: number,
  max: number,
  yieldPoint: () => Promise<void>,
): Promise<Ticket[]> {
  let got: Ticket[]
  if (w.plant === 'claim_outside_lock') {
    const ready = queue
      .readQueue(w.file)
      .entries.filter(e => e.state === 'queued')
      .slice(0, max)
    await yieldPoint() // the planted bug: the claim is decided outside the queue lock
    const keys = new Set(ready.map(claimKey))
    got = queue.withQueue(w.file, q => {
      for (const e of q.entries)
        if (keys.has(claimKey(e))) Object.assign(e, { state: 'in_flight', claimedBy: claimant })
      return q.entries.filter(e => keys.has(claimKey(e))).map(e => ({ ...e }))
    })
  } else {
    got = queue.dequeueReadyBatch({ file: w.file, max, claimant })
  }
  for (const t of got) {
    const holder = w.active.get(claimKey(t))
    check(
      holder === undefined,
      'inv:queue_no_duplicate_active_claim',
      () => `${claimKey(t)} claimed by ${consumer} while ${holder}'s claim is unsettled`,
    )
    if (claimant !== DEAD_PID) w.active.set(claimKey(t), consumer)
  }
  return got
}

function settle(w: QueueWorld, claimed: readonly Ticket[], ctx: StepContext): void {
  const mode = ctx.draw(4)
  const results = claimed.map(c => ({ branch: c.branch, status: pick(ctx, VERDICTS) }))
  if (mode === 0) queue.applyBatchResults(claimed, results, { file: w.file, mainSha: w.mainSha })
  if (mode === 1) for (const c of claimed) queue.markLanded(c.branch, c.sha, { file: w.file })
  if (mode === 2)
    for (const c of claimed) queue.markFailed(c.branch, c.sha, { file: w.file, mainSha: w.mainSha })
  if (mode === 3) queue.releaseClaims(claimed, { file: w.file })
  // Landed per the queue itself (a stale settlement of a re-enqueued branch leaves the newer head queued).
  const entries = queue.readQueue(w.file).entries
  for (const c of claimed) {
    w.active.delete(claimKey(c))
    const e = entries.find(x => x.branch === c.branch && x.sha === c.sha)
    if (e?.state === 'landed') w.landed.get(c.branch)!.add(c.sha)
  }
  bump(w.stats, `settle${mode}`)
}

function consumer(w: QueueWorld, id: string, ctx: StepContext): SimTask {
  const max = 1 + ctx.draw(2)
  return async yieldPoint => {
    const claimed = await claim(w, id, process.pid, max, yieldPoint)
    if (claimed.length === 0) return
    bump(w.stats, 'claims')
    await yieldPoint()
    settle(w, claimed, ctx)
  }
}

function producer(w: QueueWorld, ctx: StepContext): SimTask {
  const branch = pick(ctx, BRANCHES)
  const fresh = ctx.draw(2) === 0 || !w.heads.has(branch)
  return async () => {
    const sha = fresh ? sha40(++w.shaCounter) : w.heads.get(branch)!
    w.heads.set(branch, sha)
    const ticket = queue.enqueueBranch({ branch, sha, mainSha: w.mainSha }, { file: w.file })
    bump(w.stats, fresh ? 'freshEnqueues' : 'sameShaEnqueues')
    if (!fresh && ticket.state === 'queued') bump(w.stats, 'rearmed')
  }
}

function queueModel(plant: QueuePlant | null, stats = new Map<string, number>()) {
  const actions: SimAction<QueueWorld>[] = [
    {
      name: 'concurrentProducersAndConsumers',
      run: (w, ctx) => {
        const consumers = 1 + ctx.draw(2)
        const producers = 1 + ctx.draw(2)
        const tasks = [
          ...Array.from({ length: consumers }, (_, i) => consumer(w, `consumer-${i}`, ctx)),
          ...Array.from({ length: producers }, () => producer(w, ctx)),
        ]
        return ctx.concurrently(tasks)
      },
    },
    {
      name: 'crashedConsumerClaims',
      run: async w => {
        const got = await claim(w, 'crashed', DEAD_PID, 2, async () => undefined)
        if (got.length > 0) bump(w.stats, 'deadClaims')
      },
    },
    {
      name: 'mainMoves',
      run: w => {
        w.mainSha = sha40(0xa000_0000 + ++w.shaCounter)
        bump(w.stats, 'mainMoves')
      },
    },
    {
      name: 'staleLockOwnerFile',
      run: w => {
        // A crashed holder's lock + owner files: `flock` is kernel-released, so they must never wedge the queue.
        writeFileSync(`${w.file}.lock`, '')
        writeFileSync(`${w.file}.lock.owner`, `pid=${DEAD_PID}\nsince=${iso(T0)}\n`)
        bump(w.stats, 'staleLocks')
      },
    },
  ]
  const model: StatefulModel<QueueWorld> = {
    name: `merge-train-queue${plant ? `[${plant}]` : ''}`,
    actions,
    setup: () => {
      const dir = tempDir('queue')
      const landed = new Map(BRANCHES.map(b => [b as string, new Set<string>()]))
      return {
        ...{ dir, file: join(dir, 'merge-train-queue.json'), plant, active: new Map(), landed },
        ...{ heads: new Map(), stats, mainSha: sha40(0xa000_0000), shaCounter: 0 },
      }
    },
    teardown: w => rmSync(w.dir, { recursive: true, force: true }),
    invariants: w => {
      const entries = queue.readQueue(w.file).entries
      for (const branch of BRANCHES) {
        const rows = entries.filter(e => e.branch === branch)
        check(
          rows.length <= 1,
          'inv:queue_no_duplicate_active_claim',
          () => `${branch} has ${rows.length} queue entries`,
        )
        const e = rows[0]
        check(
          !e || !w.landed.get(branch)!.has(e.sha) || e.state === 'landed',
          'inv:queue_merged_never_regresses',
          () => `${claimKey(e!)} landed, now ${e!.state} without a new SHA`,
        )
      }
    },
  }
  return model
}

/** The queue logs claims / batch sizing to stderr: keep the sim's output readable (restored in `finally`). */
async function quietQueue<T>(fn: () => Promise<T>): Promise<T> {
  const write = process.stderr.write
  process.stderr.write = ((chunk: string | Uint8Array, ...rest: never[]) =>
    String(chunk).startsWith('merge-train-queue: ')
      ? true
      : write.call(process.stderr, chunk, ...rest)) as typeof process.stderr.write
  try {
    return await fn()
  } finally {
    process.stderr.write = write
  }
}

// ==== suites =======================================================================================================

const REGISTRY_SEARCH = { seed: 0x9e61_5f7a_2026n, trials: 100, stepsPerTrial: 8 } as const
const QUEUE_SEARCH = { seed: 0x9eee_7a1e_2026n, trials: 100, stepsPerTrial: 5 } as const

async function assertCaughtAndReplayed<W>(
  model: () => StatefulModel<W>,
  search: typeof REGISTRY_SEARCH | typeof QUEUE_SEARCH,
  id: string,
  clean: () => StatefulModel<W>,
): Promise<void> {
  const report: SimReport = await runStatefulSim(model(), { ...search, replay: null })
  assert.equal(report.kind, 'failed')
  if (report.kind !== 'failed') return
  assert.equal(report.origin.id, id, report.rendered)
  assert.ok(report.trace.steps.length <= 3, report.rendered)
  assert.match(report.token, /^ksim1_[A-Za-z0-9_-]+$/)
  assert.deepEqual(decodeReplayToken(report.token), report.trace)
  const replayed = await runStatefulSim(model(), { ...search, replay: report.token })
  assert.deepEqual(replayed.kind === 'failed' && replayed.origin, report.origin)
  const fixed = await runStatefulSim(clean(), { ...search, replay: report.token })
  assert.equal(fixed.kind, 'passed', 'the minimized counterexample passes on the real atomic path')
}

describe('stateful sim: worker registry (REAL owner-checked lock)', () => {
  it('inv:registry_no_lost_upsert holds across >= 100 randomized concurrent trials', async () => {
    const stats = new Map<string, number>()
    const report = await runStatefulSim(registryModel(null, stats), {
      ...REGISTRY_SEARCH,
      replay: null,
    })
    assert.equal(report.kind, 'passed', report.kind === 'failed' ? report.rendered : '')
    assert.ok(report.trials >= 100, `${report.trials} trials`)
    for (const branch of ['batches', 'crashes', 'orphansRefused', 'clockJumps', 'staleLocks'])
      assert.ok((stats.get(branch) ?? 0) > 0, `search never exercised ${branch}`)
  })

  it('a planted non-atomic read-modify-write is caught, shrunk to <= 3 steps and replayed', () =>
    assertCaughtAndReplayed(
      () => registryModel('non_atomic_rmw'),
      REGISTRY_SEARCH,
      'inv:registry_no_lost_upsert',
      () => registryModel(null),
    ))
})

describe('stateful sim: merge-train queue (REAL flock queue)', () => {
  it('no duplicate active claim and no landed regression across >= 100 randomized concurrent trials', () =>
    quietQueue(async () => {
      const stats = new Map<string, number>()
      const report = await runStatefulSim(queueModel(null, stats), {
        ...QUEUE_SEARCH,
        replay: null,
      })
      assert.equal(report.kind, 'passed', report.kind === 'failed' ? report.rendered : '')
      assert.ok(report.trials >= 100, `${report.trials} trials`)
      const branches = ['claims', 'deadClaims', 'mainMoves', 'staleLocks', 'rearmed']
      for (const branch of [...branches, 'settle0', 'settle1', 'settle2', 'settle3'])
        assert.ok((stats.get(branch) ?? 0) > 0, `search never exercised ${branch}`)
    }))

  it('a planted out-of-lock claim is caught as a duplicate claim, shrunk and replayed', () =>
    quietQueue(() =>
      assertCaughtAndReplayed(
        () => queueModel('claim_outside_lock'),
        QUEUE_SEARCH,
        'inv:queue_no_duplicate_active_claim',
        () => queueModel(null),
      ),
    ))
})
