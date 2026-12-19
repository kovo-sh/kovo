/**
 * pool-lease-hold: THE one way a remote pool run holds its placement lease for exactly the life of the work it guards
 * (QA bug-hunt 55351bc6b rows 21-23). A pick records a lease with its job kind's TTL (pool-profiles LEASE_TTL_MS, e.g.
 * `merge-gate` / `worker-gate` 5 min); work that outlives that TTL without a renew loses the node to another job
 * (an expired lease counts as dead even with a live owner), so every remote run goes through `holdLeaseForWork`:
 *  - `blocking` (one spawnSync `remote-exec`, no timer can fire): the lease is renewed ONCE through the heartbeat
 *    primitive (pool-leases `renewPlacementLease`) to the run's explicit budget plus the kind's TTL past it. The budget
 *    is required and must be > 0: a 0 / non-finite budget throws (never a silent kind-TTL lease).
 *  - `blocking_steps`: several blocking runs on one node (each step renewed to its own budget + TTL before it runs).
 *    A step with budget `'unbounded'` (a blocking run that has no wall budget, e.g. a post-job dispatch-worker
 *    session; QA 1fcb55c19) is held by the heartbeat instead, run from a worker thread so it keeps renewing while the
 *    main thread blocks in spawnSync: renewed at once, then on the kind's TTL cadence, stopped when the step returns.
 *  - `async`: the shared interval heartbeat (merge-gate-placement `startLeaseHeartbeat`) on the kind's TTL cadence
 *    (a third of the TTL) until the work settles.
 * The lease is released in `finally` through the caller's release transport; a failed release is logged
 * (`<tag>_LEASE_RELEASE_FAILED`, it then expires by TTL). A failed renew is a logged, non-fatal event
 * (`<tag>_LEASE_RENEW_FAILED`): the lease never decides a verdict. A dead owner is still pruned at once (owner-tree
 * liveness), so a long renew never leaks a crashed holder's slot. Under `node --test` the ledger is touched only at
 * an explicit KOVO_POOL_LEASES_PATH.
 */
import { MessageChannel, receiveMessageOnPort, Worker } from 'node:worker_threads'
import { assertNever } from './merge-infra-verdict.mts'
import { leasesDisabled, renewPlacementLease, underTestRunner } from './pool-leases.mjs'
import { leaseTtlMs } from './pool-profiles.mjs'

type Env = Record<string, string | undefined>
type Heartbeat = (
  id: string,
  o: {
    readonly renew: (id: string) => unknown
    readonly tag: string
    readonly log: (m: string) => void
    readonly intervalMs: number
  },
) => () => void
const { startLeaseHeartbeat } = (await import(
  new URL('./merge-gate-placement.mjs', import.meta.url).href
)) as { startLeaseHeartbeat: Heartbeat }

/** One picked placement lease and the transport that releases it. */
export interface PoolLeaseHold {
  /** The pick's lease id; null when the pick recorded none (ledger off): the work runs, nothing is renewed. */
  readonly leaseId: string | null
  /** pool-profiles job kind the lease was recorded as (its TTL is the renew margin / heartbeat cadence). */
  readonly jobKind: string
  /** The scheduler's env: its ledger (KOVO_POOL_LEASES_PATH / state dir) is the one renewed. */
  readonly env: Env
  /** Ledger clock (ms). */
  readonly now: () => number
  /** Log-line prefix (`<tag>_LEASE_RENEW_FAILED`, `<tag>_LEASE_RELEASE_FAILED`). */
  readonly tag: string
  readonly say: (line: string) => void
  /** Drops the lease (e.g. `pool-scheduler.mjs release`); false = not released (it expires by TTL). */
  readonly release: (leaseId: string) => boolean
}

/** A blocking step's wall budget (ms, > 0), or `'unbounded'`: no budget, held by the worker-thread heartbeat. */
export type StepBudget = number | 'unbounded'
/** Runs `run` as one blocking step: the lease first covers `budget` plus the kind's TTL (or heartbeats, unbounded). */
export type BlockingStep = <S>(budget: StepBudget, run: () => S) => S

export type BlockingWork<T> = {
  readonly kind: 'blocking'
  /** The run's own wall budget (ms, > 0): the bound of the spawnSync the work blocks in. */
  readonly budgetMs: number
  readonly run: () => T
}
export type BlockingStepsWork<T> = {
  readonly kind: 'blocking_steps'
  readonly run: (step: BlockingStep) => T
}
export type AsyncWork<T> = { readonly kind: 'async'; readonly run: () => Promise<T> }
export type LeaseWork<T> = BlockingWork<T> | BlockingStepsWork<T> | AsyncWork<T>

function requireBudget(hold: PoolLeaseHold, budgetMs: number): void {
  if (Number.isFinite(budgetMs) && budgetMs > 0) return
  throw new RangeError(
    `${hold.tag}: a blocking lease hold needs a positive run budget (got ${budgetMs} ms for ${hold.jobKind}); ` +
      'a kind-TTL-only lease would lapse mid-run',
  )
}

/** The ledger is off for `env` (KOVO_POOL_LEASES_OFF, or the test runner without an explicit ledger path). */
const ledgerOff = (env: Env): boolean => leasesDisabled(env, underTestRunner() ? ['--test'] : [])

/** Renew `hold`'s lease to `budgetMs` + the kind's TTL from now; a refused renew is logged, never thrown. */
function extendFor(hold: PoolLeaseHold, budgetMs: number): void {
  requireBudget(hold, budgetMs)
  if (hold.leaseId === null || ledgerOff(hold.env)) return
  const ttlMs = budgetMs + leaseTtlMs(hold.jobKind)
  let why: string
  try {
    if (renewPlacementLease(hold.leaseId, { ttlMs, env: hold.env, now: hold.now() }) !== null)
      return
    why = 'not_found (expired or pruned)'
  } catch (err) {
    why = `${(err as Error)?.name ?? 'Error'}: ${(err as Error)?.message ?? String(err)}`
  }
  hold.say(
    `${hold.tag}_LEASE_RENEW_FAILED lease=${hold.leaseId} ttl_ms=${ttlMs} (${why}); run continues`,
  )
}

function releaseHeld(hold: PoolLeaseHold): void {
  if (hold.leaseId === null) return
  if (!hold.release(hold.leaseId))
    hold.say(`${hold.tag}_LEASE_RELEASE_FAILED lease=${hold.leaseId} (expires by TTL)`)
}

/** The shared interval heartbeat on the kind's TTL cadence; a no-op stop when nothing is leased. */
function startHeartbeat(hold: PoolLeaseHold): () => void {
  const id = hold.leaseId
  if (id === null || ledgerOff(hold.env)) return () => {}
  return startLeaseHeartbeat(id, {
    renew: lease => renewPlacementLease(lease, { env: hold.env, now: hold.now() }),
    tag: hold.tag,
    log: hold.say,
    intervalMs: Math.max(1, Math.floor(leaseTtlMs(hold.jobKind) / 3)),
  })
}

/**
 * The heartbeat of an unbounded blocking step. Worker-thread source (CommonJS eval): renew at once, then every
 * `intervalMs` until the shared stop flag is set (or the lease is gone); each refused renew is posted to the holder,
 * which drains them synchronously when the step returns. The ledger clock is the hold's, anchored at the step start.
 */
const UNBOUNDED_HEARTBEAT_SRC = `
const { workerData } = require('node:worker_threads')
const { leaseId, env, intervalMs, offsetMs, stopBuf, port, leasesUrl } = workerData
const stop = new Int32Array(stopBuf)
const report = why => { if (Atomics.load(stop, 0) === 0) port.postMessage(why) }
import(leasesUrl).then(({ renewPlacementLease }) => {
  for (;;) {
    if (Atomics.load(stop, 0) !== 0) return
    let gone = false
    try {
      gone = renewPlacementLease(leaseId, { env, now: Date.now() + offsetMs }) === null
      if (gone) report('not_found (expired or pruned)')
    } catch (err) {
      report((err && err.name ? err.name : 'Error') + ': ' + (err && err.message ? err.message : String(err)))
    }
    if (gone || Atomics.wait(stop, 0, 0, intervalMs) !== 'timed-out') return
  }
}, err => report('heartbeat load failed: ' + (err && err.message ? err.message : String(err))))
  .finally(() => port.close())
`
const POOL_LEASES_URL = new URL('./pool-leases.mjs', import.meta.url).href

function heartbeatWhileBlocking<S>(hold: PoolLeaseHold, run: () => S): S {
  if (hold.leaseId === null || ledgerOff(hold.env)) return run()
  const stopBuf = new SharedArrayBuffer(Int32Array.BYTES_PER_ELEMENT)
  const stop = new Int32Array(stopBuf)
  const { port1, port2 } = new MessageChannel()
  const workerData = {
    leaseId: hold.leaseId,
    env: hold.env,
    intervalMs: Math.max(1, Math.floor(leaseTtlMs(hold.jobKind) / 3)),
    offsetMs: hold.now() - Date.now(),
    stopBuf,
    port: port2,
    leasesUrl: POOL_LEASES_URL,
  }
  new Worker(UNBOUNDED_HEARTBEAT_SRC, { eval: true, workerData, transferList: [port2] }).unref()
  try {
    return run()
  } finally {
    Atomics.store(stop, 0, 1)
    Atomics.notify(stop, 0)
    for (let m = receiveMessageOnPort(port1); m; m = receiveMessageOnPort(port1))
      hold.say(
        `${hold.tag}_LEASE_RENEW_FAILED lease=${hold.leaseId} (${String(m.message)}); run continues`,
      )
    port1.close()
  }
}

async function holdWhileAsync<T>(hold: PoolLeaseHold, run: () => Promise<T>): Promise<T> {
  const stop = startHeartbeat(hold)
  try {
    return await run()
  } finally {
    stop()
    releaseHeld(hold)
  }
}

function holdWhileBlocking<T>(hold: PoolLeaseHold, run: (step: BlockingStep) => T): T {
  try {
    return run((budget, stepRun) => {
      if (budget === 'unbounded') return heartbeatWhileBlocking(hold, stepRun)
      extendFor(hold, budget)
      return stepRun()
    })
  } finally {
    releaseHeld(hold)
  }
}

/** Hold `hold`'s lease for exactly the life of `work`, then release it (see the module doc). */
export function holdLeaseForWork<T>(hold: PoolLeaseHold, work: BlockingWork<T>): T
export function holdLeaseForWork<T>(hold: PoolLeaseHold, work: BlockingStepsWork<T>): T
export function holdLeaseForWork<T>(hold: PoolLeaseHold, work: AsyncWork<T>): Promise<T>
export function holdLeaseForWork<T>(hold: PoolLeaseHold, work: LeaseWork<T>): T | Promise<T> {
  switch (work.kind) {
    case 'blocking':
      return holdWhileBlocking(hold, step => step(work.budgetMs, work.run))
    case 'blocking_steps':
      return holdWhileBlocking(hold, work.run)
    case 'async':
      return holdWhileAsync(hold, work.run)
    default:
      return assertNever(work)
  }
}
