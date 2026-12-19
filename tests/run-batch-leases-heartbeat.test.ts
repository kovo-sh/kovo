/**
 * run-batch-leases heartbeat under a transiently busy ledger (scripts/lib/run-batch-leases.mjs), < 1s:
 * renew / re-record / bind / release throws (pool-leases "lock busy") are logged and retried by the next
 * heartbeat tick, never thrown out of the setInterval callback or a job-exit handler into the running DAG; a failed
 * release keeps retrying on the heartbeat cadence until the ledger drops the lease (never leaked to its TTL).
 * Ledger: a real pool-leases memory store whose `ledger` read throws on chosen transactions.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const LIB = join(resolve(dirname(fileURLToPath(import.meta.url)), '..'), 'scripts', 'lib')
const lib = async (f: string) => import(pathToFileURL(join(LIB, f)).href)
const { createMemoryLeaseStore } = await lib('pool-leases.mjs')
const { createInflightLedger } = await lib('run-batch-leases.mjs')
const { leaseTtlMs } = await lib('pool-profiles.mjs')

interface StoredLease {
  readonly id: string
  readonly node: string
  readonly pgid?: number
}

const KIND = 'coding-worker'
const NODE = { name: 'box-a', host: 'box-a', local: false }
const BUSY = 'pool-leases: lock busy for 5000ms (leases.json.lock)'

/** Memory store whose Nth ledger transactions (1-based, counted from `arm()`) throw lock-busy. */
function flakyStore() {
  const inner = createMemoryLeaseStore() as { ledger: { leases: StoredLease[] } }
  let n = 0
  let failOn = new Set<number>()
  const store = {
    kind: 'memory',
    get ledger() {
      n++
      if (failOn.has(n)) throw new Error(BUSY)
      return inner.ledger
    },
  }
  return {
    store,
    arm: (...txns: number[]) => {
      n = 0
      failOn = new Set(txns)
    },
    leases: () => inner.ledger.leases,
  }
}

function fixture(t: TestContext) {
  t.mock.timers.enable({ apis: ['setInterval'] })
  const flaky = flakyStore()
  let clock = 1_000_000
  const lines: string[] = []
  const ledger = createInflightLedger({
    store: flaky.store,
    now: () => clock,
    stderr: { write: (m: string) => void lines.push(m) },
  })
  const ttl: number = leaseTtlMs(KIND)
  const tick = Math.max(1000, Math.floor(ttl / 3))
  return {
    ...flaky,
    ledger,
    lines,
    ttl,
    /** Advance the ledger clock and fire one heartbeat interval. */
    beat: (advanceMs = tick) => {
      clock += advanceMs
      t.mock.timers.tick(tick)
    },
  }
}

test('a busy ledger during lost-lease re-record is logged and retried on the next heartbeat tick', t => {
  const f = fixture(t)
  const job = { name: 'job-a', kind: KIND }
  const first = f.ledger.place(job, { force: NODE })
  assert.ok(first.lease, 'placed with a lease')
  f.ledger.bind(job, process.pid)
  // TTL lapses (blocked event loop): renew (txn 1) finds it pruned, re-record (txn 2) hits lock busy.
  f.arm(2)
  assert.doesNotThrow(() => f.beat(f.ttl + 1))
  assert.match(f.lines.join(''), /POOL_LEASE lost job=job-a node=box-a; re-recording/)
  assert.match(f.lines.join(''), /POOL_LEASE re-record failed job=job-a \(pool-leases: lock busy/)
  assert.equal(f.leases().length, 0, 'nothing recorded while the ledger was busy')
  // Next tick: renew misses again, re-record succeeds on the same node, then bind hits lock busy.
  f.arm(3)
  assert.doesNotThrow(() => f.beat())
  assert.match(f.lines.join(''), /POOL_LEASE bind failed job=job-a/)
  const [lease] = f.leases()
  assert.ok(lease && lease.id !== first.lease.id, 'a fresh lease was re-recorded')
  assert.equal(lease.node, NODE.name)
  // The heartbeat renews with the remembered pgid, so the failed bind self-heals.
  f.arm()
  f.beat()
  assert.equal(f.leases()[0]?.pgid, process.pid)
  assert.deepEqual(f.ledger.entries(), [job])
  f.ledger.remove(job)
})

test('bind and release on a busy ledger never throw into the DAG; release still wakes waiters', t => {
  const f = fixture(t)
  const job = { name: 'job-b', kind: KIND }
  f.ledger.place(job, { force: NODE })
  f.arm(1)
  assert.doesNotThrow(() => f.ledger.bind(job, process.pid))
  f.arm()
  f.beat()
  assert.equal(f.leases()[0]?.pgid, process.pid, 'the heartbeat carried the failed bind')
  let woken = 0
  f.ledger.onRelease(() => void woken++)
  f.arm(1)
  assert.doesNotThrow(() => f.ledger.remove(job))
  assert.match(f.lines.join(''), /POOL_LEASE release failed job=job-b/)
  assert.deepEqual([woken, f.ledger.size], [1, 0])
  assert.equal(f.leases().length, 1, 'the busy ledger still holds the lease')
  // The heartbeat is stopped; the next tick retries only the release, which drops the lease (no leak).
  const before = f.lines.length
  f.arm()
  f.beat()
  assert.equal(f.lines.length, before)
  assert.equal(f.leases().length, 0, 'the retried release dropped the lease')
  // Released: no further ledger traffic for the removed job.
  f.arm(1)
  f.beat()
  assert.equal(f.lines.length, before)
})

test('a release that stays busy keeps retrying on every tick until the ledger takes it', t => {
  const f = fixture(t)
  const job = { name: 'job-c', kind: KIND }
  f.ledger.place(job, { force: NODE })
  f.arm(1)
  f.ledger.remove(job)
  f.arm(1)
  f.beat()
  assert.equal(f.lines.filter(l => /POOL_LEASE release failed job=job-c/.test(l)).length, 2)
  assert.equal(f.leases().length, 1)
  f.arm()
  f.beat()
  assert.equal(f.leases().length, 0)
})
