/**
 * pmr-7019857d6131: a live merge-gate lease's cores have one owner (pool-gate-core-reserve). pool-headroom
 * `leaseInflight` keeps them out of pool-lease-cpu-floor `leasedCores`, so the paths built to drop the gate hold
 * (pool-scheduler-priority `withoutGateCoreFold`: the idle-train borrow and the P0 critical pick) release all of
 * them, while a lower-class pick beside a queued gate still sees the full reservation (once).
 */
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const lib = (f: string) => pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', f)).href
const headroom = await import(lib('pool-headroom.mjs'))
const priority = await import(lib('pool-scheduler-priority.mts'))
const reserve = await import(lib('pool-gate-core-reserve.mts'))

const GB = 1024 * 1024
const NODE = 'kovo-worker-0'
/** A headless 32-core node in an I/O lull: measured load ~0. */
const lull = {
  name: NODE,
  local: false,
  interactive: false,
  host: NODE,
  online: true,
  load1: 0,
  load5: 0,
  nproc: 32,
  memTotalKb: 128 * GB,
  memAvailKb: 120 * GB,
  heavyProcs: { total: 0 },
}
const now = 90_000_000
const gateLease = {
  node: NODE,
  jobKind: 'merge-gate',
  cores: 8,
  ramGb: 10,
  startedAt: now - 10 * 60_000,
}

describe('merge-gate cores: pool-gate-core-reserve is the only owner', () => {
  it('the gate lease never lands in leasedCores', () => {
    const fold = headroom.leaseInflight([gateLease], now)[NODE]
    assert.equal(fold.leasedCores, 0)
    assert.equal(fold.gateCoresLeased, 8)
  })

  it('withoutGateCoreFold (idle train / P0) releases the full gate hold', () => {
    const inflight = headroom.leaseInflight([gateLease], now)
    const released = priority.withoutGateCoreFold(inflight)[NODE]
    const free = headroom.computeHeadroom(lull).freeCores
    const h = reserve.withGateCoreReserve(headroom.computeHeadroom(lull, released), released)
    assert.equal(h.freeCores, free, 'no gate core stays charged on the release path')
  })

  it('a reserving lower-class pick still sees the gate cores exactly once', () => {
    const fold = headroom.leaseInflight([gateLease], now)[NODE]
    const free = headroom.computeHeadroom(lull).freeCores
    const h = reserve.withGateCoreReserve(headroom.computeHeadroom(lull, fold), fold)
    assert.equal(h.freeCores, free - 8)
    assert.equal(h.gateCoresReserved, 8)
  })

  it('a non-gate lease keeps its lease-cpu floor beside the released gate', () => {
    const worker = { node: NODE, jobKind: 'tsc', cores: 2, ramGb: 4, startedAt: now - 10 * 60_000 }
    const released = priority.withoutGateCoreFold(headroom.leaseInflight([gateLease, worker], now))[
      NODE
    ]
    const h = headroom.computeHeadroom(lull, released)
    assert.equal(h.freeCores, headroom.computeHeadroom(lull).freeCores - 2)
  })
})
