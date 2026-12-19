import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, test } from 'node:test'
import { fileURLToPath } from 'node:url'

const scheduler = new URL('../scripts/pool-scheduler.mjs', import.meta.url)
const pool = await import(scheduler.href)
const leases = await import(new URL('../scripts/lib/pool-leases.mjs', import.meta.url).href)
const reserve = await import(
  new URL('../scripts/lib/pool-gate-core-reserve.mts', import.meta.url).href
)

const KB_PER_GIB = 1024 ** 2
const GATE_CORES = pool.JOB_PROFILES['merge-gate'].cores
const T0 = 50_000_000
/** Past the 45s launch decay: the gate lease's CPU no longer counts in `inflight.cores`. */
const SETTLED = T0 + 60_000

const node = (name: string, load1: number, nproc = 32) => ({
  name,
  host: name,
  local: false,
  interactive: false,
  online: true,
  hasClaude: true,
  nproc,
  load1,
  memTotalKb: 128 * KB_PER_GIB,
  memAvailKb: 48 * KB_PER_GIB,
})

function harness() {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-gate-cores-'))
  const env = {
    ...process.env,
    KOVO_STATE_DIR: dir,
    KOVO_POOL_EVENTS_PATH: join(dir, 'pool-events.jsonl'),
  }
  const store = leases.createMemoryLeaseStore()
  const pick = (nodes: object[], job: string, now: number) =>
    pool.pickWithLeases(nodes, { job, leasePid: process.pid }, { store, env, now })
  return { dir, store, pick, cleanup: () => rmSync(dir, { force: true, recursive: true }) }
}

describe('live merge-gate core reservation (GATE-SLO-TAIL b)', () => {
  it('keeps a coding worker off the gate node: it spills to another node, else waits gate_cores_reserved', t => {
    const h = harness()
    t.after(h.cleanup)
    // kw1: 15 busy of 27.2 usable cores. Raw headroom admits a coding worker; minus the gate's 8 cores it does not.
    const gateNode = node('kw1', 15)
    const gate = h.pick([gateNode], 'merge-gate', T0)
    assert.equal(gate.decision.node, 'kw1')
    assert.ok(gate.lease)

    const alone = h.pick([gateNode], 'coding-worker', SETTLED).decision
    assert.deepEqual(
      [alone.action, alone.reason, alone.bestNode],
      ['wait', 'gate_cores_reserved', null],
    )
    const refusal = alone.rejected.find((r: { node: string }) => r.node === 'kw1')
    assert.deepEqual(
      [refusal.reason, refusal.gateCoresReserved],
      ['gate_cores_reserved', GATE_CORES],
    )
    assert.ok(
      pool.CAPACITY_WAIT_REASONS.includes('gate_cores_reserved'),
      'callers re-poll, never fail',
    )

    // kw2 is busier than raw kw1 but has no gate: the worker lands there.
    const spill = h.pick([gateNode, node('kw2', 20)], 'coding-worker', SETTLED).decision
    assert.deepEqual([spill.action, spill.node], ['place', 'kw2'])
    assert.equal(
      spill.rejected.find((r: { node: string }) => r.node === 'kw1')?.reason,
      'gate_cores_reserved',
    )
    assert.match(
      reserve.formatGateCoreReserve('coding-worker', 'worker', spill),
      /^POOL_GATE_CORE_RESERVE job=coding-worker class=worker action=place node=kw2 gate_cores_reserved=kw1:8 refused=1$/,
    )
  })

  it('admits on spare cores strictly beyond the reservation (no zero-concurrency cage)', t => {
    const h = harness()
    t.after(h.cleanup)
    const idle = node('kw1', 3)
    assert.equal(h.pick([idle], 'merge-gate', T0).decision.node, 'kw1')
    const raw = pool.computeHeadroom(idle, pool.leaseInflight(h.store.ledger.leases, SETTLED).kw1)
    const d = h.pick([idle], 'coding-worker', SETTLED).decision
    assert.deepEqual([d.action, d.node], ['place', 'kw1'])
    assert.equal(d.headroom.gateCoresReserved, GATE_CORES)
    assert.equal(d.headroom.freeCores, Math.round((raw.freeCores - GATE_CORES) * 100) / 100)
    // A static check is a lower class too: it sees the same reservation.
    const inflight = pool.leaseInflight(h.store.ledger.leases, SETTLED)
    const check = pool.selectNode([idle], 'worker-gate', inflight)
    assert.equal(check.headroom.gateCoresReserved, GATE_CORES)
    // A pre-enqueue check (yieldsGateNodes) never shares the gate node at all, spare cores or not.
    const pre = pool.selectNode([idle], 'pre-enqueue-check', inflight)
    assert.deepEqual([pre.action, pre.reason, pre.bestNode], ['wait', 'gate_cores_reserved', null])
    assert.equal(pre.rejected[0].gateCoresReserved, GATE_CORES)
  })

  it('releasing or expiring the gate lease restores full coding-worker admission at once', t => {
    const h = harness()
    t.after(h.cleanup)
    const busy = node('kw1', 15)
    const { lease } = h.pick([busy], 'merge-gate', T0)
    assert.equal(h.pick([busy], 'coding-worker', SETTLED).decision.reason, 'gate_cores_reserved')
    assert.equal(leases.releasePlacementLease(lease.id, { store: h.store, now: SETTLED }), true)
    const released = h.pick([busy], 'coding-worker', SETTLED).decision
    assert.deepEqual(
      [released.action, released.node, released.headroom.gateCoresReserved],
      ['place', 'kw1', 0],
    )

    const other = harness()
    t.after(other.cleanup)
    other.pick([busy], 'merge-gate', T0)
    const expired = T0 + pool.leaseTtlMs('merge-gate') + 1
    assert.equal(other.pick([busy], 'coding-worker', expired).decision.node, 'kw1')
  })

  it('never blocks a merge-gate shard on gate-core reservations', t => {
    const h = harness()
    t.after(h.cleanup)
    const busy = node('kw1', 15)
    assert.equal(h.pick([busy], 'merge-gate', T0).decision.node, 'kw1')
    const second = h.pick([busy], 'merge-gate', SETTLED).decision
    assert.deepEqual([second.action, second.node], ['place', 'kw1'])
    assert.equal(second.headroom.gateCoresReserved, undefined)
    assert.equal(reserve.formatGateCoreReserve('merge-gate', 'merge-gate', second), null)
  })

  it('caps the reservation at the node usable physical cores and never double counts the launch share', () => {
    const small = node('kw1', 0, 8)
    const h = pool.computeHeadroom(small, {})
    const capped = reserve.withGateCoreReserve(h, {
      gateCoresLeased: 3 * GATE_CORES,
      gateCoresLaunch: 0,
    })
    assert.equal(capped.gateCoresReserved, h.usableCores)
    assert.equal(capped.effectiveFreeRatio, 0)
    const now = T0
    const fold = pool.leaseInflight(
      [{ node: 'kw1', jobKind: 'merge-gate', cores: GATE_CORES, ramGb: 10, startedAt: now }],
      now,
    )
    const atLaunch = pool.computeHeadroom(node('kw1', 3), fold.kw1)
    const view = reserve.withGateCoreReserve(atLaunch, fold.kw1)
    assert.equal(
      view.freeCores,
      atLaunch.freeCores,
      'the undecayed launch share is the reservation itself',
    )
    assert.equal(view.gateCoresReserved, GATE_CORES)
  })
})

test('real scheduler CLI: coding worker waits gate_cores_reserved, then places once the gate lease is released', t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-gate-cores-cli-'))
  t.after(() => rmSync(dir, { force: true, recursive: true }))
  const ssh = join(dir, 'ssh')
  writeFileSync(ssh, `#!/bin/sh\necho "15 15 32 ${128 * KB_PER_GIB} ${48 * KB_PER_GIB} 1 0"\n`, {
    mode: 0o700,
  })
  const ledger = join(dir, 'pool-leases.json')
  const now = Date.now()
  const gateLease = {
    id: 'pl-gate-shard',
    pid: process.pid,
    pidStart: null,
    node: 'worker-a',
    host: 'worker-a',
    jobKind: 'merge-gate',
    cores: GATE_CORES,
    ramGb: 10,
    containers: 0,
    startedAt: now - 60_000,
    renewedAt: now,
    ttlMs: 600_000,
    expiresAt: now + 600_000,
  }
  writeFileSync(
    ledger,
    JSON.stringify({ version: 2, lastPlacedAt: {}, gateDemand: null, leases: [gateLease] }),
  )
  const env = {
    ...process.env,
    KOVO_COMPUTE_POOL: JSON.stringify([{ name: 'worker-a', host: 'worker-a' }]),
    KOVO_SSH_BIN: ssh,
    KOVO_STATE_DIR: dir,
    KOVO_POOL_LEASES_PATH: ledger,
    KOVO_POOL_LEASES_OFF: '',
    KOVO_POOL_EVENTS_PATH: join(dir, 'pool-events.jsonl'),
  }
  const run = (args: string[]) =>
    spawnSync(process.execPath, [fileURLToPath(scheduler), ...args], {
      env,
      encoding: 'utf8',
      timeout: 30_000,
    })
  const pick = ['pick', '--job', 'coding-worker', '--json', '--lease-pid', String(process.pid)]

  const waited = run(pick)
  assert.ifError(waited.error)
  assert.equal(waited.status, pool.WAIT_EXIT_CODE, waited.stderr)
  assert.deepEqual(
    [JSON.parse(waited.stdout).reason, JSON.parse(waited.stdout).bestNode],
    ['gate_cores_reserved', null],
  )
  assert.match(
    waited.stderr,
    /POOL_GATE_CORE_RESERVE job=coding-worker class=worker action=wait reason=gate_cores_reserved gate_cores_reserved=worker-a:8 refused=1/,
  )

  assert.equal(run(['release', '--lease-id', gateLease.id]).stdout.trim(), 'released')
  const placed = run(pick)
  assert.equal(placed.status, 0, placed.stderr)
  assert.equal(JSON.parse(placed.stdout).node, 'worker-a')
})
