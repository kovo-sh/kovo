import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

const scheduler = new URL('../scripts/pool-scheduler.mjs', import.meta.url)
const pool = await import(scheduler.href)
const leases = await import(new URL('../scripts/lib/pool-leases.mjs', import.meta.url).href)
const runBatch = await import(new URL('../scripts/lib/run-batch-leases.mjs', import.meta.url).href)

const KB_PER_GIB = 1024 ** 2
const remote = {
  name: 'worker-a',
  host: 'worker-a',
  local: false,
  interactive: false,
  online: true,
  hasClaude: true,
  nproc: 32,
  load1: 3,
  memTotalKb: 128 * KB_PER_GIB,
  memAvailKb: 48 * KB_PER_GIB,
}
const codingKinds = ['coding-worker', 'kernel-review']
const NOW = 10_000_000

test('remote coding and review admit twice as many leases as standard billing, with room for a gate', () => {
  function fill(kinds: string[]) {
    const store = leases.createMemoryLeaseStore()
    const pick = (job: string) =>
      pool.pickWithLeases([remote], { job, leasePid: process.pid }, { store, now: NOW })
    for (let i = 0; i <= remote.nproc; i++) {
      const { decision, lease } = pick(kinds[i % kinds.length]!)
      if (decision.action === 'wait') return { placed: i, decision, pick }
      assert.ok(lease)
      assert.deepEqual([lease.cores, lease.ramGb], [0.5, 2])
      assert.ok(decision.headroom.freeCores - lease.cores >= pool.JOB_PROFILES['merge-gate'].cores)
      assert.ok(decision.headroom.freeRamGb - lease.ramGb >= pool.JOB_PROFILES['merge-gate'].ramGb)
    }
    assert.fail('expected resource backpressure')
  }

  // Code audit has the same Claude billing and retains the standard tier.
  const standard = fill(['code-audit'])
  assert.equal(standard.placed, 8)
  const expanded = fill(codingKinds)
  assert.equal(expanded.placed, standard.placed * 2)
  assert.deepEqual(
    [expanded.decision.reason, expanded.decision.bestNode],
    ['insufficient_ram', null],
  )
  const gate = expanded.pick('merge-gate')
  assert.equal(gate.decision.node, remote.name)
  assert.deepEqual([gate.lease.cores, gate.lease.ramGb], [8, 10])
  assert.deepEqual(
    [
      pool.resolveProfile('pre-enqueue-check').cores,
      pool.resolveProfile('pre-enqueue-check').ramGb,
    ],
    [8, 8],
  )
})

test('remote RAM safety refuses invalid probes, memory pressure and projected reserve violations', () => {
  const belowGateReserve = { ...remote, memAvailKb: 18 * KB_PER_GIB - 1 }
  for (const kind of codingKinds) {
    for (const node of [
      belowGateReserve,
      { ...remote, memAvailKb: Number.NaN },
      { ...remote, memAvailKb: remote.memTotalKb + 1 },
    ]) {
      const d = pool.selectNode([node], kind, {}, { minHeadroom: 0 })
      assert.deepEqual([d.action, d.reason, d.bestNode], ['wait', 'insufficient_ram', null])
    }
    const pressured = { ...remote, pressure: { memory: { peak: 25 } } }
    assert.equal(pool.selectNode([pressured], kind).bestNode, null)
    const busy = { ...remote, load1: 24 }
    assert.equal(pool.selectNode([busy], kind).reason, 'pool_saturated')
  }
  const ledger = runBatch.createInflightLedger({ store: leases.createMemoryLeaseStore() })
  const result = ledger.place(
    { name: 'coder', kind: 'coding-worker' },
    { nodes: [belowGateReserve] },
  )
  assert.equal(result.lease, null)
  assert.equal(result.decision.bestNode, null)
})

test('remote workers use standard admission when a gate reserve would reduce capacity', () => {
  const node = {
    ...remote,
    nproc: 16,
    load1: 0,
    memTotalKb: 32 * KB_PER_GIB,
    memAvailKb: 14 * KB_PER_GIB,
  }
  const store = leases.createMemoryLeaseStore()
  const pick = (job: string) =>
    pool.pickWithLeases([node], { job, leasePid: process.pid }, { store, now: NOW })

  for (const kind of codingKinds) assert.equal(pick(kind).decision.action, 'place', kind)
  const { decision } = pick('coding-worker')
  assert.deepEqual([decision.action, decision.reason], ['wait', 'pool_saturated'])
})

test('desktop workers keep the standard reserve and admission floor', () => {
  const desktop = { ...remote, name: 'local', local: true, interactive: true }
  const inflight = { local: { cores: 5, ramGb: 10, jobs: 5 } }
  const headroom = pool.computeHeadroom(desktop, inflight.local)
  assert.deepEqual([headroom.reserveCoresRatio, headroom.reserveRamGb], [0.4, 16])
  for (const kind of [...codingKinds, 'codex-worker']) {
    assert.equal(pool.selectNode([desktop], kind, inflight).reason, 'pool_saturated', kind)
  }
})

test('real scheduler pauses Claude jobs for gate demand, then places them when a gate lands', t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-coding-concurrency-'))
  t.after(() => rmSync(dir, { force: true, recursive: true }))
  const ssh = join(dir, 'ssh')
  const probe = join(dir, 'probe')
  writeFileSync(ssh, '#!/bin/sh\ncat "$POOL_TEST_PROBE"\n', { mode: 0o700 })
  const env = {
    ...process.env,
    KOVO_COMPUTE_POOL: JSON.stringify([{ name: remote.name, host: remote.host }]),
    KOVO_SSH_BIN: ssh,
    KOVO_STATE_DIR: dir,
    KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
    KOVO_POOL_LEASES_OFF: '',
    KOVO_POOL_EVENTS_PATH: join(dir, 'pool-events.jsonl'),
    POOL_TEST_PROBE: probe,
  }
  const setAvailable = (gib: number) => {
    writeFileSync(probe, `3 3 ${remote.nproc} ${remote.memTotalKb} ${gib * KB_PER_GIB} 1 0\n`)
  }
  function pick(kind: string, expectedExit = 0) {
    const result = spawnSync(
      process.execPath,
      [
        fileURLToPath(scheduler),
        'pick',
        '--job',
        kind,
        '--json',
        '--lease-pid',
        String(process.pid),
      ],
      { env, encoding: 'utf8', timeout: 2_000 },
    )
    assert.ifError(result.error)
    assert.equal(result.status, expectedExit, result.stderr)
    return { ...JSON.parse(result.stdout), stderr: result.stderr }
  }

  setAvailable(8)
  assert.equal(pick('merge-gate', pool.WAIT_EXIT_CODE).action, 'wait')
  setAvailable(48)
  for (const kind of codingKinds) {
    const paused = pick(kind, pool.WAIT_EXIT_CODE)
    assert.deepEqual([paused.reason, paused.bestNode], ['gate_priority', null])
    assert.match(paused.stderr, /GATE_PRIORITY_PAUSE reason=gate_priority/)
  }
  assert.equal(pick('merge-gate').node, remote.name)
  for (const kind of codingKinds) assert.ok(pick(kind).leaseId)
})
