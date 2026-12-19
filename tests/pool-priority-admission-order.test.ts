/**
 * Priority-ordered reservation (scripts/lib/pool-admission-order.mts, c89 M1 / E3) wired through pool-headroom
 * `selectNodeForProfile` and pool-scheduler `pickWithLeases`. It replaces the deleted per-node gate count caps:
 *  (a) >= 3 concurrent headless gates admit on one node under healthy `io` / memory PSI (`gates_saturated === 0`),
 *      and a pre-enqueue-check never joins them (`yieldsGateNodes`): it spills to a gate-free sibling;
 *  (b) a hot `io` PSI `some avg10` halts gate admission (in-process and through the real `pool-headroom.mjs pick`
 *      CLI over a KOVO_PROC_ROOT fixture), while workers keep placing;
 *  (c) merge-gate reserves ahead of pre-enqueue-check, which reserves ahead of coding workers.
 * Hermetic: injected node state, a memory lease store, and a temp file ledger plus /proc tree for the CLI.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const lib = (f: string) => pathToFileURL(join(REPO_ROOT, 'scripts', f)).href
const pool = await import(lib('pool-scheduler.mjs'))
const headroom = await import(lib('lib/pool-headroom.mjs'))
const leases = await import(lib('lib/pool-leases.mjs'))
const order = await import(lib('lib/pool-admission-order.mts'))
const { IO_PSI_HOT_AVG10_PERCENT } = await import(lib('lib/psi-burst-gate.mts'))

const GB = 1024 * 1024
type AnyNode = Record<string, unknown>
type Decision = {
  action: string
  node?: string
  reason?: string
  rejected?: { node: string; reason: string; cause?: string }[]
}
const node = (name: string, o: AnyNode = {}): AnyNode => ({
  name,
  local: false,
  interactive: false,
  host: name,
  online: true,
  load1: 0,
  load5: 0,
  nproc: 96,
  memTotalKb: 256 * GB,
  memAvailKb: 240 * GB,
  hasClaude: true,
  hasDocker: true,
  hasKvm: true,
  heavyProcs: { total: 0 },
  ...o,
})
const psi = (avg10: number) => ({ avg10, avg60: avg10, peak: avg10 })
const pressure = (io: number, mem = 0) => ({
  cpu: psi(0),
  memory: psi(mem),
  io: psi(io),
  procsRunning: 1,
  procsBlocked: 0,
  cpuBusyRatio: null,
  unreadable: [],
})
const demand = { ts: 1_000, label: 'merge-gate' }
const saturatedRefusals = (d: Decision) =>
  (d.rejected ?? []).filter(r => r.reason === 'gates_saturated')

/** pickWithLeases with stderr captured (the POOL_PLACEMENT telemetry line). */
function pickCaptured(store: unknown, state: AnyNode[], job: string, now: number) {
  const lines: string[] = []
  const write = process.stderr.write.bind(process.stderr)
  process.stderr.write = ((chunk: string | Uint8Array) => {
    lines.push(String(chunk))
    return true
  }) as typeof process.stderr.write
  try {
    const res = pool.pickWithLeases(state, { job, leasePid: process.pid }, { store, now })
    return { ...res, telemetry: lines.filter(l => l.includes('POOL_PLACEMENT')) }
  } finally {
    process.stderr.write = write
  }
}

describe('pool-admission-order ADT', () => {
  it('classes reserve in order merge-gate < static-check < worker', () => {
    assert.equal(order.workloadClassOf('merge-gate', true), 'merge-gate')
    assert.equal(order.workloadClassOf('pre-enqueue-check', true), 'static-check')
    assert.equal(order.workloadClassOf('coding-worker', false), 'worker')
    const rank = order.WORKLOAD_CLASS_RANK
    assert.ok(rank['merge-gate'] < rank['static-check'] && rank['static-check'] < rank.worker)
    assert.equal(pool.resolveProfile('pre-enqueue-check').workloadClass, 'static-check')
  })

  it('a fresh merge-gate demand holds only workers (never lightweight ones)', () => {
    const hold = (workloadClass: string, lightweight = false) =>
      order.priorityHold({ workloadClass, gateDemand: demand, lightweight })
    assert.equal(hold('merge-gate'), null)
    assert.equal(hold('static-check'), null)
    assert.deepEqual(hold('worker'), demand)
    assert.equal(hold('worker', true), null)
    assert.equal(
      order.priorityHold({ workloadClass: 'worker', gateDemand: null, lightweight: false }),
      null,
    )
  })

  it('hot io PSI refuses gate classes; unknown io never refuses', () => {
    const base = {
      gateDemand: null,
      need: { cores: 4, ramGb: 8 },
      mergeGateReserve: { cores: 4, ramGb: 10 },
    }
    const view = (io: number | null) => ({ ioSomeAvg10: io, freeCores: 64, freeRamGb: 200 })
    const v = order.admitByPriorityReservation({
      ...base,
      workloadClass: 'merge-gate',
      view: view(IO_PSI_HOT_AVG10_PERCENT),
    })
    assert.deepEqual([v.verdict, v.reason, v.cause], ['refuse', 'gates_saturated', 'io_pressure'])
    const cool = view(IO_PSI_HOT_AVG10_PERCENT - 0.01)
    assert.equal(
      order.admitByPriorityReservation({ ...base, workloadClass: 'static-check', view: cool })
        .verdict,
      'admit',
    )
    assert.equal(
      order.admitByPriorityReservation({ ...base, workloadClass: 'merge-gate', view: view(null) })
        .verdict,
      'admit',
    )
    const worker = order.admitByPriorityReservation({
      ...base,
      workloadClass: 'worker',
      view: view(99),
    })
    assert.equal(worker.verdict, 'admit', 'workers keep the effectiveFreeRatio IO ceiling instead')
  })
})

describe('(a) >= 3 concurrent headless gates admit under healthy PSI; pre-enqueue spills off them', () => {
  it('pickWithLeases stacks 3 merge-gates on one node, gates_saturated === 0; the check takes the sibling', () => {
    const store = leases.createMemoryLeaseStore()
    const gateNode = node('kovo-worker-1', { pressure: pressure(2, 0.5) })
    const state = [gateNode]
    const now = 9_000_000
    for (let i = 0; i < 3; i++) {
      const r = pickCaptured(store, state, 'merge-gate', now + i)
      assert.equal(r.decision.action, 'place', JSON.stringify(r.decision))
      assert.equal(saturatedRefusals(r.decision).length, 0)
      assert.match(r.telemetry.join(''), /pool_placement\.gates_saturated=0/)
    }
    const sibling = node('kovo-worker-2', { pressure: pressure(2, 0.5) })
    const check = pickCaptured(store, [gateNode, sibling], 'pre-enqueue-check', now + 3)
    assert.equal(check.decision.action, 'place', JSON.stringify(check.decision))
    assert.equal(check.decision.node, 'kovo-worker-2')
    const line = check.telemetry.join('')
    assert.match(line, /class=static-check pool_placement\.static_check_concurrent_with_gate=0/)
    assert.match(line, /pool_placement\.gates_saturated=0/)
    assert.equal(leases.readLeaseSnapshot({ store, now: now + 4 }).leases.length, 4)
  })

  it('no lease field or env knob caps gates any more', () => {
    for (const k of [
      'MAX_CONCURRENT_GATES_HEADLESS',
      'MAX_CONCURRENT_GATES_INTERACTIVE',
      'maxGatesFor',
    ])
      assert.equal(headroom[k], undefined, k)
    const two = { 'kovo-worker-1': { cores: 0, ramGb: 0, jobs: 9, gates: 9 } }
    const d = headroom.selectNodeForProfile(
      [node('kovo-worker-1')],
      pool.resolveProfile('merge-gate'),
      two,
    )
    assert.equal(d.action, 'place', 'a live gate count is informational, never a refusal')
  })
})

describe('(b) hot io PSI halts gate admission', () => {
  it('in-process: a hot node is refused (spill to a cool sibling, else a transient wait without bestNode)', () => {
    const hot = node('kovo-worker-1', { pressure: pressure(IO_PSI_HOT_AVG10_PERCENT + 15) })
    const cool = node('kovo-worker-2', { nproc: 32, pressure: pressure(1) })
    const spill = pool.selectNode([hot, cool], 'merge-gate') as Decision
    assert.equal(spill.node, 'kovo-worker-2')
    assert.deepEqual(
      saturatedRefusals(spill).map(r => [r.node, r.cause]),
      [['kovo-worker-1', 'io_pressure']],
    )
    const halted = pool.selectNode([hot], 'pre-enqueue-check')
    assert.deepEqual(
      [halted.action, halted.reason, halted.bestNode],
      ['wait', 'gates_saturated', null],
    )
    assert.equal(
      pool.selectNode([hot], 'coding-worker').action,
      'place',
      'workers are not gate-class',
    )
  })

  it('real pool-headroom.mjs pick CLI: KOVO_PROC_ROOT io pressure halts, cool io admits >= 3 gates', () => {
    const scratch = mkdtempSync(join(tmpdir(), 'kovo-admission-order-'))
    after(() => rmSync(scratch, { recursive: true, force: true }))
    const ledger = join(scratch, 'pool-leases.json')
    writeFileSync(join(scratch, 'loadavg'), '1.00 1.00 1.00 1/1 1\n')
    writeFileSync(
      join(scratch, 'meminfo'),
      `MemTotal: ${256 * GB} kB\nMemAvailable: ${240 * GB} kB\n`,
    )
    const cpus = Array.from({ length: 96 }, (_, i) => `cpu${i} 1 0 0 1\n`).join('')
    writeFileSync(
      join(scratch, 'stat'),
      `cpu  96 0 0 96\n${cpus}procs_running 1\nprocs_blocked 0\n`,
    )
    mkdirSync(join(scratch, 'pressure'))
    const io = (avg10: number) =>
      writeFileSync(
        join(scratch, 'pressure', 'io'),
        `some avg10=${avg10.toFixed(2)} avg60=0.00 avg300=0.00 total=1\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=1\n`,
      )
    const env = Object.fromEntries(
      Object.entries(process.env).filter(([key]) => !/^_?KOVO_/.test(key)),
    )
    Object.assign(env, {
      KOVO_STATE_DIR: scratch,
      KOVO_PROC_ROOT: scratch,
      KOVO_COMPUTE_POOL: 'local',
      KOVO_POOL_LEASES_PATH: ledger,
    })
    const cli = (job: string) => {
      const script = join(REPO_ROOT, 'scripts', 'lib', 'pool-headroom.mjs')
      const args = [script, 'pick', '--job', job, '--lease-pid', String(process.pid), '--json']
      const r = spawnSync(process.execPath, args, { env, encoding: 'utf8', timeout: 4_000 })
      assert.equal(r.status, 0, r.stderr)
      return { d: JSON.parse(r.stdout.trim().split('\n').pop() ?? '{}'), stderr: r.stderr }
    }
    io(IO_PSI_HOT_AVG10_PERCENT + 30)
    const halted = cli('merge-gate')
    assert.equal(halted.d.action, 'wait', JSON.stringify(halted.d))
    assert.equal(halted.d.reason, 'gates_saturated')
    assert.equal(halted.d.leaseId, undefined)
    assert.match(halted.stderr, /pool_placement\.gates_saturated=1/)
    io(0.5)
    for (let i = 0; i < 3; i++) {
      const placed = cli('merge-gate')
      assert.equal(placed.d.action, 'place', JSON.stringify(placed.d))
      assert.match(placed.d.leaseId, /^pl-/)
      assert.match(placed.stderr, /pool_placement\.gates_saturated=0/)
    }
  })
})

describe('(c) merge-gate reserves ahead of pre-enqueue-check, which reserves ahead of coding workers', () => {
  // 64 GiB box: 15 GiB free above the 6 GiB headless reserve. A merge gate (10 GiB) fits; a pre-enqueue-check
  // (8 GiB headless floor) would leave 7 GiB, less than the merge-gate reservation.
  const tight = node('kovo-worker-1', {
    memTotalKb: 64 * GB,
    memAvailKb: 21 * GB,
    pressure: pressure(1),
  })
  const roomy = node('kovo-worker-2', { pressure: pressure(1) })

  it('under a fresh merge-gate demand: gate admitted, static check yields the reservation, worker held', () => {
    const opts = { gateDemand: demand }
    assert.equal(pool.selectNode([tight], 'merge-gate', {}, opts).action, 'place')
    const check = pool.selectNode([tight], 'pre-enqueue-check', {}, opts) as Decision
    assert.deepEqual([check.action, check.reason], ['wait', 'gates_saturated'])
    assert.equal(saturatedRefusals(check)[0]?.cause, 'merge_gate_reservation')
    const spilled = pool.selectNode([tight, roomy], 'pre-enqueue-check', {}, opts)
    assert.equal(
      spilled.node,
      'kovo-worker-2',
      'the check is not starved: it takes a node with room for both',
    )
    const worker = pool.selectNode([tight, roomy], 'coding-worker', {}, opts)
    assert.deepEqual([worker.action, worker.reason], ['wait', 'gate_priority'])
  })

  it('without demand the admission floors order the classes on a busy node', () => {
    const busy = (freeRatio: number) =>
      node('kovo-worker-1', { load1: 96 * 0.85 * (1 - freeRatio) })
    const at = (ratio: number, job: string) => pool.selectNode([busy(ratio)], job).action
    assert.deepEqual(
      ['merge-gate', 'pre-enqueue-check', 'coding-worker'].map(j => at(0.18, j)),
      ['place', 'place', 'wait'],
    )
    assert.deepEqual(
      ['merge-gate', 'pre-enqueue-check', 'coding-worker'].map(j => at(0.12, j)),
      ['place', 'wait', 'wait'],
    )
  })
})
