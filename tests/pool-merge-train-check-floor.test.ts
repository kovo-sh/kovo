/**
 * A `merge-train-check` pick on a CPU-saturated pool is placed on the least loaded node (pool-profiles `cpuFloor`,
 * lib/pool-cpu-floor.mts) with reason `floor`, instead of waiting for the train's own gates to end:
 *  - so is `preflight-review`, the check of a finished job that joins a branch; urgent, it then holds no node back;
 *  - every other job kind still waits, and a node with real headroom is chosen exactly as before;
 *  - a node refused for RAM, memory / IO pressure, disk, lifecycle, capability or being offline is never a floor pick;
 *  - consecutive floor picks spread over the qualifying nodes;
 *  - the real `pool-scheduler.mjs pick` process places and leases the check.
 * Hermetic: injected node rows, memory lease ledger, fixed probe pool (no ssh) for the process test.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, it, test } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { createMemoryLeaseStore } from '../scripts/lib/pool-leases.mjs'
import { SATURATED_PROBE, probeFixture } from './helpers/pool-probe-fixture.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCHEDULER = join(ROOT, 'scripts/pool-scheduler.mjs')
type Row = { name: string; [field: string]: unknown }
type Decision = {
  action: string
  node?: string
  reason?: string
  leaseId?: string
  cpuFloor?: unknown
  rejected?: { node: string; reason: string }[]
}
// pool-scheduler.mjs ships no typings (tsconfig has no allowJs): load it through a typed dynamic import.
const { JOB_PROFILES, pickWithLeases, selectNode } = (await import(
  pathToFileURL(SCHEDULER).href
)) as {
  JOB_PROFILES: Record<string, { cpuFloor: boolean }>
  selectNode: (nodes: Row[], kind: string, inflight?: object, opts?: object) => Decision
  pickWithLeases: (
    nodes: Row[],
    opts: object,
    leaseOpts: { store: unknown; board?: unknown; env: Record<string, string> },
  ) => { decision: Decision; lease: { node: string } | null }
}

const GB = 1024 * 1024
const CHECK = 'merge-train-check'
const JOINING = 'preflight-review'
const [A, B, C] = ['kovo-worker-1', 'kovo-worker-2', 'kovo-worker-3'] // C is merge_checks_first
const psi = (o: Record<string, number>) => {
  const some = (v?: number) => (v === undefined ? null : { avg10: v, avg60: v, peak: v })
  return {
    cpu: some(o.cpu),
    memory: some(o.memory),
    io: some(o.io),
    procsRunning: null,
    procsBlocked: null,
    cpuBusyRatio: 1,
    unreadable: [],
  }
}
/** A headless 32-core node (27.2 usable) at `load1`; >= 27.2 leaves no free core. */
const node = (name: string, load1: number, o: Record<string, unknown> = {}): Row => ({
  name,
  host: name,
  local: false,
  interactive: false,
  online: true,
  load1,
  load5: load1,
  nproc: 32,
  memTotalKb: 128 * GB,
  memAvailKb: 110 * GB,
  hasClaude: true,
  hasDocker: true,
  hasKvm: true,
  heavyProcs: { total: 0 },
  diskAvailGb: 500,
  activeContainers: 0,
  activeEphemeralContainers: 0,
  ...o,
})

describe('merge-train-check on a CPU-saturated pool', () => {
  it('is placed on the least loaded node with reason floor; every other kind still waits', () => {
    const fleet = [node(A, 40), node(B, 30), node(C, 36)]
    const d = selectNode(fleet, CHECK)
    assert.deepEqual([d.action, d.node, d.reason], ['place', B, 'floor'])
    assert.equal(d.cpuFloor, undefined)
    for (const kind of Object.keys(JOB_PROFILES)) {
      const floors = kind === CHECK || kind === JOINING
      assert.equal(JOB_PROFILES[kind].cpuFloor, floors, kind)
      if (floors) continue
      const other = selectNode(fleet, kind)
      assert.deepEqual([other.action, other.cpuFloor], ['wait', undefined], kind)
    }
    assert.equal(selectNode(fleet, 'coding-worker').reason, 'pool_saturated')
  })

  it('CPU stall is CPU headroom: a node under CPU PSI alone still takes the check', () => {
    const d = selectNode([node(A, 40, { pressure: psi({ cpu: 95 }) })], CHECK)
    assert.deepEqual([d.action, d.node, d.reason], ['place', A, 'floor'])
  })

  const refusals: Record<string, Record<string, unknown>> = {
    ram: { memAvailKb: 8 * GB },
    'ram ratio': { memAvailKb: 20 * GB },
    'memory psi': { pressure: psi({ memory: 24 }) },
    'io psi': { pressure: psi({ io: 90 }) },
    'blocked io queue': { pressure: { ...psi({}), procsBlocked: 30 } },
    disk: { diskAvailGb: 1 },
    draining: { state: 'draining' },
    offline: { online: false },
    'gate disabled': { gateDisabled: true },
  }
  for (const [why, extra] of Object.entries(refusals))
    it(`never floors onto a node refused for ${why}`, () => {
      const bad = node(A, 28, extra) // less loaded than B: only the refusal keeps it out
      assert.equal(selectNode([node(A, 28), node(B, 40)], CHECK).node, A)
      const d = selectNode([bad, node(B, 40)], CHECK)
      assert.deepEqual([d.action, d.node, d.reason], ['place', B, 'floor'])
      assert.notEqual(selectNode([bad], CHECK).action, 'place')
    })

  it('never floors onto a node without the required capability', () => {
    const nodes = [node(A, 28, { hasDocker: false }), node(B, 40)]
    assert.equal(selectNode(nodes, CHECK, {}, { requiredCap: 'docker' }).node, B)
    const only = selectNode([nodes[0]], CHECK, {}, { requiredCap: 'docker' })
    assert.notEqual(only.action, 'place')
  })

  it('waits when every node is short of RAM', () => {
    const lowRam = { memAvailKb: 8 * GB }
    const d = selectNode([node(A, 40, lowRam), node(B, 30, lowRam), node(C, 36, lowRam)], CHECK)
    assert.deepEqual([d.action, d.reason, d.cpuFloor], ['wait', 'pool_saturated', undefined])
  })

  it('bookings must leave room for the check, and only really free RAM counts for the share', () => {
    // 2027-01-01 09:14 UTC: every worker refused the landing's Docker suites with 30 to 54 GB really free.
    const busy = (ramGb: number) => ({ [A]: { cores: 0, ramGb, jobs: 6 } })
    const worker = node(A, 40, { memTotalKb: 91 * GB, memAvailKb: 45 * GB })
    const d = selectNode([worker], CHECK, busy(27)) // 12 GB left by count, 14 % of the node
    assert.deepEqual([d.action, d.node, d.reason], ['place', A, 'floor'])
    assert.equal(selectNode([worker], CHECK, busy(33)).action, 'wait', '6 GB left for a job of 8')
    assert.equal(selectNode([worker], 'generic', busy(27)).action, 'wait', 'other kinds as before')
    const short = { ...worker, memAvailKb: 20 * GB } // 16 % really free
    assert.equal(selectNode([short], CHECK, busy(0)).action, 'wait')
    const stalled = { ...worker, pressure: psi({ memory: 24 }) }
    assert.equal(selectNode([stalled], CHECK, busy(27)).action, 'wait', 'memory pressure')
  })

  it('a node with headroom wins over a floor place, even on the merge_checks_first node', () => {
    const d = selectNode([node(A, 40), node(B, 2), node(C, 36)], CHECK)
    assert.deepEqual([d.action, d.node, d.reason], ['place', B, undefined])
    const idle = selectNode([node(A, 2), node(B, 2), node(C, 6)], CHECK)
    assert.deepEqual([idle.action, idle.node, idle.reason], ['place', C, undefined])
  })

  it('consecutive floor picks go to different nodes, then share', () => {
    const store = createMemoryLeaseStore()
    const fleet = [node(A, 60), node(B, 28)] // B stays the freer node after the first lease
    const pick = () =>
      pickWithLeases(fleet, { job: CHECK, leasePid: process.pid }, { store, env: {} })
    const picks = [pick(), pick(), pick()]
    assert.deepEqual(
      picks.map(p => [p.decision.reason, p.lease?.node]),
      [
        ['floor', B],
        ['floor', A],
        ['floor', B],
      ],
    )
  })
})

describe('the check of a finished job that joins a branch (preflight-review)', () => {
  // C is merge_checks_first: it takes no such check, however free it is.
  const full = [node(A, 40), node(B, 30), node(C, 28)]

  it('takes the least loaded node of a full pool, and one with room first', () => {
    const d = selectNode(full, JOINING)
    assert.deepEqual([d.action, d.node, d.reason], ['place', B, 'floor'])
    const room = selectNode([node(A, 2), node(B, 30)], JOINING)
    assert.deepEqual([room.action, room.node, room.reason], ['place', A, undefined])
  })

  it('still waits for RAM and behind a waiting merge gate', () => {
    const lowRam = { memAvailKb: 9 * GB }
    const short = selectNode([node(A, 40, lowRam), node(B, 30, lowRam)], JOINING)
    assert.equal(short.action, 'wait')
    const gateDemand = { ts: Date.now(), label: 'merge-gate' }
    assert.equal(selectNode(full, JOINING, {}, { gateDemand }).action, 'wait')
  })

  it('urgent on a full pool, it starts and holds no node back from other jobs', () => {
    const store = createMemoryLeaseStore()
    const posted: unknown[] = []
    const board = { list: () => [], put: (...e: unknown[]) => posted.push(e), drop: () => {} }
    const urgent = { job: JOINING, priority: 'critical', leasePid: process.pid }
    const d = pickWithLeases(full, urgent, { store, board, env: {} })
    assert.deepEqual([d.decision.reason, d.lease?.node, posted], ['floor', B, []])
  })
})

test('real process: a saturated pool places and leases merge-train-check; coding-worker waits', t => {
  const dir = mkdtempSync(join(tmpdir(), 'train-check-floor-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const state = join(dir, 'state')
  mkdirSync(state)
  const name = 'kovo-test-busy'
  const nodes = [{ name: 'local', disabled: true }, name]
  writeFileSync(join(state, 'compute-pool.json'), JSON.stringify({ nodes }))
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    HOME: dir,
    KOVO_STATE_DIR: state,
    KOVO_TMPDIR: dir,
    KOVO_POOL_LEASES_PATH: join(dir, 'leases.json'),
    KOVO_POOL_PROBE_FIXTURE: probeFixture({ local: null, [name]: SATURATED_PROBE }),
  }
  delete env.NODE_TEST_CONTEXT
  delete env.KOVO_JOB_PRIORITY
  const pick = (job: string) => {
    const args = [SCHEDULER, 'pick', '--job', job, '--json', '--lease-pid', String(process.pid)]
    const r = spawnSync(process.execPath, args, { cwd: ROOT, env, encoding: 'utf8' })
    const out = r.stdout.trim().split('\n').pop() ?? ''
    assert.ok(out.startsWith('{'), `pick printed no decision: ${r.stdout}\n${r.stderr}`)
    return { status: r.status, d: JSON.parse(out) as Decision }
  }
  const worker = pick('coding-worker')
  assert.deepEqual([worker.status, worker.d.reason], [3, 'pool_saturated'])
  const check = pick(CHECK)
  assert.deepEqual([check.status, check.d.node, check.d.reason], [0, name, 'floor'])
  assert.ok(check.d.leaseId)
})
