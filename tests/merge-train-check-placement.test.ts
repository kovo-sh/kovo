/**
 * The merge train's own landing checks get gate-class placement (SLO-CYCLE-OVERHEAD a). The R3-05 kernel checks
 * (kernel-check-offload `KERNEL_CHECK_JOB_KIND`) and the generated-JSON row tools (merge-train-regen-registry
 * `rowHost`) are billed as pool-profiles `merge-train-check`: typecheck-sized, but pool-admission-order class
 * `merge-gate`, so a landing's 2-core check is not held behind a waiting merge gate (`gate_priority`) and does not
 * yield the live gate-core reservation (`gate_cores_reserved`). A `tsc` pick in the same state is still refused, and
 * only a `merge-gate` job kind records gate demand or reserves gate cores.
 * Hermetic: in-process pool-scheduler `pickWithLeases` over a memory lease store and injected node state.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { GENERATED_JSON_REGISTRY } from '../scripts/lib/merge-train-regen-registry.mts'

const lib = (f: string) => new URL(`../scripts/${f}`, import.meta.url).href
const pool = await import(lib('pool-scheduler.mjs'))
const leases = await import(lib('lib/pool-leases.mjs'))
const order = await import(lib('lib/pool-admission-order.mts'))

const KIND = 'merge-train-check'
const KB_PER_GIB = 1024 ** 2
const T0 = 50_000_000
/** Past the 45s launch decay: the gate lease's CPU only counts through the gate-core reservation. */
const SETTLED = T0 + 60_000
type Decision = { action: string; node?: string; reason?: string }

const psi = (avg10: number) => ({ avg10, avg60: avg10, peak: avg10 })
/** kw1: 15 busy of 27.2 usable cores; one live merge-gate lease reserves 8 of them. */
const node = (name: string, load1: number, ioAvg10 = 0) => ({
  name,
  host: name,
  local: false,
  interactive: false,
  online: true,
  hasClaude: true,
  nproc: 32,
  load1,
  memTotalKb: 128 * KB_PER_GIB,
  memAvailKb: 48 * KB_PER_GIB,
  pressure: {
    cpu: psi(0),
    memory: psi(0),
    io: psi(ioAvg10),
    procsRunning: 1,
    procsBlocked: 0,
    cpuBusyRatio: null,
    unreadable: [],
  },
})

function harness(t: { after: (fn: () => void) => void }) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-mtc-placement-'))
  t.after(() => rmSync(dir, { force: true, recursive: true }))
  const env = {
    ...process.env,
    KOVO_STATE_DIR: dir,
    KOVO_POOL_EVENTS_PATH: join(dir, 'pool-events.jsonl'),
  }
  const store = leases.createMemoryLeaseStore()
  const pick = (nodes: object[], job: string, now: number): Decision =>
    pool.pickWithLeases(nodes, { job, leasePid: process.pid }, { store, env, now }).decision
  const gateNode = node('kw1', 15)
  assert.equal(pick([gateNode], 'merge-gate', T0).node, 'kw1', 'a merge-gate lease holds kw1')
  return { store, pick, gateNode }
}

describe('merge-train-check: gate-class placement for the merge train own checks', () => {
  it('with gate leases holding a node and a gate waiting to place, a merge-train-check places; tsc is refused', t => {
    const h = harness(t)
    // A second merge gate waits (its only remote has hot io PSI): the ledger records a fresh gate demand.
    const waiting = h.pick([node('kw2', 0, 90)], 'merge-gate', SETTLED)
    assert.deepEqual([waiting.action, waiting.reason], ['wait', 'gates_saturated'])
    assert.equal(h.store.ledger.gateDemand?.label, 'merge-gate')

    const tsc = h.pick([h.gateNode], 'tsc', SETTLED + 1)
    assert.deepEqual([tsc.action, tsc.reason], ['wait', 'gate_priority'])

    const check = h.pick([h.gateNode], KIND, SETTLED + 2)
    assert.deepEqual([check.action, check.node], ['place', 'kw1'], JSON.stringify(check))
    assert.equal(
      h.store.ledger.gateDemand?.label,
      'merge-gate',
      'a check neither clears nor records demand',
    )
    const kinds = h.store.ledger.leases.map((l: { jobKind: string }) => l.jobKind).sort()
    assert.deepEqual(kinds, ['merge-gate', KIND])
  })

  it('without demand, the live gate-core reservation refuses tsc but not a merge-train-check', t => {
    const h = harness(t)
    const tsc = h.pick([h.gateNode], 'tsc', SETTLED)
    assert.deepEqual([tsc.action, tsc.reason], ['wait', 'gate_cores_reserved'])
    const check = h.pick([h.gateNode], KIND, SETTLED + 1)
    assert.deepEqual([check.action, check.node], ['place', 'kw1'], JSON.stringify(check))
    const inflight = pool.leaseInflight(h.store.ledger.leases, SETTLED + 2).kw1
    assert.equal(
      inflight.gateCoresLeased,
      pool.JOB_PROFILES['merge-gate'].cores,
      'a check reserves no gate cores',
    )
  })

  it('is tsc-sized, gate-class, and billed by every merge-train check host', () => {
    for (const k of ['cores', 'burstCores', 'ramGb'] as const)
      assert.equal(pool.JOB_PROFILES[KIND][k], pool.JOB_PROFILES.tsc[k], k)
    assert.equal(pool.leaseTtlMs(KIND), pool.leaseTtlMs('tsc'))
    assert.equal(order.workloadClassOf(KIND, false), 'merge-gate')
    assert.equal(pool.resolveProfile(KIND).workloadClass, 'merge-gate')
    assert.equal(pool.resolveProfile('tsc').workloadClass, 'worker')
    assert.ok(!pool.GATE_JOB_KINDS.includes(KIND), 'no headless gate floor, no gate count')
    const hosts = GENERATED_JSON_REGISTRY.flatMap(row =>
      row.resolution.kind === 'regen' || row.resolution.kind === 'union-regen'
        ? [row.resolution.regen.host, row.check.host]
        : [row.check.host],
    )
    assert.ok(hosts.length > 0)
    for (const host of hosts) assert.equal(host.jobKind, KIND, host.label)
  })
})
