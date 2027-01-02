/**
 * Machines take standard jobs until their CPU reserve is all that is left (pool-headroom `cpuMargin: 'reserve'`), and
 * the busy share behind it covers several seconds (pool-psi-probe `CPU_COUNTERS_FILE`), so one low reading admits
 * nothing. Real functions over probed rows, and the real probe fragment over a scratch `/proc`.
 */
import assert from 'node:assert/strict'
import { execFile, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { promisify } from 'node:util'
import { leaseInflight } from '../scripts/lib/pool-headroom-cost.mts'
import { resolveProfile, selectNode } from '../scripts/lib/pool-node-select.mts'
import {
  buildRemoteFastPsiProbeSnippet,
  parseRemoteFastPsiLine,
  type FastNodePressure,
} from '../scripts/lib/pool-psi-probe.mts'

// pool-headroom.d.mts types only what `.mts` callers use: the rest loads through a URL dynamic import.
const { selectShardFloorNode } = await import(
  new URL('../scripts/lib/pool-headroom.mjs', import.meta.url).href
)

const GB = 1024 * 1024
type Extra = Record<string, unknown> & { pressure?: Partial<FastNodePressure> }
const psi = (v: number) => ({ avg10: v, avg60: v, peak: v })
/** An online headless node with `busy` of its cores in use and plenty of everything else. */
const node = (busy: number, { pressure, ...o }: Extra = {}) => ({
  name: 'w',
  host: 'w',
  local: false,
  interactive: false,
  online: true,
  load1: 0,
  load5: 0,
  nproc: 32,
  memTotalKb: 96 * GB,
  memAvailKb: 88 * GB,
  hasClaude: true,
  hasDocker: true,
  hasKvm: true,
  heavyProcs: { total: 0 },
  diskAvailGb: 900,
  activeContainers: 0,
  activeEphemeralContainers: 0,
  pressure: {
    cpu: null,
    memory: null,
    io: null,
    procsRunning: null,
    procsBlocked: 0,
    cpuBusyRatio: busy,
    poolCpuShare: null,
    unreadable: [],
    ...pressure,
  },
  ...o,
})
type Node = ReturnType<typeof node>
type Inflight = Parameters<typeof selectNode>[2]
type Opts = NonNullable<Parameters<typeof selectNode>[3]>
const action = (n: Node, job = 'coding-worker', opts: Opts = {}, inflight: Inflight = {}): string =>
  selectNode([n], job, inflight, opts).action

describe('a standard job leaves the CPU reserve free, and nothing more', () => {
  it('32 cores: admitted at 80% busy whatever the run queue, waits at 86%', () => {
    const queued = { load1: 40, pressure: { procsRunning: 40 } }
    assert.equal(action(node(0.8, queued)), 'place')
    assert.equal(action(node(0.86, queued)), 'wait')
  })

  it('a critical job never waits on a machine that takes a normal one', () => {
    for (const job of ['coding-worker', 'generic', 'tsc', 'docker-build', 'warm-farm'])
      for (let busy = 0; busy <= 1; busy += 0.01)
        if (action(node(busy), job) === 'place')
          assert.equal(action(node(busy), job, { priority: 'critical' }), 'place', `${job} ${busy}`)
  })

  it('RAM, memory pressure and IO refuse on an idle CPU as before', () => {
    assert.equal(action(node(0), 'tsc'), 'place')
    assert.equal(action(node(0, { memAvailKb: (6 + 0.2 * 90) * GB }), 'tsc'), 'wait')
    // A coding job on a remote worker has its own RAM budget (`remoteWorkerRamFits`), which keeps room for a gate.
    assert.equal(action(node(0, { memAvailKb: (6 + 11) * GB })), 'wait')
    for (const job of ['coding-worker', 'tsc']) {
      assert.equal(action(node(0, { pressure: { memory: psi(20) } }), job), 'wait')
      assert.equal(action(node(0, { pressure: { io: psi(79) } }), job), 'wait')
      assert.equal(action(node(0, { pressure: { procsBlocked: 26 } }), job), 'wait')
    }
  })

  it('CPU pressure that leaves less than the billed cores refuses', () => {
    assert.equal(action(node(0.5, { pressure: { cpu: psi(90) } })), 'place')
    assert.equal(action(node(0.5, { pressure: { cpu: psi(99) } })), 'wait')
  })

  it('reserveCoresRatio is the dial: 0.65 on 24 cores, 0.34 on 32', () => {
    const w4 = { nproc: 24, reserveCoresRatio: 0.65 }
    assert.deepEqual([action(node(0.32, w4)), action(node(0.35, w4))], ['place', 'wait'])
    const old = { reserveCoresRatio: 0.34 }
    assert.deepEqual([action(node(0.64, old)), action(node(0.67, old))], ['place', 'wait'])
  })

  it('an interactive node and a caller with its own floor keep the 22% / the stated share', () => {
    const desk = { interactive: true, local: true } // reserve 40%: 19.2 usable cores
    assert.deepEqual([action(node(0.46, desk)), action(node(0.48, desk))], ['place', 'wait'])
    assert.equal(action(node(0.8), 'coding-worker', { minHeadroom: 0.22 }), 'wait')
  })
})

describe('gate floors stay where they were', () => {
  it('merge gate, pre-queue check and shard turn at the same busy share as before', () => {
    const limits: [string, Opts, number, number][] = [
      ['merge-gate', {}, 0.72, 0.73],
      ['merge-gate', { minHeadroom: 0.05 }, 0.72, 0.73],
      ['worker-gate', {}, 0.72, 0.73],
      ['pre-enqueue-check', {}, 0.72, 0.73],
    ]
    for (const [job, opts, last, first] of limits)
      assert.deepEqual(
        [action(node(last), job, opts), action(node(first), job, opts)],
        ['place', 'wait'],
        `${job} ${JSON.stringify(opts)}`,
      )
    const held = { cleanHeldShards: 0, fitHeldShards: 0 }
    assert.equal(selectShardFloorNode([node(1)], {}, held).action, 'place')
  })

  it('the check of a joining job finds room up to the same share, and past it takes the least loaded node', () => {
    const at = (busy: number) => {
      const d = selectNode([node(busy)], 'preflight-review', {}, {})
      return [d.action, d.reason]
    }
    assert.deepEqual(
      [at(0.6), at(0.61)],
      [
        ['place', undefined],
        ['place', 'floor'],
      ],
    )
  })

  it('a waiting gate still holds coding jobs, and a running one keeps its cores', () => {
    const now = 10_000_000
    const gateDemand = { requestedAt: now, expiresAt: now + 60_000 }
    const held = selectNode([node(0.1)], 'coding-worker', {}, { gateDemand })
    assert.deepEqual([held.action, held.reason], ['wait', 'gate_priority'])
    const gate = { node: 'w', jobKind: 'merge-gate', cores: 8, ramGb: 10, startedAt: now - 600_000 }
    const beside = selectNode([node(0.7)], 'coding-worker', leaseInflight([gate], now), {})
    assert.deepEqual([beside.action, beside.reason], ['wait', 'gate_cores_reserved'])
  })
})

it('ten waiting jobs do not all enter on one reading: each launch is charged to the next', () => {
  const now = 10_000_000
  const { cores, ramGb } = resolveProfile('coding-worker')
  const leases: {
    node: string
    jobKind: string
    cores: number
    ramGb: number
    startedAt: number
  }[] = []
  for (let i = 0; i < 10; i++)
    if (action(node(0.8), 'coding-worker', {}, leaseInflight(leases, now)) === 'place')
      leases.push({ node: 'w', jobKind: 'coding-worker', cores, ramGb, startedAt: now })
  assert.equal(leases.length, 3, '1.6 cores are free above the reserve, 0.5 billed each')
})

/** A scratch node: `/proc`, cgroups and a home the real probe fragment reads and writes. */
function scratchNode(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'fill-workers-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const [procRoot, cgroupRoot, home] = ['proc', 'cg', 'home'].map(d => join(root, d))
  const slice = join(cgroupRoot, 'user.slice/user-7.slice/user@7.service/kovo.slice')
  for (const d of [join(procRoot, 'self'), join(procRoot, 'pressure'), slice, home])
    mkdirSync(d, { recursive: true })
  writeFileSync(join(procRoot, 'self/status'), 'Name:\tawk\nUid:\t7\t7\t7\t7\n')
  writeFileSync(join(procRoot, 'pressure/cpu'), 'some avg10=3.00 avg60=2.00 avg300=1.00 total=1\n')
  const script = buildRemoteFastPsiProbeSnippet({ procRoot, cgroupRoot })
  let [up, busy, idle] = [1000, 50_000, 50_000]
  return {
    counters: join(home, '.cache/kovo/pool-cpu-counters'),
    /** `sec` pass on 32 cores at `share` busy; three quarters of that is the pool's. */
    run(sec: number, share: number) {
      up += sec
      busy += sec * 3200 * share
      idle += sec * 3200 * (1 - share)
    },
    reboot: () => void ([up, busy, idle] = [20, 1000, 1000]),
    probe(env: Record<string, string> = {}): FastNodePressure {
      const jiffies = `${Math.round(busy)} 0 0 ${Math.round(idle)} 0 0 0 0 0 0`
      writeFileSync(join(procRoot, 'stat'), `cpu  ${jiffies}\nprocs_running 40\nprocs_blocked 0\n`)
      writeFileSync(join(procRoot, 'uptime'), `${up.toFixed(2)} 1.00\n`)
      const usec = Math.round(busy) * 10_000
      writeFileSync(join(cgroupRoot, 'cpu.stat'), `usage_usec ${usec}\n`)
      writeFileSync(join(slice, 'cpu.stat'), `usage_usec ${(usec * 3) / 4}\n`)
      const r = spawnSync('/bin/sh', ['-c', script], {
        encoding: 'utf8',
        env: { PATH: '/usr/bin:/bin', HOME: home, ...env },
      })
      assert.equal(r.status, 0, r.stderr)
      return parseRemoteFastPsiLine(r.stdout)
    },
  }
}

describe(
  'the remote busy share covers several seconds',
  { skip: process.platform !== 'linux' },
  () => {
    it('one noisy low sample admits nothing', t => {
      const n = scratchNode(t)
      n.probe()
      n.run(6, 0.9)
      assert.equal(n.probe().cpuBusyRatio, 0.9)
      n.run(0.2, 0.1) // the dip a 200 ms sample would report
      const dip = n.probe()
      assert.equal(dip.cpuBusyRatio, 0.8742)
      assert.equal(dip.poolCpuShare, 0.75, 'the pool share is measured over the same window')
      assert.equal(action(node(0, { pressure: dip })), 'wait')
      assert.equal(action(node(0.1)), 'place', 'the dip alone would have admitted a job')
    })

    it('a load that ends shows within two windows, however often the node is probed', t => {
      const n = scratchNode(t)
      n.probe()
      for (let i = 0; i < 20; i++) {
        n.run(1, 1)
        n.probe()
      }
      let sec = 0
      for (; n.probe().cpuBusyRatio !== 0; sec++) n.run(1, 0)
      assert.ok(sec > 1 && sec <= 10, `${sec} s`)
    })

    it('a missing, stale, rebooted or corrupt sample is not used, and is replaced', t => {
      const n = scratchNode(t)
      // The scratch counters stand still during the probe's own 200 ms, so the fallback itself reads unknown.
      const unusable = (why: string) => {
        assert.equal(n.probe().cpuBusyRatio, null, why)
        n.run(5, 0.5)
        assert.equal(n.probe().cpuBusyRatio, 0.5, `after ${why}`)
      }
      unusable('missing')
      n.run(46, 0.2)
      unusable('stale')
      n.reboot()
      unusable('rebooted')
      writeFileSync(n.counters, '1 2 $(touch x) 4 5\n')
      unusable('corrupt')
    })

    it('a home that cannot be written costs only the window', t => {
      const n = scratchNode(t)
      const home = { HOME: '/proc/none' }
      n.probe(home)
      n.run(6, 0.9)
      const p = n.probe(home)
      assert.deepEqual([p.cpuBusyRatio, p.cpu?.avg10, p.procsRunning], [null, 3, 40])
    })

    it('concurrent probes of a live node leave one whole file and each report a share', async t => {
      const home = mkdtempSync(join(tmpdir(), 'fill-workers-live-'))
      t.after(() => rmSync(home, { recursive: true, force: true }))
      const env = { PATH: '/usr/bin:/bin', HOME: home }
      const script = buildRemoteFastPsiProbeSnippet()
      const sh = () => promisify(execFile)('/bin/sh', ['-c', script], { env, encoding: 'utf8' })
      for (const { stdout } of await Promise.all(Array.from({ length: 8 }, sh)))
        assert.notEqual(parseRemoteFastPsiLine(stdout).cpuBusyRatio, null, stdout)
      const dir = join(home, '.cache/kovo')
      assert.deepEqual(readdirSync(dir), ['pool-cpu-counters'])
      assert.match(
        readFileSync(join(dir, 'pool-cpu-counters'), 'utf8'),
        /^(?:\d+\.\d+(?: -?\d+){4}\n){2}$/,
      )
    })
  },
)
