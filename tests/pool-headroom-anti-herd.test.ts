/**
 * SCHEDULER-SURGICAL-FIXES (S1): anti-herd placement and lossless pool telemetry.
 *  - Dual-horizon CPU load: a 200ms busy-core lull cannot hide a high load1 (load1 26.74 + 3.77 busy cores is not 86%
 *    free); whichever horizon is present stands alone.
 *  - Container occupancy lowers the placement rank of EVERY job kind (coding-worker, tsc, ...), not only merge gates.
 *  - A burst of 5 coding-worker picks spreads one per node across 5 remotes even when one starts 15% freer on RAM.
 *  - pool-events keeps `queues` and `psi.io` (allowlist unit + the REAL `pool-scheduler.mjs status` probe journal).
 *  - A shared PoolProbeCache lets concurrent run-batch planners reuse one fresh / in-flight probe.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  BENCHMARK_PROGRAMS,
  containerOccupancy,
  leaseSpreadPenalty,
  placementRankPenalty,
} from '../scripts/lib/pool-placement-spread.mts'
import { createPoolProbeCache } from '../scripts/lib/run-batch-pool-planner.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const url = (...p: string[]) => pathToFileURL(join(REPO_ROOT, 'scripts', ...p)).href
const headroom = await import(url('lib', 'pool-headroom.mjs'))
const pool = await import(url('pool-scheduler.mjs'))
const leases = await import(url('lib', 'pool-leases.mjs'))
const events = await import(url('lib', 'pool-events.mjs'))

const GB = 1024 * 1024
type AnyNode = Record<string, unknown>
const remote = (name: string, o: AnyNode = {}): AnyNode & { name: string } => ({
  name,
  host: name,
  online: true,
  interactive: false,
  load1: 0,
  load5: 0,
  nproc: 32,
  memTotalKb: 128 * GB,
  memAvailKb: 100 * GB,
  diskAvailGb: 500,
  activeEphemeralContainers: 0,
  standingWarmContainers: 0,
  benchmarkProcs: 0,
  hasClaude: true,
  ...o,
})
const busy = (cores: number, nproc = 32) => ({ pressure: { cpuBusyRatio: cores / nproc } })

const tmpRoots: string[] = []
after(() => tmpRoots.forEach(d => rmSync(d, { recursive: true, force: true })))
const scratch = () => {
  const d = mkdtempSync(join(tmpdir(), 'pool-anti-herd-'))
  tmpRoots.push(d)
  return d
}

describe('dual-horizon CPU load floor', () => {
  it('load1 26.74 with a 3.77-core busy sample does NOT score 86% free', () => {
    const n = remote('kw-0', { load1: 26.74, ...busy(3.77) })
    assert.equal(headroom.dualHorizonCpuLoad(n), 26.74 * headroom.LOAD1_FLOOR_WEIGHT)
    const h = headroom.computeHeadroom(n)
    assert.equal(h.cpuBusyCores, 3.77)
    // usable 27.2 cores; load floor 17.381 -> (27.2 - 17.381) / 27.2 = 0.361 (the 200ms sample alone said 0.861).
    assert.equal(h.freeCpuRatio, 0.361, JSON.stringify(h))
  })

  it('a busy sample above the floor wins; load1 is capped at nproc', () => {
    assert.equal(headroom.dualHorizonCpuLoad(remote('kw-0', { load1: 4, ...busy(20) })), 20)
    const capped = headroom.dualHorizonCpuLoad(remote('kw-0', { load1: 90, ...busy(1) }))
    assert.equal(capped, 32 * headroom.LOAD1_FLOOR_WEIGHT)
  })

  it('falls back cleanly to whichever horizon is present', () => {
    assert.equal(headroom.dualHorizonCpuLoad(remote('kw-0', { load1: 10 })), 10)
    assert.equal(headroom.dualHorizonCpuLoad(remote('kw-0', { load1: undefined, ...busy(6) })), 6)
    assert.equal(headroom.dualHorizonCpuLoad(remote('kw-0', { load1: undefined })), 0)
  })
})

describe('universal container occupancy rank penalty', () => {
  it('every job kind pays the occupancy penalty, not only merge-gate', () => {
    const loaded = remote('kw-1', { activeEphemeralContainers: 12 })
    const occ = containerOccupancy(loaded)
    assert.ok(occ > 0 && occ <= 1, String(occ))
    for (const kind of ['coding-worker', 'tsc', 'pre-enqueue-check', 'merge-gate']) {
      assert.equal(placementRankPenalty(loaded, kind, undefined, 5), occ, kind)
      assert.equal(placementRankPenalty(remote('kw-2'), kind, undefined, 5), 0, kind)
    }
  })

  it('a coding-worker picks the 0-container node over an equal container-heavy one', () => {
    const nodes = [
      remote('kw-1', { activeEphemeralContainers: 12, memAvailKb: 102 * GB }),
      remote('kw-2'),
    ]
    const d = pool.selectNode(nodes, 'coding-worker')
    assert.equal(d.action, 'place')
    assert.equal(d.node, 'kw-2')
  })

  it('Foundry proof-gt / warm-farm benches are benchmark programs', () => {
    assert.ok(BENCHMARK_PROGRAMS.includes('bench-proof-feasibility-gate'))
    assert.ok(BENCHMARK_PROGRAMS.includes('proof-gt-org-bench'))
  })
})

describe('burst anti-herd spreading', () => {
  it('per-lease penalty is one fleet share, never below 0.10', () => {
    assert.equal(leaseSpreadPenalty(5), 0.2)
    assert.equal(leaseSpreadPenalty(20), 0.1)
    assert.equal(leaseSpreadPenalty(1), 0.5)
  })

  it('5 simultaneous coding-worker picks land one per node even when herd-worker-0 is 15% freer', () => {
    const nodes = [0, 1, 2, 3, 4].map(i =>
      remote(`herd-worker-${i}`, { memAvailKb: (i === 0 ? 0.75 : 0.6) * 128 * GB }),
    )
    const store = leases.createMemoryLeaseStore()
    const picks = [0, 1, 2, 3, 4].map(
      i =>
        pool.pickWithLeases(
          nodes,
          { job: 'coding-worker', leasePid: process.pid },
          { store, now: 1_000 + i, env: {} },
        ).decision,
    )
    assert.ok(
      picks.every(d => d.action === 'place'),
      JSON.stringify(picks.map(d => d.action)),
    )
    assert.equal(picks[0].node, 'herd-worker-0')
    assert.equal(new Set(picks.map(d => d.node)).size, 5, picks.map(d => d.node).join(','))
  })
})

describe('lossless pool-events telemetry', () => {
  it('sanitize keeps run/IO queues and PSI io', () => {
    const ev = events.sanitizePoolEvent(
      {
        type: 'probe',
        ts: 5,
        node: 'kovo-worker-1',
        psi: { cpu: 40, mem: 2, io: 7.5 },
        queues: { running: 31, blocked: 4, bogus: 9 },
        containers: { standing: 1, active: 2 },
      },
      5,
    )
    assert.deepEqual(ev, {
      v: 1,
      ts: 5,
      type: 'probe',
      node: 'kovo-worker-1',
      psi: { cpu: 40, mem: 2, io: 7.5 },
      queues: { running: 31, blocked: 4 },
      containers: { standing: 1, active: 2 },
    })
  })

  it('the real `pool-scheduler.mjs status` probe journals queues (and psi.io when /proc/pressure/io exists)', () => {
    const dir = scratch()
    const path = join(dir, 'pool-events.jsonl')
    const env: Record<string, string> = {}
    for (const [k, v] of Object.entries(process.env))
      if (v !== undefined && !k.startsWith('NODE_TEST')) env[k] = v
    Object.assign(env, {
      KOVO_STATE_DIR: dir,
      KOVO_POOL_EVENTS_PATH: path,
      KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
      KOVO_COMPUTE_POOL: JSON.stringify([{ name: 'local' }]),
    })
    const r = spawnSync(
      process.execPath,
      [join(REPO_ROOT, 'scripts', 'pool-scheduler.mjs'), 'status', '--json'],
      {
        cwd: REPO_ROOT,
        env,
        encoding: 'utf8',
        timeout: 20_000,
      },
    )
    assert.equal(r.status, 0, r.stderr)
    const probes = readFileSync(path, 'utf8')
      .trim()
      .split('\n')
      .map(l => JSON.parse(l))
      .filter(e => e.type === 'probe')
    assert.equal(probes.length, 1, JSON.stringify(probes))
    assert.ok(Number.isInteger(probes[0].queues?.running), JSON.stringify(probes[0]))
    if (existsSync('/proc/pressure/io')) assert.equal(typeof probes[0].psi?.io, 'number')
  })
})

describe('shared pool probe cache', () => {
  const nodes = [{ name: 'a' }, { name: 'b' }]
  it('concurrent readers share one in-flight probe, then the TTL-fresh result', async () => {
    let calls = 0
    const probe = async (ns: readonly { name: string }[]) => {
      calls++
      await new Promise(r => setTimeout(r, 5))
      return { nodes: ns.map(n => ({ name: n.name })) }
    }
    const cache = createPoolProbeCache()
    const states = await Promise.all([0, 1, 2, 3, 4].map(() => cache.read(nodes, probe, 60_000)))
    assert.equal(calls, 1)
    assert.ok(states.every(s => s === states[0]))
    await cache.read([nodes[0]!], probe, 60_000)
    assert.equal(calls, 1, 'a covered subset reuses the fresh probe')
    cache.invalidate()
    await cache.read(nodes, probe, 60_000)
    assert.equal(calls, 2, 'invalidate forces a new probe')
  })

  it('a reader needing an uncovered node probes again', async () => {
    let calls = 0
    const probe = async (ns: readonly { name: string }[]) => {
      calls++
      return { nodes: ns.map(n => ({ name: n.name })) }
    }
    const cache = createPoolProbeCache()
    await cache.read([nodes[0]!], probe, 60_000)
    await cache.read(nodes, probe, 60_000)
    assert.equal(calls, 2)
  })
})
