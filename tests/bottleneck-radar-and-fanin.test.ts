import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'

import { CAPACITY_PROBE_WINDOW_MS, capacityFromProbes } from '../scripts/lib/cluster-capacity.mts'
import { isCoordCallableScript } from '../scripts/lib/coord-callable.mts'
import {
  analyzeTestFanIn,
  clusterLoadEvent,
  parseDispatchQueueLog,
  parseGateShardTimings,
  summarizeQueueWaitBottlenecks,
} from '../scripts/lib/fanin-contention.mts'
import type { QueueWaitEpisode, RadarEvent } from '../scripts/lib/fanin-contention.mts'
import { formatGateTiming } from '../scripts/lib/gate-timing-report.mts'
import { waitForQueuePreconditions } from '../scripts/lib/kovo-dispatch-lease-queue.mts'

const REPO = resolve(fileURLToPath(new URL('..', import.meta.url)))
const RADAR = join(REPO, 'scripts', 'bottleneck-radar.mts')
const SNAPSHOT = join(REPO, 'scripts', 'fleet-snapshot.mts')
const MIN = 60_000

const scratch = mkdtempSync(join(tmpdir(), 'bottleneck-radar-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

const wait = (
  job: string,
  contested: string[],
  waitedMs: number,
  open = false,
): QueueWaitEpisode => ({
  kind: 'queue_wait',
  job,
  contested,
  waitedMs,
  open,
})

/** Real producer lines: kovo-dispatch-lease-queue parks on a live run's lease, then times out after `waitedMs`. */
async function producerQueueLines(
  file: string,
  waitedMs: number,
  nodeId?: string,
): Promise<string[]> {
  const runs = mkdtempSync(join(scratch, 'runs-'))
  const runDir = join(runs, 'r-live')
  mkdirSync(runDir)
  const node = {
    id: 'up',
    stream: 'up',
    status: 'active',
    lease: [file],
    exclusive: true, // only an exclusive overlap parks (optimistic git concurrency)
    mode: null,
    dependsOn: [],
  }
  writeFileSync(
    join(runDir, 'meta.json'),
    JSON.stringify({
      version: 1,
      runId: 'r-live',
      pid: process.ppid, // another live dispatcher: the waiter skips its own run
      startTs: Date.now(),
      repo: scratch,
      ownerRoom: null,
      baseRef: 'HEAD',
      waveTitle: '',
      appendDeadlineTs: null,
      closed: false,
      closedTs: null,
      nodes: [{ ...node, leaseWait: [] }],
    }),
  )
  const lines: string[] = []
  let calls = 0
  await waitForQueuePreconditions({
    registeredAt: '2000-01-01T00:00:00.000Z',
    afterBranches: [],
    waitLeases: true,
    requestedFiles: [file],
    stateDir: runs,
    repoDir: scratch,
    pollMs: 1,
    maxWaitSec: 0,
    log: l => lines.push(l),
    env: {},
    exclusive: false,
    claim: { kind: 'none' },
    landingRecords: async () => [],
    now: () => (calls++ === 0 ? 0 : waitedMs),
    ...(nodeId ? { nodeId } : {}),
  })
  return lines
}

describe('summarizeQueueWaitBottlenecks', () => {
  test('clean green: no waits, idle cluster, balanced shards => alerts: []', () => {
    const s = summarizeQueueWaitBottlenecks([
      { kind: 'cluster_load', totalCores: 64, source: 'declared', busyCores: 4 },
      { kind: 'gate_shards', gate: 'g1', shardsMs: [100_000, 110_000, 120_000] },
    ])
    assert.deepEqual(s.alerts, [])
    assert.equal(s.idle.status, 'measured')
    assert.deepEqual(summarizeQueueWaitBottlenecks([]).alerts, [])
  })

  test('BOTTLENECK_CHOKEPOINT: one file blocks >= 2 jobs for > 10m', () => {
    const hub = 'src/server/hub.ts'
    const events: RadarEvent[] = [
      wait('a', [hub], 6 * MIN),
      wait('b', [hub], 6 * MIN),
      ...Array.from({ length: 10 }, (_, i) => wait(`o${i}`, [`leaf-${i}.ts`], 5 * MIN)),
    ]
    const s = summarizeQueueWaitBottlenecks(events)
    const hits = s.alerts.filter(a => a.code === 'BOTTLENECK_CHOKEPOINT')
    assert.equal(hits.length, 1, JSON.stringify(s.alerts))
    const [hit] = hits
    assert.ok(hit.code === 'BOTTLENECK_CHOKEPOINT' && hit.path === hub && hit.jobs === 2)
    assert.ok(hit.share < 0.2, 'fires on the >= 2 jobs / > 10m rule alone')
    // one job, or <= 10m total, stays silent under the share floor
    const quiet = summarizeQueueWaitBottlenecks([
      wait('a', [hub], 5 * MIN),
      wait('b', [hub], 5 * MIN),
      ...Array.from({ length: 10 }, (_, i) => wait(`o${i}`, [`leaf-${i}.ts`], 5 * MIN)),
    ])
    assert.deepEqual(quiet.alerts, [])
  })

  test('BOTTLENECK_CHOKEPOINT: one file holds > 20% of QUEUE_WAIT minutes', () => {
    const s = summarizeQueueWaitBottlenecks([
      wait('a', ['src/server/hub.ts'], 3 * MIN),
      wait('b', ['x.ts'], 1 * MIN),
      wait('c', ['y.ts'], 1 * MIN),
      wait('d', ['z.ts'], 1 * MIN),
      wait('e', ['w.ts'], 1 * MIN),
      wait('f', ['v.ts'], 1 * MIN),
    ])
    assert.deepEqual(
      s.alerts.map(a => (a.code === 'BOTTLENECK_CHOKEPOINT' ? a.path : a.code)),
      ['src/server/hub.ts'],
    )
  })

  test('IDLE_WITH_QUEUED_WORK: > 50% cores idle while a job is parked', () => {
    const parked = wait('p', ['a.ts'], 1 * MIN, true)
    const done = wait('q', ['b.ts'], 1 * MIN)
    const fire = summarizeQueueWaitBottlenecks([
      parked,
      done,
      ...Array.from({ length: 8 }, (_, i) => wait(`o${i}`, [`c${i}.ts`], 1 * MIN)),
      { kind: 'cluster_load', totalCores: 32, source: 'declared', busyCores: 8 },
    ])
    assert.deepEqual(
      fire.alerts.map(a => a.code),
      ['IDLE_WITH_QUEUED_WORK'],
    )
    // busy cluster, closed waits, or undeclared capacity: silent
    const filler = Array.from({ length: 8 }, (_, i) => wait(`o${i}`, [`c${i}.ts`], 1 * MIN))
    for (const events of [
      [
        parked,
        done,
        ...filler,
        { kind: 'cluster_load', totalCores: 32, source: 'declared', busyCores: 24 } as const,
      ],
      [
        done,
        ...filler,
        { kind: 'cluster_load', totalCores: 32, source: 'declared', busyCores: 0 } as const,
      ],
      [parked, done, ...filler, { kind: 'cluster_load', totalCores: null, busyCores: 0 } as const],
    ])
      assert.deepEqual(summarizeQueueWaitBottlenecks(events).alerts, [])
  })

  test('SLOWEST_SHARD_SKEW: slowest shard > 3x the median', () => {
    const s = summarizeQueueWaitBottlenecks([
      { kind: 'gate_shards', gate: 'skewed', shardsMs: [60_000, 70_000, 400_000] },
      { kind: 'gate_shards', gate: 'even', shardsMs: [60_000, 70_000, 200_000] },
      { kind: 'gate_shards', gate: 'single', shardsMs: [900_000] },
    ])
    assert.equal(s.alerts.length, 1)
    const [a] = s.alerts
    assert.ok(a.code === 'SLOWEST_SHARD_SKEW' && a.gate === 'skewed' && a.medianMs === 70_000)
  })
})

describe('producer-line parsers', () => {
  test('real kovo-dispatch QUEUE_WAIT/QUEUE_WAIT_TIMEOUT lines pair into a closed episode', async () => {
    const lines = await producerQueueLines('src/server/hub.ts', 11 * MIN, 'n1')
    const eps = parseDispatchQueueLog(lines.join('\n'), { job: 'd.log', nowMs: 0, lastWriteMs: 0 })
    assert.deepEqual(eps, [wait('d.log id=n1', ['src/server/hub.ts'], 11 * MIN)])
  })

  test('a QUEUE_WAIT with no release is open since the log was last written', async () => {
    const [first] = await producerQueueLines('a.ts', 0)
    const eps = parseDispatchQueueLog(first, { job: 'j', nowMs: 5 * MIN, lastWriteMs: 2 * MIN })
    assert.deepEqual(eps, [wait('j', ['a.ts'], 3 * MIN, true)])
  })

  test('real GATE_TIMING lines yield per-shard timings; shards=- yields none', () => {
    const line = formatGateTiming({ phases: [], selected: 3, total: 9, shardsMs: [1000, 2000] })
    assert.deepEqual(parseGateShardTimings(`noise\n${line}\n`, 'm.log'), [
      { kind: 'gate_shards', gate: 'm.log', shardsMs: [1000, 2000] },
    ])
    const none = formatGateTiming({ phases: [], selected: 0, total: 0, shardsMs: [] })
    assert.deepEqual(parseGateShardTimings(none, 'm.log'), [])
  })
})

function fixtureRepo(): string {
  const root = mkdtempSync(join(scratch, 'repo-'))
  mkdirSync(join(root, 'src', 'server'), { recursive: true })
  mkdirSync(join(root, 'tests'))
  for (let i = 0; i < 20; i++) writeFileSync(join(root, 'src', 'server', `m${i}.ts`), 'export {}\n')
  const imports = Array.from({ length: 10 }, (_, i) => `import '../src/server/m${i}.ts'`)
  const literals = Array.from({ length: 6 }, (_, i) => `  'src/server/m${10 + i}.ts::fn': 1,`)
  writeFileSync(
    join(root, 'tests', 'site-census.test.ts'),
    `${imports.join('\n')}\nconst PINS = {\n${literals.join('\n')}\n  'src/server/gone.ts::x': 1,\n}\n`,
  )
  writeFileSync(join(root, 'tests', 'leaf.test.ts'), "import { x } from '../src/server/m0.ts'\n")
  return root
}

describe('analyzeTestFanIn', () => {
  test('flags the high-fan-in census test (imports + pinned src path literals), not leaf tests', () => {
    const r = analyzeTestFanIn(fixtureRepo(), 15)
    assert.equal(r.scanned, 2)
    assert.deepEqual(
      r.highFanIn.map(t => [t.test, t.fanIn]),
      [['tests/site-census.test.ts', 16]],
    )
  })

  test('the real repo census tests are shared (fan-in >= 15)', () => {
    const tests = analyzeTestFanIn(REPO).highFanIn.map(t => t.test)
    assert.ok(tests.includes('tests/sys-contract-canary.test.ts'), tests.join(','))
    assert.ok(tests.includes('tests/outcome-enabling-site-census.test.ts'), tests.join(','))
  })
})

describe('bottleneck-radar CLI (real process)', () => {
  test('@coord-callable header on both coordinator CLIs', () => {
    for (const path of ['scripts/bottleneck-radar.mts', 'scripts/fleet-snapshot.mts']) {
      const v = isCoordCallableScript(path, REPO)
      assert.equal(v.ok, true, `${path}: ${JSON.stringify(v)}`)
    }
  })

  test('--json over a state dir with dispatch + merge logs raises all three alerts; --write-live-md is atomic', async () => {
    const state = mkdtempSync(join(scratch, 'state-'))
    mkdirSync(join(state, 'merge-logs'))
    writeFileSync(
      join(state, 'merge-logs', 'merge-batch-1.log'),
      `${formatGateTiming({ phases: [], selected: 3, total: 3, shardsMs: [60_000, 70_000, 900_000] })}\n`,
    )
    const hub = 'src/server/hub.ts'
    const log = join(scratch, 'dispatch.log')
    const closed = [
      ...(await producerQueueLines(hub, 8 * MIN, 'a')),
      ...(await producerQueueLines(hub, 8 * MIN, 'b')),
    ]
    const [openLine] = await producerQueueLines('other.ts', 0, 'c')
    writeFileSync(log, `${[...closed, openLine].join('\n')}\n`)
    const md = join(state, 'radar.md')
    const r = spawnSync(
      process.execPath,
      [
        RADAR,
        '--json',
        '--state-dir',
        state,
        '--repo',
        fixtureRepo(),
        '--dispatch-log',
        log,
      ].concat(['--cluster-cores', '16', '--write-live-md', md]),
      { encoding: 'utf8', env: { ...process.env, KOVO_CLUSTER_CORES: '' }, timeout: 10_000 },
    )
    assert.equal(r.status, 1, r.stderr)
    const out = JSON.parse(r.stdout)
    assert.equal(out.schema, 'kovo.bottleneck-radar/v1')
    assert.deepEqual(out.summary.alerts.map((a: { code: string }) => a.code).sort(), [
      'BOTTLENECK_CHOKEPOINT',
      'IDLE_WITH_QUEUED_WORK',
      'SLOWEST_SHARD_SKEW',
    ])
    assert.equal(out.summary.contested[0].path, hub)
    assert.deepEqual(
      out.fanIn.highFanIn.map((t: { test: string }) => t.test),
      ['tests/site-census.test.ts'],
    )
    assert.match(readFileSync(md, 'utf8'), /\*\*SLOWEST_SHARD_SKEW\*\*/)
    assert.deepEqual(
      readdirSync(state).filter(n => n.endsWith('.tmp')),
      [],
    )
  })

  test('worker-logs/kovo-dispatch-*.log (kovo-dispatch.mjs log sink) feed QUEUE_WAIT without --dispatch-log', async () => {
    const state = mkdtempSync(join(scratch, 'worker-logs-'))
    const logs = join(state, 'worker-logs')
    mkdirSync(logs)
    const hub = 'src/server/hub.ts'
    const lines = [
      ...(await producerQueueLines(hub, 8 * MIN, 'a')),
      ...(await producerQueueLines(hub, 8 * MIN, 'b')),
    ]
    writeFileSync(join(logs, 'kovo-dispatch-20261215T000000Z-1-ab.log'), `${lines.join('\n')}\n`)
    // A worker transcript in the same dir is not a dispatch log: its queue lines never count.
    writeFileSync(join(logs, 'agents_x-20261215T000000Z-2-cd.log'), `${lines.join('\n')}\n`)
    const env = { ...process.env, KOVO_CLUSTER_CORES: '', KOVO_DISPATCH_LOG_DIR: '' }
    const r = spawnSync(
      process.execPath,
      [RADAR, '--json', '--state-dir', state, '--repo', fixtureRepo()],
      { encoding: 'utf8', env, timeout: 10_000 },
    )
    assert.equal(r.status, 1, r.stderr)
    const out = JSON.parse(r.stdout)
    assert.equal(out.summary.waits.episodes, 2)
    assert.equal(out.summary.contested[0].path, hub)
    assert.ok(out.summary.alerts.some((a: { code: string }) => a.code === 'BOTTLENECK_CHOKEPOINT'))
    const snap = spawnSync(process.execPath, [SNAPSHOT, '--state-dir', state], {
      encoding: 'utf8',
      env,
    })
    assert.match(
      snap.stdout,
      /^radar: .*BOTTLENECK_CHOKEPOINT.* · waits 2 \(0 open/m,
      snap.stdout + snap.stderr,
    )
  })

  test('absent log dirs: clean exit 0 with alerts: [] and a radar: line in fleet-snapshot', () => {
    const state = mkdtempSync(join(scratch, 'empty-'))
    const env = { ...process.env, KOVO_CLUSTER_CORES: '' }
    const r = spawnSync(
      process.execPath,
      [RADAR, '--json', '--state-dir', state, '--repo', fixtureRepo()],
      {
        encoding: 'utf8',
        env,
        timeout: 10_000,
      },
    )
    assert.equal(r.status, 0, r.stderr)
    const out = JSON.parse(r.stdout)
    assert.deepEqual(out.summary.alerts, [])
    assert.equal(out.summary.idle.status, 'unknown_capacity')
    const snap = spawnSync(process.execPath, [SNAPSHOT, '--state-dir', state], {
      encoding: 'utf8',
      env,
    })
    assert.match(
      snap.stdout,
      /^radar: clear · waits 0 \(0 open, 0\.0m\)/m,
      snap.stdout + snap.stderr,
    )
    assert.ok(!existsSync(join(state, 'dispatch-logs')))
  })
})

describe('auto-discovered cluster capacity (scheduler probe journal)', () => {
  const NOW = 10 * CAPACITY_PROBE_WINDOW_MS
  const probe = (node: string, cores: number | undefined, ts = NOW - MIN) =>
    ({ v: 1, ts, type: 'probe', node, ...(cores === undefined ? {} : { cores }) }) as const

  test('sums the latest fresh probe per online configured node; stale, draining, unknown nodes add 0', () => {
    const nodes = [
      { name: 'w1' },
      { name: 'w2', state: 'online' as const },
      { name: 'w3', state: 'draining' as const },
      { name: 'w4' },
    ]
    const cap = capacityFromProbes(
      nodes,
      [
        probe('w1', 8, NOW - 5 * MIN),
        probe('w1', 16), // latest wins
        probe('w2', 16),
        probe('w3', 64), // draining: takes no placements
        probe('w4', 32, NOW - CAPACITY_PROBE_WINDOW_MS - 1), // stale: not attested online
        probe('ghost', 128), // not in the pool config (e.g. disabled)
      ],
      NOW,
    )
    assert.equal(cap.status, 'probed')
    assert.ok(cap.status === 'probed' && cap.totalCores === 32)
    assert.deepEqual(
      capacityFromProbes(nodes, [probe('w1', undefined)], NOW).status,
      'no_fresh_probe',
    )
  })

  test("pool-events keeps a probe record's positive integer cores (the scheduler probeEvent nproc)", async () => {
    const events = await import('../scripts/lib/pool-events.mjs')
    assert.equal(events.sanitizePoolEvent({ type: 'probe', node: 'w1', cores: 16 }, 1)?.cores, 16)
    for (const cores of [0, -2, 1.5, '16'])
      assert.equal(
        events.sanitizePoolEvent({ type: 'probe', node: 'w1', cores }, 1)?.cores,
        undefined,
      )
  })

  test('explicit declaration wins; an invalid declaration is unknown, never the probe', () => {
    assert.deepEqual(clusterLoadEvent(4, '64', 32), {
      kind: 'cluster_load',
      totalCores: 64,
      source: 'declared',
      busyCores: 4,
    })
    assert.equal(clusterLoadEvent(4, 'lots', 32).totalCores, null)
    for (const declared of [undefined, '', '  '])
      assert.deepEqual(clusterLoadEvent(4, declared, 32), {
        kind: 'cluster_load',
        totalCores: 32,
        source: 'probed',
        busyCores: 4,
      })
    assert.equal(clusterLoadEvent(4, undefined, null).totalCores, null)
  })

  /** State dir with `local` disabled, two probed 16-core workers (+ a 64-core local probe), and `busy` leased cores. */
  function probedState(busy: number): { state: string; env: Record<string, string> } {
    const state = mkdtempSync(join(scratch, 'probed-'))
    const now = Date.now()
    const events = [
      probe('local', 64, now - MIN),
      probe('kovo-worker-1', 16, now - MIN),
      probe('kovo-worker-2', 16, now - MIN),
    ]
    writeFileSync(join(state, 'pool-events.jsonl'), events.map(e => JSON.stringify(e)).join('\n'))
    const lease = {
      id: 'pl-busy-1',
      pid: process.pid,
      pidStart: null,
      pgid: null,
      caller: 'test',
      node: 'kovo-worker-1',
      jobKind: 'coding-worker',
      cores: busy,
      ramGb: 1,
      containers: 0,
      startedAt: now,
      renewedAt: now,
      ttlMs: 600_000,
      expiresAt: now + 600_000,
    }
    writeFileSync(
      join(state, 'pool-leases.json'),
      JSON.stringify({ version: 2, lastPlacedAt: {}, gateDemand: null, leases: [lease] }),
    )
    const env: Record<string, string> = {}
    for (const [k, v] of Object.entries(process.env))
      if (!k.startsWith('KOVO_') && v !== undefined) env[k] = v
    env.KOVO_COMPUTE_POOL = JSON.stringify({
      nodes: [{ name: 'local', disabled: true }, 'kovo-worker-1', 'kovo-worker-2'],
    })
    return { state, env }
  }

  test('real process: > 50% probed cores idle with a parked job emits IDLE_WITH_QUEUED_WORK; busy stays clear', async () => {
    const [openLine] = await producerQueueLines('parked.ts', 0, 'p')
    const log = join(scratch, 'parked.log')
    writeFileSync(log, `${openLine}\n`)
    const repo = fixtureRepo()
    const radar = (busy: number) => {
      const { state, env } = probedState(busy)
      const args = [RADAR, '--json', '--state-dir', state, '--repo', repo, '--dispatch-log', log]
      const r = spawnSync(process.execPath, args, { encoding: 'utf8', env, timeout: 10_000 })
      const out = JSON.parse(r.stdout)
      return { r, out, codes: out.summary.alerts.map((a: { code: string }) => a.code) }
    }
    const idle = radar(4)
    assert.equal(idle.r.status, 1, idle.r.stderr)
    assert.deepEqual(idle.out.summary.idle, {
      status: 'measured',
      source: 'probed',
      totalCores: 32,
      busyCores: 4,
      idleCores: 28,
      idleRatio: 28 / 32,
      idlePct: 88,
    })
    // the lone parked job is also a 100%-share chokepoint; the idle alert is the one under test
    assert.deepEqual(idle.codes.sort(), ['BOTTLENECK_CHOKEPOINT', 'IDLE_WITH_QUEUED_WORK'])
    assert.deepEqual(idle.out.errors, [])

    const busy = radar(24)
    assert.equal(busy.out.summary.idle.idlePct, 25)
    assert.deepEqual(busy.codes, ['BOTTLENECK_CHOKEPOINT'])
  })

  test('real process: fleet-snapshot reports the probed capacity on the pool line and in the radar line', () => {
    const { state, env } = probedState(4)
    const r = spawnSync(process.execPath, [SNAPSHOT, '--state-dir', state, '--repo', scratch], {
      encoding: 'utf8',
      env,
      timeout: 10_000,
    })
    assert.match(
      r.stdout,
      /^pool .* · capacity 32 cores online \(2 probed\)$/m,
      r.stdout + r.stderr,
    )
    assert.match(r.stdout, /^radar: clear .* · idle 88% of 32 probed /m)
  })
})
