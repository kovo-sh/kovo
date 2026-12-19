/**
 * `scripts/fleet-saturation-backfill.mts`: the pure planner (gate order, slice budget, disjointness, kernel and
 * lease exclusions, brief lint) plus real-process E2Es. The E2Es run the real script against a hermetic
 * `--state-dir` and a fixture `--repo-dir` whose `scripts/pool-scheduler.mjs` is a stub that prints a canned
 * `status --json` document (and records that it was probed), so no SSH, Docker or network is touched.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import type { BacklogItem } from '../scripts/lib/coord-backlog.mts'
import {
  BL_ID_PREFIX,
  blCandidates,
  fleetHeadroom,
  lintSlice,
  localYield,
  planBackfill,
  sliceId,
  sliceInput,
} from '../scripts/fleet-saturation-backfill.mts'
import type { BackfillInput, BlCandidate } from '../scripts/fleet-saturation-backfill.mts'

const SCRIPT = fileURLToPath(new URL('../scripts/fleet-saturation-backfill.mts', import.meta.url))
const OPTS = { maxActive: 6, maxTrainDepth: 5, minHeadroomPct: 25 }
const AT = '2026-12-15T00:00:00.000Z'

const remote = (name: string, ratio: number) => ({
  name,
  local: false,
  online: true,
  headroom: { effectiveFreeRatio: ratio, freeCpuRatio: ratio },
})
const cands = (n: number): BlCandidate[] =>
  Array.from({ length: n }, (_, i) => ({ path: `src/server/area/f${i}.ts`, count: 20 - i }))
const row = (id: string, files: string[], status: BacklogItem['status']): BacklogItem => ({
  id,
  source: 'test',
  track: 'qa',
  priority: 'p2',
  urgency: 'pull',
  files,
  summary: `row ${id}`,
  status,
  createdAt: AT,
  updatedAt: AT,
})
const input = (over: Partial<BackfillInput> = {}): BackfillInput => ({
  quotaTier: 'full',
  redLock: false,
  trainDepth: 0,
  fleet: { maxHeadroomPct: 80, admissibleNodes: 3 },
  backlog: [],
  liveLeases: [],
  candidates: cands(10),
  ...over,
})
const seededPaths = (b: BackfillInput, o = OPTS) => {
  const plan = planBackfill(b, o)
  return plan.action === 'seed' ? plan.seeded.map(s => s.candidate.path) : []
}

describe('planner', () => {
  test('yields in fixed order: quota, red lock, train backpressure, then fleet saturation', () => {
    const all = { quotaTier: 'priority_and_r305', redLock: true, trainDepth: 9 }
    assert.equal(localYield(all, OPTS), 'claude_quota_tier')
    assert.equal(localYield({ ...all, quotaTier: 'full' }, OPTS), 'red_lock')
    assert.equal(
      localYield({ ...all, quotaTier: 'full', redLock: false }, OPTS),
      'merge_train_backpressure',
    )
    assert.equal(localYield({ quotaTier: 'full', redLock: false, trainDepth: 5 }, OPTS), null)
    for (const [over, reason] of [
      [{ quotaTier: 'r305_only' }, 'claude_quota_tier'],
      [{ redLock: true }, 'red_lock'],
      [{ trainDepth: 6 }, 'merge_train_backpressure'],
      [{ fleet: { maxHeadroomPct: 10, admissibleNodes: 0 } }, 'fleet_saturated'],
    ] as const) {
      const plan = planBackfill(input(over), OPTS)
      assert.deepEqual([plan.action, plan.reason], ['yield', reason])
    }
  })

  test('seeds up to maxActive disjoint files in descending count when 3+ nodes have headroom', () => {
    const paths = seededPaths(input())
    assert.deepEqual(
      paths,
      cands(6).map(c => c.path),
    )
    assert.equal(new Set(paths).size, paths.length)
  })

  test('budget is min(maxActive - activeBl, admissibleNodes * 2)', () => {
    assert.equal(
      seededPaths(input({ fleet: { maxHeadroomPct: 30, admissibleNodes: 1 } })).length,
      2,
    )
    const backlog = [
      row(`${BL_ID_PREFIX}a`, ['x/a.ts'], 'open'),
      row(`${BL_ID_PREFIX}b`, ['x/b.ts'], 'claimed'),
    ]
    assert.equal(seededPaths(input({ backlog })).length, 4)
    const done = [...backlog, row(`${BL_ID_PREFIX}c`, ['x/c.ts'], 'done')]
    assert.equal(planBackfill(input({ backlog: done }), OPTS).activeBl, 2)
    const full = planBackfill(input({ backlog }), { ...OPTS, maxActive: 2 })
    assert.deepEqual([full.action, full.reason], ['idle', 'bl_lane_full'])
  })

  test('skips already-seen ids (any status) and files leased by open/claimed rows or live DAG jobs', () => {
    const c = cands(10)
    const backlog = [
      row(sliceId(c[0]!), [c[0]!.path], 'done'),
      row('other-open', [c[1]!.path], 'open'),
      row('other-done', [c[2]!.path], 'done'),
    ]
    const paths = seededPaths(
      input({ backlog, liveLeases: ['src/server/area/f3.ts', 'src/server/area/f4*'] }),
    )
    assert.deepEqual(
      paths,
      [c[2], c[5], c[6], c[7], c[8], c[9]].map(x => x!.path),
    )
    const none = planBackfill(input({ liveLeases: ['src/server/**'] }), OPTS)
    assert.deepEqual([none.action, none.reason], ['idle', 'no_candidates'])
  })

  test('candidates: count >= 2, descending, kernel / proof-kernel / kernel-manifest files excluded', () => {
    const baseline = {
      schema: 'kovo.bl-heuristic-baseline/v1',
      root: 'src/server',
      files: {
        regexHits: {},
        wordlistSets: {
          'a.ts': 3,
          'kernel/oracles/k.ts': 17,
          'proof-kernel/p.ts': 9,
          'manifested.ts': 8,
          'one.ts': 1,
          'b/z.ts': 5,
          'b/y.ts': 5,
        },
      },
    }
    const got = blCandidates(baseline, new Set(['src/server/manifested.ts']))
    assert.deepEqual(got, [
      { path: 'src/server/b/y.ts', count: 5 },
      { path: 'src/server/b/z.ts', count: 5 },
      { path: 'src/server/a.ts', count: 3 },
    ])
    assert.throws(() => blCandidates({ schema: 'x' }, new Set()), /wordlistSets/)
  })

  test('fleet headroom: online remote nodes only, fail closed on malformed status', () => {
    const status = {
      nodes: [
        { name: 'local', local: true, online: true, headroom: { effectiveFreeRatio: 0.99 } },
        { name: 'down', local: false, online: false, offlineReason: 'ssh' },
        remote('r1', 0.6),
        remote('r2', 0.2),
        remote('r3', 0.25),
      ],
    }
    assert.deepEqual(fleetHeadroom(status, 25), { maxHeadroomPct: 60, admissibleNodes: 2 })
    assert.deepEqual(fleetHeadroom({ nodes: [] }, 25), { maxHeadroomPct: null, admissibleNodes: 0 })
    assert.throws(
      () => fleetHeadroom({ nodes: [{ name: 'r', online: true }] }, 25),
      /invalid headroom/,
    )
    assert.throws(() => fleetHeadroom({}, 25), /no nodes/)
  })

  test('generated summaries pass lintDispatchJobs and instruct the worker', () => {
    for (const candidate of cands(3)) {
      const slice = { id: sliceId(candidate), candidate }
      const item: BacklogItem = {
        ...sliceInput(slice),
        id: slice.id,
        status: 'open',
        createdAt: AT,
        updatedAt: AT,
      }
      assert.equal(lintSlice(item), null)
      assert.match(item.summary, new RegExp(`\`${candidate.path}\``))
      assert.match(item.summary, /without adding any regex/)
      assert.match(item.summary, /Do NOT edit `scripts\/bl-heuristic-baseline\.json`/)
      assert.match(item.summary, /unit tests and the typecheck green/)
      assert.match(item.id, /^bl-wordlist-[A-Za-z0-9_-]+$/)
      assert.ok(item.id.length <= 64)
    }
  })
})

// ---------------------------------------------------------------------------------------------------------------
// Real-process E2E
// ---------------------------------------------------------------------------------------------------------------

interface Fixture {
  state: string
  repo: string
  probed: string
}

function write(path: string, text: string) {
  mkdirSync(dirname(path), { recursive: true })
  writeFileSync(path, text)
}

function fixture(t: TestContext, nodes: unknown[]): Fixture {
  const dir = mkdtempSync(join(tmpdir(), 'fleet-backfill-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const state = join(dir, 'state')
  const repo = join(dir, 'repo')
  const probed = join(dir, 'probed')
  mkdirSync(state, { recursive: true })
  const wordlistSets: Record<string, number> = { 'kernel/k.ts': 30, 'gone.ts': 25 }
  for (let i = 0; i < 9; i++) {
    wordlistSets[`area/f${i}.ts`] = 20 - i
    write(join(repo, 'src/server/area', `f${i}.ts`), 'export {}\n')
  }
  write(join(repo, 'src/server/kernel/k.ts'), 'export {}\n')
  write(
    join(repo, 'scripts/bl-heuristic-baseline.json'),
    JSON.stringify({
      schema: 'kovo.bl-heuristic-baseline/v1',
      root: 'src/server',
      files: { wordlistSets },
    }),
  )
  write(
    join(repo, 'scripts/kernel-manifest.json'),
    JSON.stringify({ files: ['src/server/kernel/k.ts'] }),
  )
  write(
    join(repo, 'scripts/pool-scheduler.mjs'),
    [
      "import { appendFileSync } from 'node:fs'",
      `appendFileSync(${JSON.stringify(probed)}, process.argv.slice(2).join(' ') + '\\n')`,
      `process.stdout.write(${JSON.stringify(JSON.stringify({ minHeadroom: 0.25, nodes }))} + '\\n')`,
    ].join('\n'),
  )
  return { state, repo, probed }
}

function run(f: Fixture, ...extra: string[]) {
  const env: NodeJS.ProcessEnv = {
    PATH: process.env.PATH,
    HOME: dirname(f.state),
    NODE_OPTIONS: '',
  }
  const r = spawnSync(
    process.execPath,
    [SCRIPT, '--json', '--state-dir', f.state, '--repo-dir', f.repo, ...extra],
    { encoding: 'utf8', env, timeout: 30_000 },
  )
  assert.equal(r.status, 0, r.stderr)
  return JSON.parse(r.stdout) as {
    action: string
    reason: string
    seeded: { id: string; file: string; count: number }[]
    activeBl: number
    trainDepth: number
    quotaTier: string
    maxHeadroomPct: number | null
  }
}

const backlogRows = (f: Fixture): BacklogItem[] => {
  const file = join(f.state, 'coord-backlog.jsonl')
  if (!existsSync(file)) return []
  return readFileSync(file, 'utf8')
    .split('\n')
    .filter(Boolean)
    .map(l => JSON.parse(l) as BacklogItem)
}
const NODES = [remote('r1', 0.7), remote('r2', 0.5), remote('r3', 0.4), remote('r4', 0.1)]

describe('real process', { concurrency: true }, () => {
  test('seeds six disjoint non-kernel slices, wakes the drainer, then holds the lane full', t => {
    const f = fixture(t, NODES)
    const out = run(f)
    assert.deepEqual(
      [out.action, out.reason, out.activeBl, out.quotaTier],
      ['seed', 'headroom', 0, 'full'],
    )
    assert.equal(out.maxHeadroomPct, 70)
    const files = out.seeded.map(s => s.file)
    assert.deepEqual(
      files,
      [0, 1, 2, 3, 4, 5].map(i => `src/server/area/f${i}.ts`),
    )
    const rows = backlogRows(f)
    assert.deepEqual(
      rows.map(r => r.id),
      out.seeded.map(s => s.id),
    )
    for (const r of rows) {
      assert.deepEqual(
        [r.track, r.status, r.source, r.files.length],
        ['qa', 'open', 'fleet-saturation-backfill', 1],
      )
      assert.ok(r.id.startsWith(BL_ID_PREFIX))
    }
    assert.ok(existsSync(join(f.state, 'drainer-wake.stamp')))
    const again = run(f)
    assert.deepEqual([again.action, again.reason, again.activeBl], ['idle', 'bl_lane_full', 6])
    assert.equal(backlogRows(f).length, 6)
  })

  test('dry-run plans without writing the backlog or the wake stamp', t => {
    const f = fixture(t, NODES)
    const out = run(f, '--dry-run', '--max-active', '3')
    assert.equal(out.seeded.length, 3)
    assert.equal(existsSync(join(f.state, 'coord-backlog.jsonl')), false)
    assert.equal(existsSync(join(f.state, 'drainer-wake.stamp')), false)
  })

  test('skips files leased by live DAG jobs and backlog rows', t => {
    const f = fixture(t, NODES)
    const runDir = join(f.state, 'dag-runs', 'run-1')
    const node = (id: string, status: string, lease: string[], mode: string | null = null) => ({
      id,
      stream: id,
      status,
      lease,
      mode,
      dependsOn: [],
    })
    write(
      join(runDir, 'meta.json'),
      JSON.stringify({
        version: 1,
        runId: 'run-1',
        pid: process.pid,
        repo: f.repo,
        ownerRoom: null,
        closed: false,
        appendDeadlineTs: null,
        nodes: [
          node('a', 'active', ['src/server/area/f0.ts']),
          node('b', 'ok', ['src/server/area/f1.ts']),
          node('c', 'pending', ['src/server/area/f2.ts'], 'research'),
        ],
      }),
    )
    write(
      join(f.state, 'coord-backlog.jsonl'),
      `${JSON.stringify(row('held', ['src/server/area/f3.ts'], 'claimed'))}\n`,
    )
    const out = run(f, '--max-active', '3')
    assert.deepEqual(
      out.seeded.map(s => s.file),
      [1, 2, 4].map(i => `src/server/area/f${i}.ts`),
    )
  })

  test('yields without probing the pool on quota, red lock and train backpressure', t => {
    const quota = fixture(t, NODES)
    write(
      join(quota.state, 'usage-quota.json'),
      JSON.stringify({
        groups: [{ name: 'claude', buckets: [{ window: 'weekly', remainingPct: 5 }] }],
      }),
    )
    assert.deepEqual(pick(run(quota)), ['yield', 'claude_quota_tier', 'r305_only'])

    const red = fixture(t, NODES)
    write(join(red.state, 'main-red.lock'), 'reason=gate failed\n')
    assert.deepEqual(pick(run(red)), ['yield', 'red_lock', 'full'])

    const train = fixture(t, NODES)
    const entries = [
      'queued',
      'queued',
      'queued',
      'in_flight',
      'in_flight',
      'in_flight',
      'landed',
    ].map((state, i) => ({ branch: `agents/s${i}`, state }))
    write(
      join(train.state, 'merge-train-queue.json'),
      JSON.stringify({ schema: 'kovo.merge-train-queue/v1', entries }),
    )
    const out = run(train)
    assert.deepEqual(pick(out), ['yield', 'merge_train_backpressure', 'full'])
    assert.equal(out.trainDepth, 6)
    assert.equal(run(train, '--max-train-depth', '6').action, 'seed')

    for (const f of [quota, red]) assert.equal(existsSync(f.probed), false)
    assert.equal(existsSync(train.probed), true) // only the --max-train-depth 6 pass probed
  })

  test('yields fleet_saturated when no remote node clears the headroom floor', t => {
    const f = fixture(t, [
      remote('r1', 0.2),
      { name: 'local', local: true, online: true, headroom: { effectiveFreeRatio: 1 } },
    ])
    const out = run(f)
    assert.deepEqual([out.action, out.reason, out.maxHeadroomPct], ['yield', 'fleet_saturated', 20])
    assert.equal(readFileSync(f.probed, 'utf8'), 'status --json\n')
    assert.equal(existsSync(join(f.state, 'coord-backlog.jsonl')), false)
  })

  test('a malformed pool status fails closed with exit 1 and writes nothing', t => {
    const f = fixture(t, [{ name: 'r1', local: false, online: true }])
    const r = spawnSync(process.execPath, [SCRIPT, '--state-dir', f.state, '--repo-dir', f.repo], {
      encoding: 'utf8',
      env: { PATH: process.env.PATH, HOME: dirname(f.state) },
    })
    assert.equal(r.status, 1)
    assert.match(r.stderr, /invalid headroom for r1/)
    assert.equal(existsSync(join(f.state, 'coord-backlog.jsonl')), false)
  })

  test('usage errors exit 2', () => {
    const r = spawnSync(process.execPath, [SCRIPT, '--max-active', 'x'], { encoding: 'utf8' })
    assert.equal(r.status, 2)
    assert.match(r.stderr, /--max-active must be an integer/)
  })
})

function pick(o: { action: string; reason: string; quotaTier: string }) {
  return [o.action, o.reason, o.quotaTier]
}
