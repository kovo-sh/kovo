import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'

const SCRIPT = fileURLToPath(new URL('../scripts/sync-priorities.mjs', import.meta.url))
const HEAD = 'cd'.repeat(20)
const HOUR_MS = 3_600_000
const SECTION_2 = '## 2. Top Priorities & Councils'
const STALE_BOARD = [
  '<pino-facts>stale</pino-facts>',
  '',
  SECTION_2,
  '',
  '| Priority | Progress | How it helps North Star (Crit/High) | Status |',
  '| --- | --- | --- | --- |',
  '| Hand-written stale priority | 1/99 forever | Stale prose | In progress |',
  '',
  '## 3. Currently Running Waves & Merge Train',
  '',
].join('\n')
const INDEX = [
  '| Stage | Count |',
  '| --- | ---: |',
  '| Ready to Report | 6 |',
  '| Awaiting Draft | 1 |',
  '',
  '| App | Crit | High | Med | Low |',
  '| --- | ---: | ---: | ---: | ---: |',
  '| alpha | 2 | 3 | 0 | 0 |',
].join('\n')
const MERGES = [
  'Merge agents/fix-c10v16-p0-1-prior-grant (merge batch)',
  'Merge agents/fix-c10v16-p1-3-header-contract (merge batch)',
  'Merge agents/c63-w1-f-composite-terminal (merge batch)',
  'Merge agents/oracle-shape-b2-protocol-state (merge batch)',
  "Merge branch 'main' into agents/c63-w1-f-composite-terminal",
]

function put(path: string, text: string, ageMs?: number) {
  mkdirSync(dirname(path), { recursive: true })
  writeFileSync(path, text)
  if (ageMs !== undefined) {
    const at = new Date(Date.now() - ageMs)
    utimesSync(path, at, at)
  }
}

function fixture(t: TestContext) {
  const home = mkdtempSync(join(tmpdir(), 'kovo-north-star-sec2-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const runs = join(home, 'runs')
  const state = join(home, '.config', 'kovo')
  const bin = join(home, 'bin')
  const merges = join(home, 'merges.txt')
  mkdirSync(bin)
  writeFileSync(merges, `${MERGES.join('\n')}\n`)
  writeFileSync(
    join(bin, 'git'),
    `#!/bin/sh
shift 2
case "$*" in
  'rev-parse --verify HEAD') echo ${HEAD} ;;
  'log --merges --since=24.hours.ago --format=%s HEAD') cat "$NORTH_STAR_TEST_MERGES" ;;
esac
`,
    { mode: 0o700 },
  )
  function sync(args: string[]) {
    const result = spawnSync(process.execPath, [SCRIPT, '--quiet', '--repo', home, ...args], {
      timeout: 4_000,
      encoding: 'utf8',
      env: {
        ...process.env,
        HOME: home,
        KOVO_STATE_DIR: '',
        KOVO_GATE_STATE_DIR: '',
        KOVO_PRIORITIES_SYNC: '',
        PATH: `${bin}:${process.env.PATH}`,
        NORTH_STAR_TEST_MERGES: merges,
        NODE_TEST_CONTEXT: '',
      },
    })
    assert.ifError(result.error)
    assert.equal(result.status, 0, result.stderr)
    return result.stderr
  }
  return { home, runs, state, merges, sync }
}

function seedGroundTruth({ home, runs, state }: { home: string; runs: string; state: string }) {
  put(
    join(runs, 'canary-auto-loop-canary15', 'loop-summary.json'),
    JSON.stringify({ exactMatches: 1, totalExpected: 20, decoyFp: 9 }),
    2 * HOUR_MS,
  )
  put(
    join(runs, 'canary-auto-loop-canary16', 'loop-summary.json'),
    JSON.stringify({
      schema: 'kovo-canary-auto-loop/v1',
      suffix: 'canary16',
      guardianSha: '9eb088214376',
      canary: {
        completedCount: 10,
        exactMatches: 2,
        totalExpected: 69,
        decoyFp: 0,
        verifiedFlips: [
          { slug: 'yamapp-canary16', app: 'yamapp', exact: 1, expected: 5 },
          { slug: 'janapp-canary16', app: 'janapp', exact: 1, expected: 4 },
        ],
        zeroConfirmedSlugs: ['a-canary16', 'b-canary16', 'c-canary16'],
      },
    }),
  )
  put(
    join(runs, 'c64-hunt', 'SCORECARD.md'),
    '\n# **C64 hunt: 4 apps scanned, 2 drafts**\n\nDetails\n',
  )
  put(join(runs, 'advisory-drafts', 'INDEX.md'), INDEX)
  put(
    join(home, 'scripts', 'bl-heuristic-baseline.json'),
    JSON.stringify({
      schema: 'kovo.bl-heuristic-baseline/v1',
      total: { regexHits: 4213, wordlistSets: 527 },
    }),
  )
  put(
    join(home, 'scratch', 'bug-hunt', 'aaaa111', 'coordinator-brief.md'),
    '# Cycle aaaa111: old cycle\n',
    3 * HOUR_MS,
  )
  put(
    join(home, 'scratch', 'bug-hunt', 'bbbb222', 'coordinator-brief.md'),
    '# Cycle bbbb222: 16 P1s queued <b>now</b>\n\nbody\n',
  )
  put(
    join(state, 'coord-backlog.jsonl'),
    ['open', 'open', 'done']
      .map((status, i) =>
        JSON.stringify({
          id: `s-${i}`,
          source: 'council',
          track: 'ops',
          priority: 'p1',
          urgency: 'pull',
          files: ['scripts/sync-priorities.mjs'],
          summary: 'backlog item',
          status,
          createdAt: '2026-12-13T00:00:00Z',
          updatedAt: '2026-12-13T00:00:00Z',
        }),
      )
      .join('\n'),
  )
  put(
    join(state, 'dag-runs', 'live', 'meta.json'),
    JSON.stringify({
      version: 1,
      runId: 'live',
      closed: false,
      pid: process.pid,
      waveTitle: 'Wave C10',
      nodes: [
        { stream: 'fix-c10v16-p2-1-next', status: 'active' },
        { stream: 'fix-c10v16-p2-2-next', status: 'ok' },
        { stream: 'c63-split-accel-11', status: 'failed' },
      ],
    }),
  )
}

const section2 = (md: string) =>
  md.slice(md.indexOf(SECTION_2), md.indexOf('### Live operational metrics'))
const priorityRows = (md: string) =>
  section2(md)
    .split('\n')
    .filter(
      line => line.startsWith('| ') && !line.startsWith('| Priority') && !line.startsWith('| ---'),
    )

test('stale Section 2 prose is replaced by rows derived from loops, scorecard, baseline, bug-hunt, DAGs and merges', t => {
  const fx = fixture(t)
  seedGroundTruth(fx)
  const board = join(fx.runs, 'kovo-north-star.md')
  put(board, STALE_BOARD)
  assert.equal(fx.sync([]), '')
  const md = readFileSync(board, 'utf8')
  assert.doesNotMatch(md, /Hand-written stale priority|forever|Stale prose/)
  assert.deepEqual(priorityRows(md), [
    '| Canary-10 Real-OSS Recall Lift | canary16 · 2/69 exact · 0 decoy FPs · 3 zero-confirmed · flips: yamapp, janapp · 8 remaining · 1 active c10v DAG · 2 c10v merges (24h) | Real-OSS exact matches are the North Star Crit/High recall metric | Active |',
    '| C64 Real-App Hunt Factory | C64 hunt: 4 apps scanned, 2 drafts · 2C / 3H confirmed · 6 ready to report | Confirmed unpatched Crit/High advisories ready to report | Active |',
    '| Bitter-Lesson Factory & Heuristic Debt | 4213 regexHits · 527 wordlistSets (ratchet baseline at HEAD) | Retiring heuristics lets LLM reasoning generalize to new Crit/High classes | Ratcheting |',
    '| Latest QA Structural Bug-Hunt Cycle | bbbb222 · Cycle bbbb222: 16 P1s queued &lt;b&gt;now&lt;/b&gt; · 2 open coord-backlog | Structural QA fixes stop harness bugs from masking Crit/High findings | Backlog open |',
    '| Kernel 2.0 c63 | DAG nodes 1 failed · 1 merged (24h) | Kernel 2.0 keeps the 0-FP verdict path sound as recall grows | Active |',
    '| Landed programs (24h) | 1 merge across 1 program: Oracle Shapes ×1 |  | Landed |',
  ])
  // A second tick with unchanged inputs is byte-stable apart from the timestamp lines.
  assert.equal(fx.sync([]), '')
  assert.deepEqual(priorityRows(readFileSync(board, 'utf8')), priorityRows(md))
})

test('north-star-priorities.json orders rows and adds impact while progress/status stay live; stale Done rows retire', t => {
  const fx = fixture(t)
  seedGroundTruth(fx)
  const iso = (ageMs: number) => new Date(Date.now() - ageMs).toISOString()
  put(
    join(fx.state, 'north-star-priorities.json'),
    JSON.stringify({
      rows: [
        {
          priority: 'c63',
          impact: 'Composite **terminal** oracles',
          progress: 'ignored',
          status: 'Done',
        },
        { id: 'canary-10', impact: 'Real-OSS recall | crit/high' },
        {
          priority: 'Shipped long ago',
          progress: '100%',
          status: 'Done',
          updatedAt: iso(3 * HOUR_MS),
        },
        {
          priority: 'Shipped just now',
          progress: '100%',
          status: 'Done',
          updatedAt: iso(HOUR_MS / 2),
        },
      ],
      pins: [
        {
          priority: 'Manual council',
          progress: 'Drafting',
          status: 'In progress',
          updatedAt: iso(5 * HOUR_MS),
        },
        { priority: 'Expired pin', progress: 'x', expiresAt: iso(1_000) },
      ],
    }),
  )
  const board = join(fx.home, 'out', 'board.md')
  assert.equal(fx.sync(['--north-star', board]), '')
  const rows = priorityRows(readFileSync(board, 'utf8'))
  assert.equal(
    rows[0],
    '| Kernel 2.0 c63 | DAG nodes 1 failed · 1 merged (24h) | Composite **terminal** oracles | Active |',
  )
  assert.match(
    rows[1],
    /^\| Canary-10 Real-OSS Recall Lift \| canary16 · 2\/69 exact .* \| Real-OSS recall \\\| crit\/high \| Active \|$/,
  )
  assert.equal(rows[2], '| Shipped just now | 100% |  | Done |')
  assert.equal(
    rows[3],
    '| Manual council | Drafting |  | In progress · stale: no live backing, updated 5h ago |',
  )
  assert.match(rows[4], /^\| C64 Real-App Hunt Factory \|/)
  assert.doesNotMatch(rows.join('\n'), /Shipped long ago|Expired pin|ignored/)
  assert.equal(existsSync(join(fx.runs, 'kovo-north-star.md')), false)
})

test('a malformed loop summary surfaces in its own row while the rest of the board refreshes', t => {
  const fx = fixture(t)
  seedGroundTruth(fx)
  put(
    join(fx.runs, 'canary-auto-loop-canary17', 'loop-summary.json'),
    JSON.stringify({ exactMatches: '12' }),
  )
  const board = join(fx.home, 'out', 'board.md')
  assert.equal(fx.sync(['--north-star', board]), '')
  const rows = priorityRows(readFileSync(board, 'utf8'))
  assert.equal(
    rows[0],
    '| Canary-10 Real-OSS Recall Lift | canary-auto-loop-canary17/loop-summary.json has an unexpected schema | Real-OSS exact matches are the North Star Crit/High recall metric | Input error |',
  )
  assert.match(rows[1], /^\| C64 Real-App Hunt Factory \| C64 hunt/)
})

test('a real-process explicit board with no ground truth on disk still renders every derived track as idle', t => {
  const fx = fixture(t)
  const board = join(fx.home, 'out', 'fresh.md')
  assert.equal(fx.sync(['--north-star', board]), '')
  const rows = priorityRows(readFileSync(board, 'utf8'))
  assert.deepEqual(
    rows.map(line => line.split(' | ')[0]),
    [
      '| Canary-10 Real-OSS Recall Lift',
      '| C64 Real-App Hunt Factory',
      '| Bitter-Lesson Factory & Heuristic Debt',
      '| Latest QA Structural Bug-Hunt Cycle',
      '| Landed programs (24h)',
    ],
  )
  assert.match(
    rows[4],
    /2 merges across 2 programs: Kernel 2.0 c63 ×1, Oracle Shapes ×1 \|  \| Landed \|$/,
  )
  assert.match(
    rows[2],
    /No `scripts\/bl-heuristic-baseline.json` \| Retiring heuristics[^|]+\| Idle \|$/,
  )
  assert.match(
    rows[3],
    /No `scratch\/bug-hunt\/\*\/coordinator-brief.md` · 0 open coord-backlog \| Structural QA[^|]+\| Drained \|$/,
  )
  assert.equal(existsSync(join(fx.runs, 'kovo-north-star.md')), false)
})

test('a flat legacy loop summary still renders, and the landed row keeps the Top 8 programs plus a remainder count', t => {
  const fx = fixture(t)
  put(
    join(fx.runs, 'canary-auto-loop-canary9', 'loop-summary.json'),
    JSON.stringify({ exactMatches: 1, totalExpected: 3, decoyFp: 1, verifiedFlipApps: ['solo'] }),
  )
  const streams = [
    'cpu-l2-a',
    'cpu-l3-b',
    'cpu-eff-c',
    ...Array.from({ length: 10 }, (_, i) => `feat-p${String(i).padStart(2, '0')}-x`),
    'feat-p00-y',
    'fix-c10v16-z',
  ]
  writeFileSync(fx.merges, streams.map(s => `Merge agents/${s} (merge batch)`).join('\n'))
  const board = join(fx.home, 'out', 'top8.md')
  assert.equal(fx.sync(['--north-star', board]), '')
  const rows = priorityRows(readFileSync(board, 'utf8'))
  assert.match(
    rows[0],
    /^\| Canary-10 [^|]+\| canary9 · 1\/3 exact · 1 decoy FP · flips: solo · 0 active c10v DAGs · 1 c10v merge \(24h\) \|/,
  )
  assert.equal(
    rows[4],
    '| Landed programs (24h) | 14 merges across 11 programs: CPU Efficiency ×3, p00 ×2, ' +
      'p01 ×1, p02 ×1, p03 ×1, p04 ×1, p05 ×1, p06 ×1, … (+3 more) |  | Landed |',
  )
  assert.doesNotMatch(rows.join('\n'), /Program l2|Program l3|Program cpu|c10v16 ×/)
})

test('the live metrics block renders the agent-friction census line beside coord-backlog, and omits it when absent', t => {
  const fx = fixture(t)
  seedGroundTruth(fx)
  const board = join(fx.home, 'out', 'friction.md')
  assert.equal(fx.sync(['--north-star', board]), '')
  assert.doesNotMatch(readFileSync(board, 'utf8'), /agent-friction/)
  const runs = (app: string, n: number) =>
    [1, 2].map(i => ({
      app,
      runDir: `${app}-${i}`,
      trajectory: { proveCalls: n },
      topRejectReasons: [{ reasonCode: 'missing_premise', count: 3 }],
      sdkFriction: null,
    }))
  put(
    join(fx.runs, 'digest', 'overview.json'),
    JSON.stringify({
      schema: 'kovo.bench-trajectory-digest/v1',
      runs: [...runs('alpha', 4), ...runs('beta', 2)],
    }),
  )
  const census = spawnSync(
    process.execPath,
    [fileURLToPath(new URL('../scripts/agent-friction-census.mts', import.meta.url)), '--quiet'],
    {
      timeout: 4_000,
      encoding: 'utf8',
      env: { ...process.env, HOME: fx.home, NODE_TEST_CONTEXT: '' },
    },
  )
  assert.equal(census.status, 0, census.stderr)
  assert.equal(fx.sync(['--north-star', board]), '')
  const live = readFileSync(board, 'utf8')
    .split('### Live operational metrics')[1]!
    .split('## 3.')[0]!
  assert.match(
    live,
    /\*\*coord-backlog\*\* · 3 total[^\n]*\n\n\*\*agent-friction\*\* · median 6 proves\/app · top: reject:missing_premise \(12x across 2 apps\) · 1 breached\n/,
  )
})
