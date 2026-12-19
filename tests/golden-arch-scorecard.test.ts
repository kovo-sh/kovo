/**
 * `scripts/golden-arch-scorecard.mts` real-process contract. The script runs against a fixture repo root whose gate
 * scripts are stubs that print canned `--json` reports. The kernel-parity-pin stub is a real `node:test` file with N
 * failing cases, and the `coord-backlog.mts` filer stub records its argv. The tests cover week-over-week regression
 * filing, the >=7-day reference pick, the same-day snapshot replace, unknown sub-gates, and corrupt-state exit 2.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { spawnAsync } from './helpers/spawn-async.ts'

const CLI = fileURLToPath(new URL('../scripts/golden-arch-scorecard.mts', import.meta.url))
const NOW = '2026-12-13T12:00:00Z'
const WEEK = '2026-W50'
const TENETS = [
  'mission',
  'bitter-lesson',
  'adts',
  'wire-proof',
  'host-proves',
  'one-path',
  'pure-kernel',
  'zero-contention',
]

interface Knobs {
  parityFail: number
  kis: number
  bl: number
  adtPrimitive: number
  firewall: number
  layers: number
  unwired: number
  purity: number
  registries: number
  p0: number
  /** check-kernel-purity fail-closed `error` (report still carries `total: 0`). */
  purityError?: string
  /** check-post-merge-review unparsable ledger lines (`--list-open` still exits 0). */
  malformed?: number
  /** check-post-merge-review errored (unreplayed) review ranges. */
  reviewErrors?: number
  /** check-post-merge-review ranges not yet fully reviewed. */
  pending?: number
  /** Gates (by script basename) that crash with exit 2 and no JSON. */
  broken?: readonly string[]
}
const BASE: Knobs = {
  parityFail: 0,
  kis: 0,
  bl: 10,
  adtPrimitive: 5,
  firewall: 1,
  layers: 1,
  unwired: 3,
  purity: 0,
  registries: 7,
  p0: 0,
}
/** Metrics the fixture produces for `k` (fixture baselines: semantic 2, strict 3, bans 4, wire pins 2+1+2). */
const expected = (k: Knobs): Record<string, number> => ({
  mission: k.parityFail + k.kis,
  'bitter-lesson': k.bl + 1 + 2,
  adts: 3 + k.adtPrimitive + 4,
  'wire-proof': 5 + k.firewall,
  'host-proves': k.layers,
  'one-path': k.unwired + 1,
  'pure-kernel': k.purity,
  'zero-contention': k.registries + 2,
  'opus-p0': k.p0,
})

function put(root: string, rel: string, text: string): void {
  mkdirSync(dirname(join(root, rel)), { recursive: true })
  writeFileSync(join(root, rel), text)
}
const json = (v: unknown): string => `${JSON.stringify(v)}\n`
const stub = (report: unknown): string =>
  `process.stdout.write(${JSON.stringify(JSON.stringify(report))})\n`

function writeRoot(root: string, k: Knobs): void {
  const items = (n: number): string[] => Array.from({ length: n }, (_, i) => `e${i}`)
  const gates: Record<string, unknown> = {
    'check-kis-flips.mts': { totals: { regressions: k.kis } },
    'check-bl-heuristic-ratchet.mts': { current: { regexHits: k.bl, wordlistSets: 1 } },
    'check-adt-primitive-debt.mts': { current: { total: k.adtPrimitive } },
    'check-kernel-evidence-firewall.ts': { violations: [], pendingDebt: { 'a.ts': k.firewall } },
    'check-layer-boundaries.ts': {
      violations: [],
      forbiddenEdges: items(k.layers),
      layerCycles: [],
    },
    'check-unwired.ts': { unwiredExports: items(k.unwired), reachability: { testOnly: 1 } },
    'check-kernel-purity.ts': { total: k.purity, error: k.purityError ?? null },
    'check-zero-contention-registries.ts': {
      ok: true,
      reports: [
        { id: 'a', count: k.registries },
        { id: 'b', count: 2 },
      ],
    },
    'check-post-merge-review.mts': {
      openP0Count: k.p0,
      malformed: k.malformed ?? 0,
      reviewErrors: items(k.reviewErrors ?? 0),
      pending: items(k.pending ?? 0),
    },
  }
  for (const [name, report] of Object.entries(gates)) {
    const broken = k.broken?.includes(name)
    put(root, `scripts/${name}`, broken ? `console.error('boom'); process.exit(2)\n` : stub(report))
  }
  const cases = [
    "import { test } from 'node:test'",
    "test('ok', () => {})",
    ...Array.from(
      { length: k.parityFail },
      (_, i) => `test('f${i}', () => { throw new Error('pin') })`,
    ),
  ]
  put(root, 'tests/kernel-parity-pin.test.ts', `${cases.join('\n')}\n`)
  put(
    root,
    'scripts/semantic-regex-ratchet.json',
    json({ version: 1, tombstones: [], files: { 'a.ts': { R: 2 } } }),
  )
  put(root, 'scripts/strict-scope-baseline.json', json({ version: 1, files: { 'a.ts': 3 } }))
  put(
    root,
    'scripts/check-adt-boundary-bans.mts',
    `// code\n/* ADT boundary bans baseline\n${JSON.stringify({ version: 1, files: { 'a.ts': 4 } })}\n*/\n`,
  )
  put(
    root,
    'scripts/host-order-window-baseline.json',
    json({ version: 1, sites: { 'a.ts': 1 }, indexSites: { 'b.ts': 1 } }),
  )
  put(root, 'scripts/lossless-binding-pending.json', json({ version: 1, pending: { 'a.ts': 1 } }))
  put(
    root,
    'scripts/lossless-binding-firewall-pending.json',
    json({
      version: 1,
      pending: { 'a.ts': 1 },
      sortedQueryPairs: { description: 'x', pending: { 'b.ts': 1 } },
    }),
  )
  put(
    root,
    'scripts/coord-backlog.mts',
    [
      "import { appendFileSync } from 'node:fs'",
      "appendFileSync(new URL('../filed.jsonl', import.meta.url), JSON.stringify(process.argv.slice(2)) + '\\n')",
      "console.log('added ' + process.argv[process.argv.indexOf('--id') + 1])",
    ].join('\n'),
  )
}

function fixture(t: TestContext): { root: string; state: string } {
  const dir = mkdtempSync(join(tmpdir(), 'golden-arch-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return { root: join(dir, 'repo'), state: join(dir, 'state', 'golden-arch-scorecard.json') }
}

const snap = (date: string, metrics: Record<string, number | null>) => ({
  date,
  takenAt: `${date}T06:37:00.000Z`,
  metrics,
})

async function run(t: TestContext, root: string, state: string, ...extra: string[]) {
  const env = { ...process.env }
  delete env.NODE_TEST_CONTEXT // the parity-pin stub must print TAP, not the nested test-runner protocol
  const args = [CLI, '--json', '--root', root, '--state', state, '--now', NOW, ...extra]
  const res = await spawnAsync(t, process.execPath, args, { cwd: root, env, timeout: 20_000 })
  return { ...res, out: res.status === 0 && res.stdout ? JSON.parse(res.stdout) : null }
}

const filed = (root: string): string[][] =>
  existsSync(join(root, 'filed.jsonl'))
    ? readFileSync(join(root, 'filed.jsonl'), 'utf8')
        .trim()
        .split('\n')
        .map(l => JSON.parse(l))
    : []
interface Row {
  metric: string
  now: number | null
  delta: number | null
  trend: string
  errors: string[]
}
const rowOf = (out: { rows: Row[] }, metric: string): Row =>
  out.rows.find(r => r.metric === metric)!

test('a rising tenet files one deduped p2 row against the >=7-day-old snapshot', async t => {
  const { root, state } = fixture(t)
  const before = expected(BASE)
  // 2026-12-05 is the newest snapshot >= 7 days old; 2026-12-10 is newer and already holds the regressed value.
  put(
    dirname(state),
    'golden-arch-scorecard.json',
    json({
      version: 1,
      snapshots: [
        snap('2026-11-20', { ...before, 'bitter-lesson': 0 }),
        snap('2026-12-05', before),
        snap('2026-12-10', { ...before, 'bitter-lesson': before['bitter-lesson']! + 7 }),
      ],
    }),
  )
  const now: Knobs = { ...BASE, bl: BASE.bl + 7, unwired: BASE.unwired - 2, parityFail: 1 }
  writeRoot(root, now)
  const res = await run(t, root, state)
  assert.equal(res.status, 0, res.stderr)
  assert.equal(res.out.reference, '2026-12-05')
  assert.equal(rowOf(res.out, 'bitter-lesson').trend, '▲')
  assert.equal(rowOf(res.out, 'bitter-lesson').delta, 7)
  assert.equal(rowOf(res.out, 'one-path').trend, '▼')
  assert.equal(rowOf(res.out, 'mission').trend, '▲')
  assert.equal(rowOf(res.out, 'adts').trend, '=')
  for (const r of res.out.rows) assert.equal(r.now, expected(now)[r.metric], r.metric)

  const rows = filed(root)
  assert.deepEqual(rows.map(a => a[a.indexOf('--id') + 1]).sort(), [
    `golden-arch-bitter-lesson-${WEEK}`,
    `golden-arch-mission-${WEEK}`,
  ])
  const bl = rows.find(a => a.includes(`golden-arch-bitter-lesson-${WEEK}`))!
  for (const [flag, value] of [
    ['--source', 'qa-bug-hunt-hygiene-ops'],
    ['--track', 'systemic'],
    ['--priority', 'p2'],
    ['--urgency', 'pull'],
    ['--ref', `golden-arch-bitter-lesson-${WEEK}`],
  ])
    assert.equal(bl[bl.indexOf(flag) + 1], value, flag)
  assert.deepEqual(
    res.out.filings.map((f: { status: string }) => f.status),
    ['filed', 'filed'],
  )

  // --dry-run reports the same rows without invoking the filer.
  const dry = await run(t, root, state, '--dry-run')
  assert.deepEqual(
    dry.out.filings.map((f: { status: string }) => f.status),
    ['dry-run', 'dry-run'],
  )
  assert.equal(filed(root).length, 2)
})

test('same-day rerun replaces that day snapshot and keeps the earlier reference', async t => {
  const { root, state } = fixture(t)
  put(
    dirname(state),
    'golden-arch-scorecard.json',
    json({ version: 1, snapshots: [snap('2026-12-11', expected(BASE))] }),
  )
  writeRoot(root, BASE)
  const first = await run(t, root, state)
  assert.equal(first.status, 0, first.stderr)
  assert.equal(
    first.out.reference,
    '2026-12-11',
    'before 7 days of history: the oldest earlier snapshot',
  )
  assert.deepEqual(first.out.filings, [])

  writeRoot(root, { ...BASE, purity: 2 })
  const second = await run(t, root, state)
  assert.equal(
    second.out.reference,
    '2026-12-11',
    "today's first snapshot is never its own reference",
  )
  assert.equal(rowOf(second.out, 'pure-kernel').delta, 2)
  const saved = JSON.parse(readFileSync(state, 'utf8'))
  assert.deepEqual(
    saved.snapshots.map((s: { date: string }) => s.date),
    ['2026-12-11', '2026-12-13'],
  )
  assert.equal(saved.snapshots[1].metrics['pure-kernel'], 2)
  assert.deepEqual(
    filed(root).map(a => a[a.indexOf('--id') + 1]),
    [`golden-arch-pure-kernel-${WEEK}`],
  )
})

test('a broken sub-gate is unknown (null), never 0, never files, and hides no other tenet', async t => {
  const { root, state } = fixture(t)
  put(
    dirname(state),
    'golden-arch-scorecard.json',
    json({ version: 1, snapshots: [snap('2026-12-01', expected(BASE))] }),
  )
  writeRoot(root, {
    ...BASE,
    layers: 4,
    broken: ['check-unwired.ts', 'check-post-merge-review.mts'],
  })
  const res = await run(t, root, state)
  assert.equal(res.status, 0, res.stderr)
  const onePath = rowOf(res.out, 'one-path')
  assert.equal(onePath.now, null)
  assert.equal(onePath.trend, '?')
  assert.match(onePath.errors[0], /check-unwired\.ts --json: exit 2: boom/)
  assert.equal(rowOf(res.out, 'opus-p0').now, null)
  assert.equal(rowOf(res.out, 'host-proves').trend, '▲')
  assert.equal(rowOf(res.out, 'host-proves').now, 4)
  assert.deepEqual(
    filed(root).map(a => a[a.indexOf('--id') + 1]),
    [`golden-arch-host-proves-${WEEK}`],
  )
  const saved = JSON.parse(readFileSync(state, 'utf8'))
  assert.equal(saved.snapshots.at(-1).metrics['one-path'], null)
  assert.equal(saved.snapshots.at(-1).metrics.mission, 0)

  // The next day, the null snapshot cannot be compared, so one-path still files nothing.
  writeRoot(root, BASE)
  const next = await run(t, root, state, '--now', '2026-12-14T06:37:00Z')
  assert.equal(next.out.reference, '2026-12-01')
  for (const tenet of TENETS) assert.notEqual(rowOf(next.out, tenet).now, null, tenet)
})

test('in-report fail-closed gates (purity error, malformed P0 ledger) are unknown, never 0', async t => {
  const { root, state } = fixture(t)
  put(
    dirname(state),
    'golden-arch-scorecard.json',
    json({ version: 1, snapshots: [snap('2026-12-01', expected(BASE))] }),
  )
  writeRoot(root, { ...BASE, purityError: 'manifest missing', malformed: 2 })
  const res = await run(t, root, state)
  assert.equal(res.status, 0, res.stderr)
  const pure = rowOf(res.out, 'pure-kernel')
  assert.equal(pure.now, null)
  assert.match(pure.errors[0], /gate failed closed: error="manifest missing"/)
  const p0 = rowOf(res.out, 'opus-p0')
  assert.equal(p0.now, null)
  assert.match(p0.errors[0], /2 unparsable post-merge ledger line/)
  assert.deepEqual(filed(root), [])
})

for (const [knob, reason] of [
  ['reviewErrors', /3 errored post-merge review range/],
  ['pending', /3 pending post-merge review range/],
] as const) {
  test(`an unreviewed post-merge ledger (${knob}) makes opus-p0 unknown, never 0`, async t => {
    const { root, state } = fixture(t)
    put(
      dirname(state),
      'golden-arch-scorecard.json',
      json({ version: 1, snapshots: [snap('2026-12-01', expected({ ...BASE, p0: 4 }))] }),
    )
    writeRoot(root, { ...BASE, [knob]: 3 })
    const res = await run(t, root, state)
    assert.equal(res.status, 0, res.stderr)
    const p0 = rowOf(res.out, 'opus-p0')
    assert.equal(p0.now, null)
    assert.match(p0.errors[0], reason)
    assert.deepEqual(filed(root), [])
  })
}

test('zero-contention reads registry counts; legacy snapshots lack it and an uncountable registry is unknown', async t => {
  const { root, state } = fixture(t)
  const legacy: Record<string, number | null> = { ...expected(BASE) }
  delete legacy['zero-contention']
  put(
    dirname(state),
    'golden-arch-scorecard.json',
    json({ version: 1, snapshots: [snap('2026-12-01', legacy)] }),
  )
  writeRoot(root, { ...BASE, registries: 40 })
  const res = await run(t, root, state)
  assert.equal(res.status, 0, res.stderr)
  const zc = rowOf(res.out, 'zero-contention')
  assert.equal(zc.now, 42)
  assert.equal(zc.trend, '?')
  assert.deepEqual(filed(root), [])
  const saved = JSON.parse(readFileSync(state, 'utf8'))
  assert.equal(saved.snapshots[0].metrics['zero-contention'], null)

  put(
    root,
    'scripts/check-zero-contention-registries.ts',
    stub({ ok: false, reports: [{ id: 'a', status: 'uncountable', error: 'bad shape' }] }),
  )
  const next = await run(t, root, state)
  assert.equal(next.status, 0, next.stderr)
  const unknown = rowOf(next.out, 'zero-contention')
  assert.equal(unknown.now, null)
  assert.match(unknown.errors[0], /has no count/)
})

test('a corrupt snapshot file exits 2 without overwriting it', async t => {
  const { root, state } = fixture(t)
  writeRoot(root, BASE)
  put(dirname(state), 'golden-arch-scorecard.json', '{"version":1,"snapshots":[{"date":"bad"}]}')
  const res = await run(t, root, state)
  assert.equal(res.status, 2)
  assert.match(res.stderr, /snapshots\[0\] needs date/)
  assert.equal(readFileSync(state, 'utf8'), '{"version":1,"snapshots":[{"date":"bad"}]}')
  assert.deepEqual(filed(root), [])
})
