/**
 * `scripts/golden-arch-scorecard.mts` real-process contract against a fixture repo root of stub gates:
 *  - no `~/runs/org-bench/*-canary*` dir: the mission tenet scores the parity-pin half and notes kis as no-data
 *    (check-kis-flips is never spawned), instead of reading `unknown`;
 *  - a canary dir present: check-kis-flips runs with that explicit `--runs-dir` and its regressions add in;
 *  - open Opus P0 is `openP0Count` even with errored review ranges, which are reported beside it as notes.
 */
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test, { type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'

const CLI = join(dirname(fileURLToPath(import.meta.url)), '..', 'scripts', 'golden-arch-scorecard.mts')

const emit = (report: unknown): string => `process.stdout.write(${JSON.stringify(JSON.stringify(report))})\n`

function fixtureRoot(t: TestContext, reviewErrors: number): string {
  const root = mkdtempSync(join(tmpdir(), 'golden-arch-root-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const files: Record<string, string> = {
    'tests/kernel-parity-pin.test.ts': "import test from 'node:test'\ntest('pin', () => {})\n",
    'scripts/check-kis-flips.mts':
      "import { writeFileSync } from 'node:fs'\n" +
      "writeFileSync('kis-argv.json', JSON.stringify(process.argv.slice(2)))\n" +
      emit({ totals: { regressions: 3 } }),
    'scripts/check-bl-heuristic-ratchet.mts': emit({ current: { regexHits: 0, wordlistSets: 0 } }),
    'scripts/semantic-regex-ratchet.json': '{"files":{}}',
    'scripts/check-adt-primitive-debt.mts': emit({ current: { total: 0 } }),
    'scripts/check-adt-boundary-bans.mts': '// stub\n\n/* ADT boundary bans baseline\n{"files":{}}\n*/\n',
    'scripts/host-order-window-baseline.json': '{"sites":{},"indexSites":{}}',
    'scripts/lossless-binding-pending.json': '{"pending":{}}',
    'scripts/lossless-binding-firewall-pending.json': '{"pending":{},"sortedQueryPairs":{"pending":{}}}',
    'scripts/check-kernel-evidence-firewall.ts': emit({ violations: [], pendingDebt: {} }),
    'scripts/check-layer-boundaries.ts': emit({ violations: [], forbiddenEdges: [], layerCycles: [] }),
    'scripts/check-unwired.ts': emit({ unwiredExports: [], reachability: { testOnly: 0 } }),
    'scripts/check-kernel-purity.ts': emit({ error: null, total: 0 }),
    'scripts/check-zero-contention-registries.ts': emit({ reports: [] }),
    'scripts/check-post-merge-review.mts': emit({
      malformed: 0,
      reviewErrors: Array.from({ length: reviewErrors }, (_, i) => ({ id: `r${i}` })),
      pending: [],
      openP0Count: 2,
    }),
  }
  for (const [rel, body] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), body)
  }
  return root
}

interface Row {
  readonly metric: string
  readonly now: number | null
  readonly errors: readonly string[]
  readonly notes: readonly string[]
}

/** The nested `node --test` parity-pin stub must not report into this test runner's IPC context. */
const { NODE_TEST_CONTEXT: _ctx, ...BASE_ENV } = process.env

function run(root: string, home: string): Promise<{ status: number | null; stdout: string; stderr: string }> {
  return new Promise(done => {
    const child = spawn(
      process.execPath,
      [CLI, '--json', '--dry-run', '--root', root, '--state', join(home, 'state.json'), '--now', '2026-12-19T12:00:00Z'],
      { env: { ...BASE_ENV, HOME: home }, stdio: ['ignore', 'pipe', 'pipe'] },
    )
    let stdout = ''
    let stderr = ''
    child.stdout.on('data', (b: Buffer) => (stdout += b))
    child.stderr.on('data', (b: Buffer) => (stderr += b))
    child.on('close', status => done({ status, stdout, stderr }))
  })
}

function tmpHome(t: TestContext): string {
  const home = mkdtempSync(join(tmpdir(), 'golden-arch-home-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  return home
}

const rowOf = (stdout: string, metric: string): Row =>
  (JSON.parse(stdout) as { rows: Row[] }).rows.find(r => r.metric === metric)!

test('missing canary dir: mission scores parity-pin and notes kis no-data; P0 count survives review errors', async t => {
  const root = fixtureRoot(t, 91)
  const home = tmpHome(t)
  const r = await run(root, home)
  assert.equal(r.status, 0, r.stderr)
  const mission = rowOf(r.stdout, 'mission')
  assert.equal(mission.now, 0, JSON.stringify(mission))
  assert.deepEqual(mission.errors, [])
  assert.ok(mission.notes.some(n => n.includes('check-kis-flips') && n.includes('no-data')), String(mission.notes))
  assert.equal(existsSync(join(root, 'kis-argv.json')), false, 'check-kis-flips must not run without input')

  const p0 = rowOf(r.stdout, 'opus-p0')
  assert.equal(p0.now, 2)
  assert.deepEqual(p0.errors, [])
  assert.ok(p0.notes.some(n => n.includes('91 errored post-merge review range(s)')), String(p0.notes))

  const state = JSON.parse(readFileSync(join(home, 'state.json'), 'utf8')) as {
    snapshots: { metrics: Record<string, number | null> }[]
  }
  assert.equal(state.snapshots[0]!.metrics.mission, 0)
  assert.equal(state.snapshots[0]!.metrics['opus-p0'], 2)
})

test('canary dir present: check-kis-flips gets that explicit --runs-dir and its regressions count', async t => {
  const root = fixtureRoot(t, 0)
  const home = tmpHome(t)
  const canary = join(home, 'runs', 'org-bench', 'app-canary1')
  mkdirSync(canary, { recursive: true })
  const r = await run(root, home)
  assert.equal(r.status, 0, r.stderr)
  const mission = rowOf(r.stdout, 'mission')
  assert.equal(mission.now, 3)
  assert.deepEqual(mission.notes, [])
  assert.deepEqual(JSON.parse(readFileSync(join(root, 'kis-argv.json'), 'utf8')), ['--json', '--runs-dir', canary])
  assert.deepEqual(rowOf(r.stdout, 'opus-p0').notes, [])
})
