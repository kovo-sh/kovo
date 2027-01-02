/**
 * One rule (`scripts/lib/arena-pair-eligibility.mts`) names the repaired copy of an app, whichever runner named its folder:
 * `check-kis-flips` pairs an underscore copy with its app and fails on a confirmation there, and the warm farm, the
 * replay planner and the app probe resolve every spelling to the same app.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test, type TestContext } from 'node:test'
import { main as checkKisFlips } from '../scripts/check-kis-flips.mts'
import { baseApp, classifyPairMember, isCleanTwin } from '../scripts/lib/arena-pair-eligibility.mts'
// @ts-expect-error -- plain .mjs script without type declarations
import { homeNodeFor, parseTopology } from '../scripts/lib/warm-farm-topology.mjs'
// @ts-expect-error -- plain .mjs script without type declarations
import { parseCanaryArgs } from '../scripts/recall-canary.mjs'
// @ts-expect-error -- plain .mjs script without type declarations
import { parseCli as parseProbe, planProbe } from '../scripts/rolling-app-probe.mjs'
import { buildScanArgv, resolvePackCassette } from '../scripts/warm-farm-cassette-replay.mjs'
import { sanitizeKernelInputSnapshot } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { MEMBER_FP, OWNER_FP, roleCapsule } from './helpers/proof-gt-rbac-cassette.ts'
import { runCliInProcess } from './helpers/run-cli-in-process.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO_ROOT = join(import.meta.dirname, '..')
const FLIPS = join(REPO_ROOT, 'scripts', 'check-kis-flips.mts')
const COPIES = ['clean-twin', 'clean_twin', 'clean', 'twin'].flatMap(s => [
  `app-a-${s}`,
  `app-a_${s}`,
])

function scratch(t: TestContext): string {
  const root = mkdtempSync(join(tmpdir(), 'clean-copy-name-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  return root
}

/** One run folder whose single recorded round the current kernel confirms or rejects. */
function runFolder(root: string, name: string, confirms: boolean): void {
  const path = join(root, name, 'data', 'kovo.sqlite')
  mkdirSync(dirname(path), { recursive: true })
  using db = new DatabaseSync(path)
  db.exec(`CREATE TABLE kernel_input_snapshots (id TEXT PRIMARY KEY, run_id TEXT NOT NULL,
    attempt_index INTEGER NOT NULL, oracle TEXT NOT NULL, outcome TEXT NOT NULL, snapshot_json TEXT NOT NULL)`)
  const s = sanitizeKernelInputSnapshot(
    roleCapsule(confirms ? OWNER_FP : MEMBER_FP, 'GET /api/reports/{id}'),
  )
  db.prepare('INSERT INTO kernel_input_snapshots VALUES (?, ?, ?, ?, ?, ?)').run(
    ...(['k0', 'run', 0, s.oracle, s.outcome, JSON.stringify(s)] as const),
  )
}

/** The certifying command over an app and its `_clean_twin` copy: a real process, or the same `main` in this one. */
async function certify(t: TestContext, copyConfirms: boolean, how: 'process' | 'here') {
  const root = scratch(t)
  runFolder(root, 'app-a', true)
  runFolder(root, 'app-a_clean_twin', copyConfirms)
  const args = ['--runs-dir', root, '--json', '--require-complete', '--fail-on-fp']
  const r =
    how === 'here'
      ? await runCliInProcess(checkKisFlips, args, { cwd: REPO_ROOT, script: FLIPS })
      : await spawnAsync(t, process.execPath, [FLIPS, ...args], {
          cwd: REPO_ROOT,
          signal: t.signal,
        })
  assert.notEqual(r.stdout, '', r.stderr)
  const { outcome, gaps, cohorts } = JSON.parse(r.stdout)
  return { status: r.status, outcome, gaps, cohorts }
}

test('check-kis-flips pairs an app with its _clean_twin copy', async t => {
  assert.deepEqual(await certify(t, false, 'here'), {
    status: 0,
    outcome: 'complete',
    gaps: [],
    cohorts: [{ cohort: 'app-a', cleanTwinSnapshotsEvaluated: 1, cleanTwinFPs: 0 }],
  })
})

test('check-kis-flips fails when something is confirmed on the _clean_twin copy', async t => {
  assert.deepEqual(await certify(t, true, 'process'), {
    status: 1,
    outcome: 'complete',
    gaps: [],
    cohorts: [{ cohort: 'app-a', cleanTwinSnapshotsEvaluated: 1, cleanTwinFPs: 1 }],
  })
})

test('every spelling of the copy resolves to its app; other names stay apps', () => {
  for (const copy of COPIES) {
    assert.deepEqual([copy, isCleanTwin(copy), baseApp(copy)], [copy, true, 'app-a'])
    assert.equal(classifyPairMember({ target: copy }), 'clean_twin')
  }
  for (const app of ['app-a', 'app-a-cleaner', 'appclean', 'clean-app', 'twin_app']) {
    assert.deepEqual([app, isCleanTwin(app), baseApp(app)], [app, false, app])
    assert.equal(classifyPairMember({ target: app }), 'target')
  }
})

test('the farm home, replay plan, probe plan and canary guard read every spelling alike', t => {
  const pack = scratch(t)
  const topology = parseTopology({
    schema: 'warm-farm-topology/v1',
    nodes: { 'node-1': { apps: ['app-a'], role: 'headless', maxStandingContainers: 1 } },
  })
  for (const copy of COPIES) {
    assert.equal(homeNodeFor(topology, copy), 'node-1', copy)

    const cassette = join(pack, copy, 'app-a.jsonl')
    mkdirSync(dirname(cassette))
    writeFileSync(cassette, '\n')
    assert.equal(resolvePackCassette(pack, copy, ['app-a.jsonl', 'other.jsonl']), cassette)
    const argv = buildScanArgv({
      ...{ farmScript: 'farm.sh', farmDir: '/farm', kovoRepo: null, dataDir: '/data' },
      ...{ scanOutDir: '/out', target: copy, reset: false },
    })
    const at = argv.indexOf('--target')
    assert.deepEqual(argv.slice(at, at + 4), ['--target', 'app-a', '--variant', 'clean'], copy)

    const probeArgs = ['--app', copy, '--mode', 'live', '--host', 'node-1', '--dry-run']
    const probe = planProbe(parseProbe(probeArgs, {}), { env: {} })
    assert.deepEqual([probe.baseApp, probe.kind], ['app-a', 'clean_twin'], copy)

    assert.throws(() => parseCanaryArgs(['--target', copy], {}), /names the vuln app/, copy)
  }
})
