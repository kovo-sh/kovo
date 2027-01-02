/**
 * One rule (`scripts/lib/arena-pair-eligibility.mts`) names the repaired copy of an app, whichever runner named its folder:
 * `check-kis-flips` pairs an underscore copy with its app and fails on a confirmation there, and the warm farm, the
 * replay planner and the app probe resolve every spelling to the same app. The folders our own runners store a scan in are
 * taken from the runners: `cellDirOf` / `scanStoreDir` of the flash gauntlet, and a live recall clinic over a stub scan.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { basename, dirname, join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test, type TestContext } from 'node:test'
import { extractRunTrajectoryDigest } from '../scripts/bench-trajectory-digest.mts'
import { main as checkKisFlips } from '../scripts/check-kis-flips.mts'
import { baseApp, classifyPairMember, isCleanTwin } from '../scripts/lib/arena-pair-eligibility.mts'
import { mineContrastiveTrajectories } from '../scripts/lib/contrastive-trajectory-miner.mts'
import { cellDirOf, scanStoreDir } from '../scripts/lib/flash-gauntlet/runner.mts'
import type { GauntletTopology } from '../scripts/lib/flash-gauntlet/types.mts'
import { runSqliteFiles } from '../scripts/lib/kis-canary-runs-dir.mts'
// @ts-expect-error -- plain .mjs script without type declarations
import { homeNodeFor, parseTopology } from '../scripts/lib/warm-farm-topology.mjs'
// @ts-expect-error -- plain .mjs script without type declarations
import { parseCanaryArgs } from '../scripts/recall-canary.mjs'
// @ts-expect-error -- plain .mjs script without type declarations
import { parseCli as parseProbe, planProbe } from '../scripts/rolling-app-probe.mjs'
import { parseClinicArgs, runClinic } from '../scripts/recall-clinic.mts'
import { buildScanArgv, resolvePackCassette } from '../scripts/warm-farm-cassette-replay.mjs'
import { saveModelProvider } from '../src/server/runtime/llm/model-providers.ts'
import { saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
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
/** Every worker set-up of the gauntlet; a new one without an entry does not compile. */
const TOPOLOGIES = Object.keys({
  solo: true,
  multi_worker: true,
  burn_sized: true,
} satisfies Record<GauntletTopology, true>) as GauntletTopology[]
/** As long as our longest case ids: with its ending the folder name is over the 64 characters a report label keeps. */
const CASE = 'planted-idor-behind-a-cookie-login-on-a-subpath'

function scratch(t: TestContext): string {
  const root = mkdtempSync(join(tmpdir(), 'clean-copy-name-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  return root
}

/** A store in `dir` whose single recorded round the current kernel confirms or rejects. */
function writeStore(dir: string, confirms: boolean): string {
  const path = join(dir, 'kovo.sqlite')
  rmSync(path, { force: true })
  mkdirSync(dir, { recursive: true })
  using db = new DatabaseSync(path)
  db.exec(`CREATE TABLE kernel_input_snapshots (id TEXT PRIMARY KEY, run_id TEXT NOT NULL,
    attempt_index INTEGER NOT NULL, oracle TEXT NOT NULL, op_id TEXT, outcome TEXT NOT NULL,
    reason_code TEXT, snapshot_json TEXT NOT NULL)`)
  const s = sanitizeKernelInputSnapshot(
    roleCapsule(confirms ? OWNER_FP : MEMBER_FP, 'GET /api/reports/{id}'),
  )
  db.prepare('INSERT INTO kernel_input_snapshots VALUES (?, ?, ?, ?, ?, ?, ?, ?)').run(
    ...(['k0', 'run', 0, s.oracle, s.opId, s.outcome] as const),
    ...([s.reasonCode ?? null, JSON.stringify(s)] as const),
  )
  return path
}

/** The certifying command over an app and its `_clean_twin` copy: a real process, or the same `main` in this one. */
async function certify(t: TestContext, copyConfirms: boolean, how: 'process' | 'here') {
  const root = scratch(t)
  writeStore(join(root, 'app-a', 'data'), true)
  writeStore(join(root, 'app-a_clean_twin', 'data'), copyConfirms)
  return certifyDir(t, root, how)
}

async function certifyDir(t: TestContext, root: string, how: 'process' | 'here') {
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

/** The report of one pair in one cohort; a confirmation in the copy fails the command. */
const pairReport = (cohort: string, copyConfirms: boolean) => ({
  status: copyConfirms ? 1 : 0,
  outcome: 'complete',
  gaps: [],
  cohorts: [{ cohort, cleanTwinSnapshotsEvaluated: 1, cleanTwinFPs: copyConfirms ? 1 : 0 }],
})

for (const topology of TOPOLOGIES)
  test(`check-kis-flips judges the folders a ${topology} gauntlet stores`, async t => {
    const root = scratch(t)
    const [app, copy] = (['vulnerable', 'clean_twin'] as const).map(variant =>
      cellDirOf(root, CASE, variant, topology),
    )
    writeStore(scanStoreDir(app!), true)
    for (const copyConfirms of [false, true]) {
      writeStore(scanStoreDir(copy!), copyConfirms)
      assert.deepEqual(await certifyDir(t, root, 'here'), pairReport(CASE, copyConfirms))
    }
    // The copy's own folder, and its output folder, as the runs directory.
    for (const dir of [copy!, dirname(scanStoreDir(copy!))])
      assert.deepEqual(await certifyDir(t, dir, 'here'), pairReport(CASE, true), dir)

    const db = join(scanStoreDir(copy!), 'kovo.sqlite')
    assert.equal((await extractRunTrajectoryDigest(db, { runsRoot: root })).pairRole, 'clean_twin')
    assert.deepEqual(
      mineContrastiveTrajectories([db]).sources.map(s => s.appSlug),
      [basename(copy!)],
    )
  })

test('check-kis-flips judges the folders a live recall clinic stores', async t => {
  const root = scratch(t)
  const dataDir = join(root, 'operator')
  const store = new Store(dataDir, { autoRecover: false })
  try {
    const endpoint = 'https://api.example/v1'
    const { providerId } = saveModelProvider(
      { name: 'p', endpoint, protocol: 'responses', key: 'sk-test-key-0001' },
      store,
    )
    const rates = { inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0 }
    await saveModelProfile(
      { providerId, name: 'm', model: 'vendor/model-a', contextWindow: 128_000, ...rates },
      store,
      { skipConnectionCheck: true },
    )
  } finally {
    store.close()
  }
  // The scan is a script that does nothing: the clinic itself makes each cell's folder and the store in it.
  const cli = join(root, 'kovo-cli.mjs')
  writeFileSync(cli, '')
  const runs = join(root, 'runs')
  const parsed = parseClinicArgs([
    ...['--mode', 'live', '--archetypes', 'planted_idor', '--kovo-cli', cli],
    ...['--data-dir', dataDir, '--out-dir', runs],
  ])
  assert.ok(parsed.kind === 'run')
  await runClinic(parsed.opts)
  const stores = [...runSqliteFiles(runs)]
  assert.equal(stores.length, 2)
  for (const copyConfirms of [false, true]) {
    for (const path of stores)
      writeStore(dirname(path), copyConfirms || !path.includes('clean_twin'))
    assert.deepEqual(await certifyDir(t, runs, 'here'), pairReport('planted_idor', copyConfirms))
  }
})

test('every spelling of the copy resolves to its app; other names stay apps', () => {
  for (const copy of COPIES) {
    assert.deepEqual([copy, isCleanTwin(copy), baseApp(copy)], [copy, true, 'app-a'])
    assert.equal(classifyPairMember({ target: copy }), 'clean_twin')
  }
  const others = [
    ...['app-a', 'app-a-cleaner', 'appclean', 'clean-app', 'twin_app'],
    ...['app-a-burn_sized', 'app-a-multi_worker', 'app-a-clean_twin-solo', 'app-a-twin-burn_sized'],
    ...['app-a-clean_twin-burn-sized', 'app-a-vulnerable-other', 'app-a-invulnerable'],
  ]
  for (const app of others) {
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
