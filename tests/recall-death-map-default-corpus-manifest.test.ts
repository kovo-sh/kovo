/**
 * recall-death-map without `--corpus-manifest` must still apply the held-out cohort firewall: like
 * `next-council-gate.mjs`, it should fall back to `DEFAULT_MANIFEST` (`$KOVO_STATE_DIR/oss-corpus-manifest.json`),
 * the contract documented in `scripts/lib/oss-corpus-manifest.mjs`. The mandatory pre-council command in
 * `council-plan/reference.md` omits the flag, so a held-out target in the runs dir must not leak triggers,
 * rejection detail, or RANKED_BOTTLENECK candidacy into the brief. Clean-twin positive: a `train` label still
 * fires FUNNEL_CLIFF and ranks. Real `recall-death-map.mjs` process over real temp SQLite DBs.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { fileURLToPath } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'recall-death-map.mjs')
const TMP_BASE = process.env.KOVO_TMP_DIR || join(homedir(), '.cache/kovo/tmp')
mkdirSync(TMP_BASE, { recursive: true })
const ROOT = mkdtempSync(join(TMP_BASE, 'rdm-default-manifest-'))
after(() => rmSync(ROOT, { recursive: true, force: true }))

const RUNS = join(ROOT, 'runs')
const STATE_DIR = join(ROOT, 'state')
mkdirSync(STATE_DIR, { recursive: true })

/** A zero-confirmed DB with a 12-deep verify rejection wall: a FUNNEL_CLIFF whenever it is not firewalled. */
function makeCliffDb(label: string): void {
  const dir = join(RUNS, label)
  mkdirSync(dir, { recursive: true })
  const db = new DatabaseSync(join(dir, 'kovo.sqlite'))
  db.exec(`
    CREATE TABLE findings (id TEXT, status TEXT);
    CREATE TABLE events (kind TEXT, message TEXT, detail TEXT);
  `)
  const ev = db.prepare('INSERT INTO events VALUES (?, ?, ?)')
  for (let i = 0; i < 12; i++)
    ev.run(
      'v9.option7.verify_result',
      'msg',
      JSON.stringify({ confirmed: false, errorCode: 'status_mismatch' }),
    )
  db.close()
}

const at = new Date(0).toISOString()
// The canonical manifest lives at DEFAULT_MANIFEST under the (hermetic) KOVO_STATE_DIR.
writeFileSync(
  join(STATE_DIR, 'oss-corpus-manifest.json'),
  JSON.stringify({
    schema: 'kovo.oss-corpus-manifest/v1',
    heldOutPct: 20,
    repos: {
      'acme/sealed': { cohort: 'held_out_sealed', assignedAt: at, wasHeldOut: true },
      'acme/trainee': { cohort: 'train', assignedAt: at },
    },
  }),
)
for (const label of ['sealed', 'trainee']) makeCliffDb(label)
const UB = join(ROOT, 'ub.json')
writeFileSync(
  UB,
  JSON.stringify({
    cases: ['sealed', 'trainee'].map(app => ({ app, expectedConfirmed: true, confirmed: true })),
  }),
)

// Exactly the pre-council invocation from council-plan/reference.md: no --corpus-manifest.
const env = { ...process.env, KOVO_STATE_DIR: STATE_DIR }
const runWithEnv = (childEnv: NodeJS.ProcessEnv, ...extra: string[]) =>
  spawnSync(process.execPath, [SCRIPT, '--runs-dir', RUNS, '--ub-json', UB, ...extra], {
    encoding: 'utf8',
    env: childEnv,
  })
const run = (...extra: string[]) => runWithEnv(env, ...extra)

describe('recall-death-map defaults to the canonical corpus manifest', () => {
  const r = run('--json')
  const report = JSON.parse(r.stdout || '{}')
  const by = (t: string) => report.targets?.find((x: { target: string }) => x.target === t)

  it('firewalls a held-out target when --corpus-manifest is omitted', () => {
    assert.equal(r.status, 0, r.stderr)
    const sealed = report.targets?.find((x: { cohort: string }) => x.cohort === 'held_out_sealed')
    assert.ok(sealed, 'held-out score row exists')
    assert.equal(
      sealed.heldOut,
      true,
      'held_out_sealed label must default to heldOut via DEFAULT_MANIFEST',
    )
    assert.equal(sealed.firewalled, true)
    assert.deepEqual(
      [sealed.triggers, sealed.cliffReasons, sealed.top3Rejections, sealed.rejectionHistogram],
      [[], [], [], []],
    )
    assert.notEqual(report.rankedBottleneck?.target, sealed.target)
  })

  it('keeps the train label live (clean-twin positive)', () => {
    const trainee = by('trainee')
    assert.equal(trainee.cohort, 'train')
    assert.equal(trainee.heldOut, false)
    assert.deepEqual(trainee.triggers, ['FUNNEL_CLIFF', 'LOW_CONVERSION'])
    assert.equal(report.rankedBottleneck?.target, 'trainee')
  })

  it('never prints the held-out label in JSON or Markdown', () => {
    const md = run()
    assert.equal(md.status, 0, md.stderr)
    assert.match(md.stdout, /RANKED_BOTTLENECK #1: trainee/)
    assert.doesNotMatch(md.stdout, /\bsealed\b/)
    assert.doesNotMatch(r.stdout, /"target":"sealed"/)
  })
})

describe('recall-death-map requires a readable corpus manifest', () => {
  const privateId = 'acme/private-eval-fixture'
  const privateSalt = 'fixture-salt-must-stay-private'
  const invalidManifest = join(ROOT, 'invalid.json')
  writeFileSync(
    invalidManifest,
    JSON.stringify({
      schema: 'kovo.oss-corpus-manifest/v1',
      repos: { [privateId]: { cohort: 'invalid' } },
      salt: privateSalt,
    }),
  )

  for (const [scenario, childEnv, args] of [
    ['absent default', { ...env, KOVO_STATE_DIR: join(ROOT, 'absent') }, []],
    ['absent explicit path', env, ['--corpus-manifest', join(ROOT, 'absent.json')]],
    ['unreadable explicit path', env, ['--corpus-manifest', STATE_DIR]],
    ['invalid explicit manifest', env, ['--corpus-manifest', invalidManifest]],
  ] as const) {
    it(`prints a safe diagnostic and no report for an ${scenario}`, () => {
      const result = runWithEnv(childEnv, '--json', ...args)
      assert.equal(result.status, 2)
      assert.equal(result.stdout, '')
      assert.match(result.stderr, /cannot read a valid OSS corpus manifest/)
      assert.match(result.stderr, /--corpus-manifest/)
      assert.ok(!result.stderr.includes(privateId))
      assert.ok(!result.stderr.includes(privateSalt))
      assert.ok(!result.stderr.includes(ROOT))
    })
  }
})

describe('warm-farm deathMapMetrics honours the required corpus manifest', () => {
  const WARM_FARM = join(REPO_ROOT, 'scripts', 'warm-farm-cassette-replay.mjs')
  const PROMOTE_RUNS = join(ROOT, 'promote-runs')
  const cassette = JSON.stringify({ format: 'kovo-v9-cassette-v1', app: 'demo', mode: 'black-box' })
  mkdirSync(join(PROMOTE_RUNS, 'trainee', 'cassettes'), { recursive: true })
  writeFileSync(join(PROMOTE_RUNS, 'trainee', 'cassettes', 'trainee.jsonl'), cassette)
  copyFileSync(join(RUNS, 'trainee', 'kovo.sqlite'), join(PROMOTE_RUNS, 'trainee', 'kovo.sqlite'))
  const probe = `
    import { deathMapMetrics, main } from ${JSON.stringify(WARM_FARM)}
    const [runs, promoteRuns, packDir] = process.argv.slice(1)
    if (promoteRuns) {
      let stderr = ''
      const code = await main(['promote', '--runs-dir', promoteRuns, '--pack-dir', packDir], {
        stderr: s => { stderr += s },
      })
      process.stdout.write('\\n' + JSON.stringify({ code, stderr }))
    } else {
      const sealed = await deathMapMetrics(runs + '/sealed')
      const trainee = await deathMapMetrics(runs + '/trainee')
      process.stdout.write(JSON.stringify({ sealed, trainee }))
    }`
  const callWarmFarm = (childEnv: NodeJS.ProcessEnv, ...args: string[]) => {
    const { NODE_TEST_CONTEXT: _ctx, ...rest } = childEnv
    const r = spawnSync(process.execPath, ['--input-type=module', '-e', probe, RUNS, ...args], {
      encoding: 'utf8',
      env: rest,
    })
    assert.equal(r.status, 0, r.stderr)
    return JSON.parse(r.stdout.trim().split('\n').pop() ?? '{}')
  }

  it('reports firewalled rejection detail as unknown, never a silent 0', () => {
    const { sealed, trainee } = callWarmFarm(env)
    assert.deepEqual([sealed.heldOutTargets, sealed.rejectedTop, sealed.rejections], [1, null, []])
    assert.deepEqual([trainee.heldOutTargets, trainee.rejectedTop], [0, 12])
  })

  it('turns a missing default manifest into a usage exit instead of a crash', () => {
    const absent = { ...env, KOVO_STATE_DIR: join(ROOT, 'absent') }
    const { code, stderr } = callWarmFarm(absent, PROMOTE_RUNS, join(ROOT, 'pack'))
    assert.equal(code, 2)
    assert.ok(stderr.includes('cannot read a valid OSS corpus manifest'), stderr)
  })
})
