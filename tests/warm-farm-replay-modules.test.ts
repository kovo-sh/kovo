/**
 * warm-farm-cassette-replay's modules, imported directly: argv and paths (`scripts/lib/warm-farm-replay-args.mts`),
 * the pack promoter (`scripts/lib/warm-farm-replay-promote.mts`) and the scoring
 * (`scripts/lib/warm-farm-replay-score.mts`), plus the real CLI process for `promote` and its exit codes. The replay
 * lane runs in tests/warm-farm-cassette-replay-stale-db.test.ts.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import {
  isCleanTwinTarget,
  parseCli,
  redactPath,
  REPO_ROOT,
  UsageError,
} from '../scripts/lib/warm-farm-replay-args.mts'
import {
  discoverCassettes,
  MANIFEST_NAME,
  PACK_SCHEMA,
} from '../scripts/lib/warm-farm-replay-promote.mts'
import {
  deathMapMetrics,
  renderDeltaMarkdown,
  scoreDelta,
} from '../scripts/lib/warm-farm-replay-score.mts'

const ROOT = resolve(import.meta.dirname, '..')
const CASSETTE = `${JSON.stringify({
  manifest: { format: 'kovo-v9-cassette-v1' },
  turns: [],
})}\n`

function withDir(run: (dir: string) => void | Promise<void>) {
  return async () => {
    const dir = mkdtempSync(join(tmpdir(), 'wfcr-modules-'))
    try {
      await run(dir)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  }
}

const cli = (...args: string[]) =>
  spawnSync(process.execPath, ['scripts/warm-farm-cassette-replay.mjs', ...args], {
    cwd: ROOT,
    encoding: 'utf8',
  })

test('argv: promote and replay parse to absolute paths; bad input is a usage error', () => {
  assert.equal(REPO_ROOT, ROOT)
  assert.deepEqual(
    parseCli(['promote', '--runs-dir', '~/r', '--pack-dir', '/p', '--targets', 'a, b,a']),
    {
      command: 'promote',
      runsDir: join(homedir(), 'r'),
      packDir: '/p',
      targets: ['a', 'b'],
      force: false,
      dryRun: false,
    },
  )
  const base = ['replay', '--pack-dir', '/p', '--farm-dir', '/f']
  assert.deepEqual(parseCli([...base, '--no-reset', '--kovo-repo', '/k', '--dry-run']), {
    command: 'replay',
    packDir: '/p',
    farmDir: '/f',
    foundryDir: null,
    kovoRepo: '/k',
    outDir: null,
    out: null,
    targets: null,
    concurrency: 4,
    reset: false,
    dryRun: true,
  })
  assert.equal(
    (parseCli([...base, '--concurrency', '16']) as { concurrency: number }).concurrency,
    16,
  )
  for (const bad of [
    [],
    ['promote', '--pack-dir', '/p'],
    ['promote', '--runs-dir', '/r', '--pack-dir', '/p', '--out', '/o'],
    [...base, '--force'],
    [...base, '--concurrency', '17'],
    [...base, '--concurrency', '0'],
    [...base, '--targets', '../x'],
    [...base, '--targets', ','],
  ])
    assert.throws(() => parseCli(bad), UsageError, bad.join(' '))
})

test('paths and twins: home is redacted, twin polarity comes from the suffix or the pack entry', () => {
  assert.equal(redactPath('/h/u/x', '/h/u'), '~/x')
  assert.equal(redactPath('/h/u', '/h/u'), '~')
  assert.equal(redactPath('/h/user2', '/h/u'), '/h/user2')
  assert.equal(isCleanTwinTarget('app-a-twin'), true)
  assert.equal(isCleanTwinTarget('app-a', { variant: 'clean' }), true)
  assert.equal(isCleanTwinTarget('app-a', { kind: 'vuln' }), false)
})

test(
  'discovery: cassettes/ wins, other files are counted, a secret fails closed',
  withDir(dir => {
    mkdirSync(join(dir, 'cassettes', 'sub'), { recursive: true })
    writeFileSync(join(dir, 'outside.jsonl'), CASSETTE)
    writeFileSync(join(dir, 'cassettes', 'sub', 'a b.jsonl'), CASSETTE)
    writeFileSync(join(dir, 'cassettes', 'log.txt'), 'x')
    writeFileSync(join(dir, 'cassettes', 'other.jsonl'), 'not json\n')
    const { found, skipped } = discoverCassettes(dir)
    assert.deepEqual(
      found.map(f => [f.name, f.bytes, f.turns]),
      [['cassettes__sub__a-b.jsonl', CASSETTE.length, 0]],
    )
    assert.deepEqual(skipped, { nonCassetteJsonl: 1, otherFiles: 1 })
    const leak = JSON.stringify({
      manifest: { format: 'kovo-v9-cassette-v1', note: 'ab12'.repeat(12) },
      turns: [],
    })
    writeFileSync(join(dir, 'cassettes', 'leak.jsonl'), leak)
    assert.throws(() => discoverCassettes(dir), /cassette_secret_leak/)
  }),
)

test(
  'CLI: promote writes the pack, refuses to replace it without --force, and maps errors to exit codes',
  withDir(dir => {
    const [runs, pack] = [join(dir, 'runs'), join(dir, 'pack')]
    for (const app of ['app-a', 'app-a-twin']) {
      mkdirSync(join(runs, app, 'cassettes'), { recursive: true })
      writeFileSync(join(runs, app, 'cassettes', 'app-a.jsonl'), CASSETTE)
    }
    const args = ['promote', '--runs-dir', runs, '--pack-dir', pack]
    const dry = cli(...args, '--dry-run')
    assert.equal(dry.status, 0, dry.stderr)
    assert.equal(JSON.parse(dry.stdout).copies.length, 2)
    assert.equal(existsSync(pack), false, 'a dry run writes nothing')
    const done = cli(...args)
    assert.equal(done.status, 0, done.stderr)
    assert.match(done.stdout, /promoted 2 cassette\(s\) for 2 target\(s\)/)
    const manifest = JSON.parse(readFileSync(join(pack, MANIFEST_NAME), 'utf8'))
    assert.equal(manifest.schema, PACK_SCHEMA)
    assert.equal(manifest.targets['app-a'].kind, 'vuln')
    assert.equal(manifest.targets['app-a-twin'].kind, 'clean_twin')
    assert.equal(readFileSync(join(pack, 'app-a', 'cassettes__app-a.jsonl'), 'utf8'), CASSETTE)
    const again = cli(...args)
    assert.equal(again.status, 2)
    assert.match(again.stderr, /pack_dir_not_empty[^]*usage:/)
    assert.equal(cli(...args, '--force').status, 0)
    const noFarm = cli(
      'replay',
      '--pack-dir',
      pack,
      '--farm-dir',
      dir,
      '--foundry-dir',
      dir,
      '--out-dir',
      join(dir, 'o'),
    )
    assert.equal(noFarm.status, 3)
    assert.match(noFarm.stderr, /warm_farm_script_missing/)
  }),
)

test('scoring: every status, fail-closed unknowns, and inverted twin polarity', () => {
  const m = (confirmed: number | null) => ({ confirmed, rejectedTop: 0 })
  const cases: [string, number | null | undefined, number | null | undefined, string][] = [
    ['drop', 2, 1, 'regression'],
    ['flat', 1, 1, 'flat'],
    ['gone', 1, undefined, 'replay_missing'],
    ['lift', 1, 3, 'lift'],
    ['new', undefined, 1, 'no_baseline'],
    ['t1-twin', 0, 1, 'twin_fp'],
    ['t2-twin', 0, null, 'twin_fp_unknown'],
    ['t3-twin', 1, 0, 'fp_cleared'],
    ['unknown', 1, null, 'confirmed_unknown'],
    ['zfail', 1, undefined, 'scan_failed'],
  ]
  const metrics = (v: number | null | undefined) => (v === undefined ? null : m(v))
  const score = scoreDelta(
    { targets: Object.fromEntries(cases.map(([t, b]) => [t, { baseline: metrics(b) }])) },
    Object.fromEntries(cases.map(([t, , a]) => [t, metrics(a)])),
    { zfail: 'scan_exit_1' },
    { zfail: 'boom' },
  )
  assert.deepEqual(
    score.targets.map(r => [r.target, r.status]),
    cases.map(([t, , , status]) => [t, status]),
  )
  assert.equal(score.exitCode, 1)
  assert.equal(score.failures.length, 6)
  assert.equal(score.totals.confirmedLift, 1)
  assert.equal(score.totals.confirmedAfter, null)
  assert.equal(score.totals.cleanTwinFp, 1)
  assert.equal(score.totals.cleanTwinFpCleared, 1)
  assert.match(renderDeltaMarkdown(score), /- zfail: scan_exit_1 — stderr: boom$/)
})

test(
  'scoring: rejection deltas render, a pass exits 0, and a run dir without a DB has no metrics',
  withDir(async dir => {
    const at = (count: number) => ({
      confirmed: 1,
      rejectedTop: count,
      rejections: [{ reasonCode: 'code_a', count }],
    })
    const score = scoreDelta({ targets: { 'app-a': { baseline: at(5) } } }, { 'app-a': at(2) })
    assert.equal(score.exitCode, 0)
    assert.deepEqual(score.targets[0]?.rejectionDeltas, [
      { reasonCode: 'code_a', before: 5, after: 2, delta: -3 },
    ])
    assert.match(renderDeltaMarkdown(score), /\| 5→2 \| -3 \| code_a:-3 \| flat \|/)
    assert.equal(await deathMapMetrics(dir), null)
  }),
)
