/**
 * The merge train never writes the fast-test timing seed per branch or per batch (operator decision SPEEDUP-TRACKS a):
 * its measured refresh (scripts/lib/fast-test-timings-refresh.mts) is its one writer, so a test-adding branch no longer
 * makes otherwise disjoint batches overlap on `scripts/fast-test-timings.json`.
 *   - the registry row is never base-reset, yet a seed conflict stays waivable (the train's per-key union resolves it);
 *   - the real composed-tip normalization CLI leaves a test-adding / test-deleting branch tip as it is (no seed write);
 *   - a test the seed lacks is still scheduled (at the unseeded runtime estimate).
 * Hermetic temp git repo; the real merge-train-generated-reset.mts CLI in a child process.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import { TIMINGS_SEED_REL } from '../scripts/lib/fast-test-timings-refresh.mts'
import { splitTrainOwned } from '../scripts/lib/merge-train-owned-paths.mts'
import { GENERATED_JSON_REGISTRY } from '../scripts/lib/merge-train-regen-registry.mts'

const ROOT = resolve(import.meta.dirname, '..')
const CLI = join(ROOT, 'scripts', 'lib', 'merge-train-generated-reset.mts')
const batches = (await import(
  pathToFileURL(join(ROOT, 'scripts', 'lib', 'fast-test-batches.mjs')).href
)) as {
  seedExpectedMs(seed: Map<string, number>): (file: string) => number
  packShards(input: {
    files: string[]
    shardTotal: number
    expectedMs: (f: string) => number
  }): { files: string[]; expectedMs: number }[]
}
const seed = (files: Record<string, number>) =>
  `${JSON.stringify({ version: 1, files }, null, 1)}\n`

test('the timing seed row is never base-reset per batch, yet its conflict stays train-waived', () => {
  const row = GENERATED_JSON_REGISTRY.find(r => r.path === TIMINGS_SEED_REL)
  assert.ok(row, 'the seed keeps its conflict-resolution row')
  assert.deepEqual(row.resolution, { kind: 'timings-union', baseReset: 'none' })
  assert.deepEqual(splitTrainOwned([TIMINGS_SEED_REL, 'src/a.ts']), {
    owned: [TIMINGS_SEED_REL],
    others: ['src/a.ts'],
  })
})

function repoWithBranch(t: TestContext, branchFiles: Record<string, string | null>) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-mttc-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'repo')
  mkdirSync(repo)
  const env: Record<string, string | undefined> = {
    ...process.env,
    GIT_AUTHOR_NAME: 't',
    GIT_AUTHOR_EMAIL: 't@t.local',
    GIT_COMMITTER_NAME: 't',
    GIT_COMMITTER_EMAIL: 't@t.local',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    KOVO_POOL_OFF: '1',
    KOVO_TMPDIR: join(dir, 'kovo-tmp'),
    KOVO_STATE_DIR: join(dir, 'state'),
    KOVO_GATE_STATE_DIR: join(dir, 'gate'),
  }
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (files: Record<string, string | null>, msg: string) => {
    for (const [f, body] of Object.entries(files)) {
      const at = join(repo, f)
      if (body === null) rmSync(at)
      else {
        mkdirSync(dirname(at), { recursive: true })
        writeFileSync(at, body)
      }
    }
    git('add', '-A')
    git('commit', '-q', '-m', msg)
    return git('rev-parse', 'HEAD')
  }
  git('init', '-q', '-b', 'main')
  const base = commit(
    {
      [TIMINGS_SEED_REL]: seed({ 'tests/a.test.ts': 300, 'tests/b.test.ts': 900 }),
      'tests/a.test.ts': 'a\n',
      'tests/b.test.ts': 'b\n',
    },
    'base',
  )
  git('checkout', '-q', '-b', 'agents/x')
  const tip = commit(branchFiles, 'branch')
  const r = spawnSync(
    process.execPath,
    [CLI, '--repo', repo, '--base', base, '--tip', tip, '--branch', 'agents/x'],
    { cwd: repo, encoding: 'utf8', env },
  )
  return { r, tip, show: (rev: string) => git('show', `${rev}:${TIMINGS_SEED_REL}`), base }
}

test('a branch that adds a test: the composed-tip normalization writes no timing seed (tip unchanged)', t => {
  const { r, tip } = repoWithBranch(t, { 'tests/new.test.ts': 'n\n' })
  assert.equal(r.status, 0, r.stderr)
  assert.equal(r.stdout.trim(), tip, 'no regen commit on top of the branch')
  assert.doesNotMatch(r.stderr, /GENERATED_RESET/)
})

test('a branch that deletes a test: the stale seed entry is left for the measured refresh', t => {
  const { r, tip, show, base } = repoWithBranch(t, { 'tests/b.test.ts': null })
  assert.equal(r.status, 0, r.stderr)
  assert.equal(r.stdout.trim(), tip)
  assert.equal(show(tip), show(base))
})

test('a new test without a seed timing is still scheduled at the unseeded estimate', () => {
  const known = new Map([
    ['tests/a.test.ts', 300],
    ['tests/b.test.ts', 900],
    ['tests/gone.test.ts', 500],
  ])
  const expectedMs = batches.seedExpectedMs(known)
  assert.equal(expectedMs('tests/new.test.ts'), 500, 'lower median of the seed')
  const files = ['tests/a.test.ts', 'tests/b.test.ts', 'tests/new.test.ts']
  const shards = batches.packShards({ files, shardTotal: 2, expectedMs })
  assert.deepEqual(shards.flatMap(s => s.files).sort(), files)
})
