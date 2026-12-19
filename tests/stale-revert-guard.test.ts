/**
 * scripts/lib/stale-revert-guard.mts — superseded-content revert guard (incident 2026-12-13, 3ea7c44462). Hermetic:
 * a temp git repo whose `main` advances only through `--no-ff` landings (the merge train's first-parent shape).
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { findStaleReverts, formatStaleRevert } from '../scripts/lib/stale-revert-guard.mts'
import { runPreEnqueueCheck } from '../scripts/lib/pre-enqueue-check.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'srg-test',
  GIT_AUTHOR_EMAIL: 'srg@test.local',
  GIT_COMMITTER_NAME: 'srg-test',
  GIT_COMMITTER_EMAIL: 'srg@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}

function setup(t: TestContext) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-srg-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (files: Record<string, string | null>, msg: string) => {
    for (const [f, c] of Object.entries(files)) {
      if (c === null) git('rm', '-q', f)
      else {
        mkdirSync(dirname(join(repo, f)), { recursive: true })
        writeFileSync(join(repo, f), c)
      }
    }
    git('add', '-A')
    git('commit', '-q', '-m', msg)
    return git('rev-parse', 'HEAD')
  }
  /** A merge-train landing: a topic commit merged `--no-ff` onto main. Returns [landing, topic commit]. */
  const land = (name: string, files: Record<string, string | null>) => {
    git('switch', '-q', '-c', `agents/${name}`, 'main')
    const topic = commit(files, `work on ${name}`)
    git('switch', '-q', 'main')
    git('merge', '-q', '--no-ff', '-m', `Merge agents/${name} (merge batch)`, `agents/${name}`)
    return [git('rev-parse', 'main'), topic] as const
  }
  /** A worker branch cut from the current main. */
  const branch = (name: string, files: Record<string, string | null>, msg = `fix ${name}`) => {
    git('switch', '-q', '-c', name, 'main')
    const sha = commit(files, msg)
    git('switch', '-q', 'main')
    return sha
  }
  git('init', '-q', '-b', 'main')
  commit({ 'README.md': 'base\n', 'lib/lane.mts': 'v1\n', 'tests/budget.test.ts': 'b1\n' }, 'base')
  const check = (tip: string) => {
    const v = findStaleReverts({ repo, target: 'main', tip })
    assert.equal(v.kind, 'conclusive', JSON.stringify(v))
    return v.kind === 'conclusive' ? v.value : []
  }
  return { repo, git, commit, land, branch, check }
}

test('(a) restoring a file to a superseded blob is STALE_REVERT naming the landing', t => {
  const env = setup(t)
  const [landing] = env.land('lane-v2', { 'lib/lane.mts': 'v2\n' })
  const tip = env.branch('p0', { 'lib/lane.mts': 'v1\n', 'src/task.ts': 'fix\n' })
  const found = env.check(tip)
  assert.deepEqual(found, [
    {
      path: 'lib/lane.mts',
      reintroduces: env.git('rev-parse', `${landing}^1`),
      supersededBy: landing,
    },
  ])
  assert.match(
    formatStaleRevert(found[0]!),
    /^STALE_REVERT lib\/lane\.mts \(reintroduces [0-9a-f]{12} content, superseded by/,
  )
})

test('(b) deleting a file a recent landing added is STALE_REVERT', t => {
  const env = setup(t)
  const [landing] = env.land('add-test', { 'tests/new-guard.test.ts': 'pin\n' })
  const tip = env.branch('p0', { 'tests/new-guard.test.ts': null, 'src/task.ts': 'fix\n' })
  assert.deepEqual(
    env.check(tip).map(r => [r.path, r.supersededBy]),
    [['tests/new-guard.test.ts', landing]],
  )
})

test('(b2) orphan root: deleting a root-commit file is clean; a later landing\'s file still flags until Revert-of', t => {
  const env = setup(t)
  assert.equal(env.git('log', '-1', '--format=%P', 'main'), '', 'base is a 0-parent orphan root')
  const [landing] = env.land('add-test', { 'tests/new-guard.test.ts': 'pin\n' })
  const rootOnly = env.branch('del-root', { 'README.md': null, 'tests/budget.test.ts': null })
  assert.deepEqual(env.check(rootOnly), [])
  const stale = env.branch('del-both', { 'README.md': null, 'tests/new-guard.test.ts': null })
  assert.deepEqual(
    env.check(stale).map(r => [r.path, r.supersededBy]),
    [['tests/new-guard.test.ts', landing]],
  )
  env.git('switch', '-q', 'del-both')
  env.git('commit', '-q', '--allow-empty', '-m', `undo\n\nRevert-of: ${landing}`)
  const tip = env.git('rev-parse', 'HEAD')
  env.git('switch', '-q', 'main')
  assert.deepEqual(env.check(tip), [])
})

test('(c) an explicit revert is allowed: git revert of the landed commit, or a Revert-of trailer', t => {
  const env = setup(t)
  const [landing, topic] = env.land('lane-v2', { 'lib/lane.mts': 'v2\n' })
  env.git('switch', '-q', '-c', 'undo', 'main')
  env.git('revert', '--no-edit', topic)
  assert.match(env.git('log', '-1', '--format=%B'), /This reverts commit/)
  assert.deepEqual(env.check(env.git('rev-parse', 'HEAD')), [])
  env.git('switch', '-q', 'main')
  const trailer = env.branch(
    'undo-trailer',
    { 'lib/lane.mts': 'v1\n' },
    `undo lane v2\n\nRevert-of: ${landing.slice(0, 10)}`,
  )
  assert.deepEqual(env.check(trailer), [])
  // A range (the merge train's red-revert of a whole landing) covers every first-parent landing inside it.
  const pre = env.git('rev-parse', `${landing}^1`)
  const range = env.branch(
    'undo-range',
    { 'lib/lane.mts': 'v1\n' },
    `undo\n\nRevert-of: ${pre}..${landing}`,
  )
  assert.deepEqual(env.check(range), [])
  // A Revert-of naming an unrelated commit exempts nothing.
  const [other] = env.land('other', { 'other.txt': 'o\n' })
  const wrong = env.branch('undo-wrong', { 'lib/lane.mts': 'v1\n' }, `undo\n\nRevert-of: ${other}`)
  assert.deepEqual(
    env.check(wrong).map(r => r.path),
    ['lib/lane.mts'],
  )
})

test('(d) a normal edit, a re-add of the same content and an old-base branch are clean', t => {
  const env = setup(t)
  const oldBase = env.git('rev-parse', 'main')
  env.land('lane-v2', { 'lib/lane.mts': 'v2\n' })
  assert.deepEqual(
    env.check(env.branch('edit', { 'lib/lane.mts': 'v3\n', 'src/new.ts': 'n\n' })),
    [],
  )
  // Branch cut before the landing, touching only its own file: the landing's path is not in its diff.
  env.git('switch', '-q', '-c', 'old', oldBase)
  const old = env.commit({ 'src/other.ts': 'x\n' }, 'old-base work')
  env.git('switch', '-q', 'main')
  assert.deepEqual(env.check(old), [])
  // Branch cut before the landing making the SAME edit (target already holds its blob).
  env.git('switch', '-q', '-c', 'same', oldBase)
  const same = env.commit({ 'lib/lane.mts': 'v2\n' }, 'same edit')
  env.git('switch', '-q', 'main')
  assert.deepEqual(env.check(same), [])
})

test('(e) incident replay: a fresh-parent commit rewriting L1 / L2 files back is blocked, later landings untouched', t => {
  const env = setup(t)
  const pre = { lane: 'v1\n', budget: 'b1\n' }
  const [l1] = env.land('fix-critical-lane-never-reject', {
    'lib/lane.mts': 'never-reject\n',
    'tests/lane-never-reject.test.ts': 'pin\n',
  })
  const [l2] = env.land('fix-flaky-cpu-budget', { 'tests/budget.test.ts': 'b2\n' })
  env.land('later', { 'src/later.ts': 'kept\n' })
  // The P0 worker's files were a pre-L1 snapshot; its commit sits on the fresh main (L1, L2, later all ancestors).
  const tip = env.branch('agents/fix-p0-pmr', {
    'src/kernel/tenancy.ts': 'p0 fix\n',
    'lib/lane.mts': pre.lane,
    'tests/lane-never-reject.test.ts': null,
    'tests/budget.test.ts': pre.budget,
  })
  const found = env.check(tip)
  assert.deepEqual(
    found.map(r => [r.path, r.supersededBy]),
    [
      ['lib/lane.mts', l1],
      ['tests/budget.test.ts', l2],
      ['tests/lane-never-reject.test.ts', l1],
    ],
  )
  // The pre-enqueue check fails closed on the same branch, before any tsc / static work.
  const r = runPreEnqueueCheck({ repoRoot: env.repo, branch: 'agents/fix-p0-pmr', skip: false })
  assert.equal(r.ok, false)
  assert.equal(!r.ok && r.reason, 'stale-revert')
  assert.deepEqual(
    !r.ok && r.failedFiles,
    found.map(f => f.path),
  )
  assert.match(!r.ok ? r.firstError : '', /^STALE_REVERT lib\/lane\.mts/)
})

test('merge-batch (real process) blames a stale-revert branch before any gate and never lands it', t => {
  const env = setup(t)
  env.land('lane-v2', { 'lib/lane.mts': 'v2\n' })
  env.branch('agents/p0', { 'lib/lane.mts': 'v1\n' })
  const before = env.git('rev-parse', 'main')
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-srg-state-'))
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  const r = spawnSync(
    process.execPath,
    [
      join(REPO_ROOT, 'scripts', 'merge-batch.mjs'),
      'agents/p0',
      '--remote-gate',
      'off',
      '--no-opus-review',
      '--json',
    ],
    {
      cwd: env.repo,
      encoding: 'utf8',
      env: { ...GIT_ENV, KOVO_GATE_STATE_DIR: stateDir },
      timeout: 30_000,
    },
  )
  assert.equal(r.status, 1, r.stderr)
  const row = JSON.parse(r.stdout).results[0]
  assert.equal(row.status, 'GATE_FAILED')
  assert.match(row.note, /^STALE_REVERT lib\/lane\.mts \(reintroduces/)
  assert.equal(env.git('rev-parse', 'main'), before)
  assert.match(r.stderr, /agents\/p0 [0-9a-f]{8} blocked: STALE_REVERT/)
})
