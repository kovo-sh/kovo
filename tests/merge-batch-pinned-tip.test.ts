/**
 * Deterministic merge-train tips (scripts/merge-batch.mjs buildTip + merge-batch-landing.mts tipDateEnv): every commit
 * a tip build composes carries the newest committer date of its inputs, so identical base + branch SHAs build the
 * identical tip SHA whatever the wall clock: a speculative verdict's tip equals the tip the landing pass rebuilds.
 * Hermetic: a temp git repo; no network.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'

const { buildTip } = await import(new URL('../scripts/merge-batch.mjs', import.meta.url).href)

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'pinned-tip',
  GIT_AUTHOR_EMAIL: 'pinned@test.local',
  GIT_COMMITTER_NAME: 'pinned-tip',
  GIT_COMMITTER_EMAIL: 'pinned@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}

function repoWithDivergedBranches(t: TestContext) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-pinned-tip-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  const git = (args: string[], env: NodeJS.ProcessEnv = GIT_ENV) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commitAt = (file: string, at: number) => {
    writeFileSync(join(repo, file), `${file}\n`)
    git(['add', '-A'])
    const date = `@${at} +0000`
    git(['commit', '-q', '-m', file], {
      ...GIT_ENV,
      GIT_AUTHOR_DATE: date,
      GIT_COMMITTER_DATE: date,
    })
    return git(['rev-parse', 'HEAD'])
  }
  git(['init', '-q', '-b', 'main'])
  const base = commitAt('base.txt', 1_700_000_000)
  git(['checkout', '-q', '-b', 'agents/a', base])
  const a = commitAt('a.txt', 1_700_000_500)
  git(['checkout', '-q', '-b', 'agents/b', base])
  const b = commitAt('b.txt', 1_700_000_900)
  git(['checkout', '-q', 'main'])
  return {
    repo,
    git,
    base,
    branches: [
      { name: 'agents/a', sha: a },
      { name: 'agents/b', sha: b },
    ],
  }
}

/** Run `fn` with the wall clock the git commit writes would otherwise read pinned to `at` (two builds, two "times"). */
function atWallClock<T>(at: number, fn: () => T): T {
  const keys = ['GIT_AUTHOR_DATE', 'GIT_COMMITTER_DATE'] as const
  const saved = keys.map(k => process.env[k])
  for (const k of keys) process.env[k] = `@${at} +0000`
  try {
    return fn()
  } finally {
    keys.forEach((k, i) =>
      saved[i] === undefined ? delete process.env[k] : (process.env[k] = saved[i]),
    )
  }
}

test('two builds of the same base + branches at different times give the same tip SHA', t => {
  const { repo, git, base, branches } = repoWithDivergedBranches(t)
  const first = atWallClock(1_800_000_000, () => buildTip(repo, base, branches))
  const second = atWallClock(1_800_009_999, () => buildTip(repo, base, branches))
  assert.deepEqual(
    first.included.map((b: { name: string }) => b.name),
    ['agents/a', 'agents/b'],
  )
  assert.equal(
    git(['rev-list', '--merges', '--count', `${base}..${first.tip}`]),
    '1',
    'a composed merge commit',
  )
  assert.equal(second.tip, first.tip)
  // The pinned date is the newest input's committer date (agents/b), never either wall clock.
  assert.equal(git(['show', '-s', '--format=%at %ct', first.tip]), '1700000900 1700000900')
})

test('a different input (member order) still builds a different tip, never a stale verdict match', t => {
  const { repo, base, branches } = repoWithDivergedBranches(t)
  const ab = buildTip(repo, base, branches)
  const ba = buildTip(repo, base, [...branches].reverse())
  assert.notEqual(ba.tip, ab.tip)
})
