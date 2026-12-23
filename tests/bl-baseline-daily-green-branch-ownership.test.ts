/**
 * Real-process E2E for scripts/bl-baseline-daily-green.mts branch cleanup ownership: the `finally` deletes the
 * greening branch only when THIS run's `git switch -c` created it, and only via a CAS `update-ref -d` at the tip this
 * run wrote. Loopback boundary: a local `origin` repo whose fake `scripts/check-bl-heuristic-ratchet.mts` shrinks the
 * baseline and injects the race (a sibling run creating the branch, or another writer moving it).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { afterEach, beforeEach, test } from 'node:test'

const SCRIPT = resolve(import.meta.dirname, '..', 'scripts', 'bl-baseline-daily-green.mts')
const BRANCH = 'agents/bl-baseline-daily-green-20261223'

const baseline = (hits: number): string =>
  `${JSON.stringify({
    schema: 'kovo.bl-heuristic-baseline/v1',
    root: 'src',
    total: { regexHits: hits, wordlistSets: 0 },
    subdirs: { a: { regexHits: hits, wordlistSets: 0 } },
    files: { regexHits: { 'a/x.ts': hits }, wordlistSets: {} },
  })}\n`

/** Fake ratchet: `--write-baseline` shrinks (and may squat the branch); the verify pass may move it, then fails. */
const FAKE_RATCHET = `import { spawnSync } from 'node:child_process'
import { writeFileSync } from 'node:fs'
const g = (...a) => spawnSync('git', a, { encoding: 'utf8' }).stdout.trim()
const mode = process.env.FAKE_RATCHET_MODE
const branch = process.env.FAKE_RATCHET_BRANCH
if (process.argv.includes('--write-baseline')) {
  writeFileSync('scripts/bl-heuristic-baseline.json', ${JSON.stringify(baseline(2))})
  if (mode === 'squat') g('branch', branch, 'HEAD')
} else {
  if (mode === 'move') {
    const other = g('commit-tree', 'HEAD^{tree}', '-p', 'HEAD', '-m', 'sibling writer')
    g('update-ref', 'refs/heads/' + branch, other)
  }
  process.exit(1)
}
`

let dir: string
let repo: string
let env: NodeJS.ProcessEnv

const git = (cwd: string, ...args: string[]): string => {
  const r = spawnSync('git', args, { cwd, env, encoding: 'utf8' })
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  return r.stdout.trim()
}
const tipOf = (ref: string): string | null => {
  const r = spawnSync('git', ['rev-parse', '--verify', '--quiet', ref], {
    cwd: repo,
    env,
    encoding: 'utf8',
  })
  return r.status === 0 ? r.stdout.trim() : null
}
const runGreen = (mode: string) =>
  spawnSync(
    process.execPath,
    [SCRIPT, '--repo-dir', repo, '--state-dir', join(dir, 'state'), '--branch', BRANCH, '--json'],
    {
      cwd: repo,
      encoding: 'utf8',
      env: { ...env, FAKE_RATCHET_MODE: mode, FAKE_RATCHET_BRANCH: BRANCH },
    },
  )

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'bl-green-own-'))
  const home = join(dir, 'home')
  mkdirSync(home)
  env = {
    PATH: process.env.PATH ?? '',
    HOME: home,
    KOVO_STATE_DIR: join(dir, 'state'),
    KOVO_POOL_OFF: '1',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_AUTHOR_NAME: 't',
    GIT_AUTHOR_EMAIL: 't@example.invalid',
    GIT_COMMITTER_NAME: 't',
    GIT_COMMITTER_EMAIL: 't@example.invalid',
  }
  const origin = join(dir, 'origin')
  mkdirSync(join(origin, 'scripts'), { recursive: true })
  git(origin, 'init', '--quiet', '-b', 'main')
  writeFileSync(join(origin, 'scripts', 'bl-heuristic-baseline.json'), baseline(3))
  writeFileSync(join(origin, 'scripts', 'check-bl-heuristic-ratchet.mts'), FAKE_RATCHET)
  git(origin, 'add', '-A')
  git(origin, 'commit', '--quiet', '-m', 'init')
  repo = join(dir, 'repo')
  git(dir, 'clone', '--quiet', origin, repo)
})
afterEach(() => rmSync(dir, { recursive: true, force: true }))

test('a branch a sibling run created before our switch -c is never deleted', () => {
  const r = runGreen('squat')
  assert.equal(r.status, 2, r.stderr)
  assert.match(r.stderr, /switch/)
  assert.equal(tipOf(`refs/heads/${BRANCH}`), tipOf('origin/main'), 'the sibling branch survives')
})

test('our own un-ticketed branch is CAS-deleted at the tip we wrote', () => {
  const r = runGreen('fail')
  assert.equal(r.status, 2, r.stderr)
  assert.equal(tipOf(`refs/heads/${BRANCH}`), null)
})

test('a branch another writer moved after our commit is kept (CAS miss)', () => {
  const r = runGreen('move')
  assert.equal(r.status, 2, r.stderr)
  const tip = tipOf(`refs/heads/${BRANCH}`)
  assert.ok(tip, 'the moved branch survives')
  assert.equal(git(repo, 'log', '-1', '--format=%s', tip), 'sibling writer')
  assert.match(
    r.stderr,
    /kept agents\/bl-baseline-daily-green-20261223: moved from [0-9a-f]+ to [0-9a-f]+/,
  )
})
