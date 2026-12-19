/**
 * scripts/lib/stale-revert-guard.mts — shrink-only baseline exemption. Removing a temporary ticketed entry from a
 * shrink-only baseline may restore its pre-ticket blob byte-for-byte; that is not a STALE_REVERT. Re-adding an entry
 * main removed still is, and non-baseline files stay strict.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { findStaleReverts } from '../scripts/lib/stale-revert-guard.mts'

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'srg-test',
  GIT_AUTHOR_EMAIL: 'srg@test.local',
  GIT_COMMITTER_NAME: 'srg-test',
  GIT_COMMITTER_EMAIL: 'srg@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
const BASELINE = 'scripts/unwired-baseline.json'
const entry = (key: string) => ({
  key,
  disposition: 'keep-unwired',
  ticket: `T-${key}`,
  reason: 'r',
})
const baseline = (...keys: string[]) =>
  `${JSON.stringify({ version: 1, keepUnwired: keys.map(entry) }, null, 2)}\n`

function setup(t: TestContext) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-srg-shrink-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (files: Record<string, string>, msg: string) => {
    for (const [f, c] of Object.entries(files)) {
      mkdirSync(dirname(join(repo, f)), { recursive: true })
      writeFileSync(join(repo, f), c)
    }
    git('add', '-A')
    git('commit', '-q', '-m', msg)
    return git('rev-parse', 'HEAD')
  }
  const land = (name: string, files: Record<string, string>) => {
    git('switch', '-q', '-c', `agents/${name}`, 'main')
    commit(files, `work on ${name}`)
    git('switch', '-q', 'main')
    git('merge', '-q', '--no-ff', '-m', `Merge agents/${name} (merge batch)`, `agents/${name}`)
  }
  const branch = (name: string, files: Record<string, string>) => {
    git('switch', '-q', '-c', name, 'main')
    const sha = commit(files, `fix ${name}`)
    git('switch', '-q', 'main')
    return sha
  }
  git('init', '-q', '-b', 'main')
  commit({ [BASELINE]: baseline('a', 'b'), 'src/x.ts': 'v1\n' }, 'root')
  return { repo, land, branch }
}

const check = (repo: string, tip: string) => {
  const v = findStaleReverts({ repo, target: 'main', tip })
  assert.equal(v.kind, 'conclusive')
  return v.kind === 'conclusive' ? v.value.map(r => r.path) : []
}

test('removing a temporary entry back to the pre-ticket blob is not a STALE_REVERT', t => {
  const { repo, land, branch } = setup(t)
  land('w1', { [BASELINE]: baseline('a', 'b', 'tmp') })
  const tip = branch('w2-cutover', { [BASELINE]: baseline('a', 'b') })
  assert.deepEqual(check(repo, tip), [])
})

test('re-adding an entry main removed is still a STALE_REVERT', t => {
  const { repo, land, branch } = setup(t)
  land('drop-b', { [BASELINE]: baseline('a') })
  const tip = branch('stale', { [BASELINE]: baseline('a', 'b') })
  assert.deepEqual(check(repo, tip), [BASELINE])
})

test('non-baseline files matching a superseded blob still STALE_REVERT', t => {
  const { repo, land, branch } = setup(t)
  land('v2', { 'src/x.ts': 'v2\n' })
  const tip = branch('stale-src', { 'src/x.ts': 'v1\n' })
  assert.deepEqual(check(repo, tip), ['src/x.ts'])
})
