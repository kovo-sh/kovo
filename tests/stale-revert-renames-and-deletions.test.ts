/**
 * scripts/lib/stale-revert-guard.mts — renames are not reverts. A branch that renames a recently added file (git `-M`
 * rename detection vs the merge-base) restores nothing; a bare deletion of it, or a restore of older content, still
 * flags, and each finding says which (`kind`).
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
const BODY = Array.from({ length: 30 }, (_, i) => `export const v${i} = ${i}\n`).join('')

function setup(t: TestContext) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-srg-rename-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (files: Record<string, string | null>, msg: string) => {
    for (const [f, c] of Object.entries(files)) {
      if (c === null) rmSync(join(repo, f))
      else {
        mkdirSync(dirname(join(repo, f)), { recursive: true })
        writeFileSync(join(repo, f), c)
      }
    }
    git('add', '-A')
    git('commit', '-q', '-m', msg)
    return git('rev-parse', 'HEAD')
  }
  const land = (name: string, files: Record<string, string | null>) => {
    git('switch', '-q', '-c', `agents/${name}`, 'main')
    commit(files, `work on ${name}`)
    git('switch', '-q', 'main')
    git('merge', '-q', '--no-ff', '-m', `Merge agents/${name} (merge batch)`, `agents/${name}`)
    return git('rev-parse', 'HEAD')
  }
  const branch = (name: string, files: Record<string, string | null>) => {
    git('switch', '-q', '-c', name, 'main')
    const sha = commit(files, `fix ${name}`)
    git('switch', '-q', 'main')
    return sha
  }
  git('init', '-q', '-b', 'main')
  commit({ 'src/x.ts': 'v1\n' }, 'root')
  return { repo, land, branch }
}

const check = (repo: string, tip: string) => {
  const v = findStaleReverts({ repo, target: 'main', tip })
  assert.equal(v.kind, 'conclusive')
  return v.kind === 'conclusive' ? v.value.map(r => `${r.kind} ${r.path}`) : []
}

test('renaming a recently added file is not a STALE_REVERT', t => {
  const { repo, land, branch } = setup(t)
  land('add-parity', { 'src/parity.settle.ts': BODY })
  const tip = branch('rename', { 'src/parity.settle.ts': null, 'src/parity.variant.ts': BODY })
  assert.deepEqual(check(repo, tip), [])
})

test('a rename with light edits (above git default similarity) is still a rename', t => {
  const { repo, land, branch } = setup(t)
  land('add-parity', { 'src/parity.settle.ts': BODY })
  const edited = `${BODY}export const extra = 1\n`
  const tip = branch('rename-edit', { 'src/parity.settle.ts': null, 'src/parity.variant.ts': edited })
  assert.deepEqual(check(repo, tip), [])
})

test('a bare deletion of a recently added file still flags as a deletion', t => {
  const { repo, land, branch } = setup(t)
  land('add-test', { 'tests/new.test.ts': BODY })
  const tip = branch('drop', { 'tests/new.test.ts': null })
  assert.deepEqual(check(repo, tip), ['deletion tests/new.test.ts'])
})

test('restoring older content still flags as a restore', t => {
  const { repo, land, branch } = setup(t)
  land('v2', { 'src/x.ts': 'v2\n' })
  const tip = branch('stale', { 'src/x.ts': 'v1\n' })
  assert.deepEqual(check(repo, tip), ['restore src/x.ts'])
})

test('a rename target that restores superseded content is still checked', t => {
  const { repo, land, branch } = setup(t)
  land('add-a', { 'src/a.ts': BODY })
  land('v2', { 'src/x.ts': 'v2\n' })
  // src/a.ts -> src/b.ts is a rename; src/x.ts back to v1 is still a restore.
  const tip = branch('mixed', { 'src/a.ts': null, 'src/b.ts': BODY, 'src/x.ts': 'v1\n' })
  assert.deepEqual(check(repo, tip), ['restore src/x.ts'])
})
