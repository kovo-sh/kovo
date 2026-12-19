/**
 * Parity + integrity pins for the shared fixture templates:
 *   - `makeFixtureRepo` copies are byte-equivalent git repos to a freshly `git init`-ed twin (same HEAD tree + commit
 *     hash, same config identity, `git fsck --strict` clean) and stay isolated from each other and the template.
 *   - `openPrimedStore` yields the same `PRAGMA user_version` and full `sqlite_master` schema as `new Store(fresh)`,
 *     mints its own workspace id, and refuses to overwrite an existing data dir.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test, type TestContext } from 'node:test'
import { Store } from '../src/server/store.ts'
import {
  commitInitialFixtureFileWithGit,
  fastImportRepo,
  fixtureCommit,
  hermeticFixtureGitEnv,
  initFixtureRepoWithGit,
  makeFixtureRepo,
} from './helpers/git-fixture-template.ts'
import {
  latestStoreSchemaVersion,
  openPrimedStore,
  primedStoreTemplatePath,
  readUserVersion,
} from './helpers/store-template.ts'

function scratch(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-fixture-tpl-test-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function git(cwd: string, ...args: string[]): string {
  return execFileSync('git', ['-c', 'commit.gpgsign=false', ...args], {
    cwd,
    env: hermeticFixtureGitEnv(),
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  }).trim()
}

test('empty-main copy matches a fresh git init twin (config bytes, HEAD, commit hash) and passes fsck', t => {
  const root = scratch(t)
  const copy = join(root, 'copy')
  const twin = join(root, 'twin')
  const made = makeFixtureRepo('empty-main', { repo: copy })
  initFixtureRepoWithGit(twin)
  assert.equal(made.templateId, 'empty-main')
  assert.equal(
    readFileSync(join(copy, '.git/config'), 'utf8'),
    readFileSync(join(twin, '.git/config'), 'utf8'),
  )
  for (const repo of [copy, twin]) {
    assert.equal(git(repo, 'symbolic-ref', 'HEAD'), 'refs/heads/main')
    assert.equal(git(repo, 'rev-parse', '--show-toplevel'), repo)
    git(repo, 'fsck', '--strict', '--no-progress')
  }
  // A commit made in either repo with identical content/dates hashes identically.
  for (const repo of [copy, twin]) {
    writeFileSync(join(repo, 'a.txt'), 'a\n')
    git(repo, 'add', 'a.txt')
    git(repo, '-c', 'user.name=n', '-c', 'user.email=n@example.invalid', 'commit', '-q', '-m', 'a')
  }
  assert.equal(git(copy, 'rev-parse', 'HEAD'), git(twin, 'rev-parse', 'HEAD'))
})

test('initial-commit copy has the same tree + commit hash as a fresh twin and is isolated per copy', t => {
  const root = scratch(t)
  const twin = join(root, 'twin')
  initFixtureRepoWithGit(twin)
  const twinHead = commitInitialFixtureFileWithGit(twin)
  const a = makeFixtureRepo('initial-commit', { repo: join(root, 'a') })
  const b = makeFixtureRepo('initial-commit', { repo: join(root, 'b') })
  assert.equal(a.head, twinHead)
  assert.equal(git(a.repo, 'rev-parse', 'HEAD'), twinHead)
  assert.equal(git(a.repo, 'rev-parse', 'HEAD^{tree}'), git(twin, 'rev-parse', 'HEAD^{tree}'))
  assert.equal(git(a.repo, 'status', '--porcelain'), '')
  git(a.repo, 'fsck', '--strict', '--no-progress')
  git(
    a.repo,
    '-c',
    'user.name=n',
    '-c',
    'user.email=n@example.invalid',
    'commit',
    '-q',
    '--allow-empty',
    '-m',
    'only in a',
  )
  assert.notEqual(git(a.repo, 'rev-parse', 'HEAD'), twinHead)
  assert.equal(git(b.repo, 'rev-parse', 'HEAD'), twinHead, 'copies never share object/ref state')
  assert.equal(
    makeFixtureRepo('initial-commit', { repo: join(root, 'c') }).head,
    twinHead,
    'template untouched',
  )
})

test('fast-import builds once in at most three spawns, with clean copies and stable marks', t => {
  const root = scratch(t)
  const stream =
    fixtureCommit('main', 'base', { 'README.md': 'base\n' }, { mark: 1 }) +
    fixtureCommit('agents/a', 'work', { 'src/a.txt': 'café' }, { from: ':1', mark: 2 }) +
    'done\n'
  // Enable Trace2 inside the PATH shim, after the hermetic env strips ambient GIT_*.
  // Git's own subprocesses (e.g. unpack-objects) count toward the budget too.
  const original = process.env.PATH
  assert.ok(original)
  writeFileSync(
    join(root, 'git'),
    '#!/bin/sh\nPATH="${PATH#*:}" GIT_TRACE2_EVENT="$0.trace" exec git "$@"\n',
    { mode: 0o755 },
  )
  const calls = () =>
    readFileSync(join(root, 'git.trace'), 'utf8')
      .trim()
      .split('\n')
      .map(line => JSON.parse(line) as { event: string; argv: string[] })
      .filter(record => record.event === 'start')
      .map(record => record.argv)
  const build = (name: string) => {
    process.env.PATH = `${root}:${original}`
    try {
      return fastImportRepo(stream, join(root, name))
    } finally {
      process.env.PATH = original
    }
  }
  const a = build('a')
  const log = calls()
  assert.ok(log.length <= 3, JSON.stringify(log))
  assert.ok(log.some(args => args.includes('fast-import')))
  writeFileSync(join(a.repo, 'README.md'), 'only in a')
  const b = build('b')
  const extra = calls().slice(log.length)
  assert.equal(extra.length, 1, 'only materialize the copy on a cache hit')
  assert.ok(extra[0].includes('read-tree'))
  const twin = join(root, 'fresh')
  initFixtureRepoWithGit(twin)
  execFileSync('git', ['fast-import', '--quiet', '--done'], {
    cwd: twin,
    env: hermeticFixtureGitEnv(),
    input: stream,
  })
  const refs = git(twin, 'show-ref')
  const expected = new Map([
    [1, git(twin, 'rev-parse', 'main')],
    [2, git(twin, 'rev-parse', 'agents/a')],
  ])
  for (const { repo, marks } of [a, b]) {
    assert.deepEqual(marks, expected)
    assert.equal(git(repo, 'show-ref'), refs)
    assert.equal(git(repo, 'show', 'agents/a:src/a.txt'), 'café')
    assert.equal(git(repo, 'fsck', '--strict', '--no-progress'), '')
  }
  assert.equal(git(b.repo, 'status', '--porcelain'), '')
  assert.equal(git(b.repo, 'config', 'gc.auto'), '0')
  assert.equal(git(b.repo, 'config', 'maintenance.auto'), 'false')
  assert.equal(readFileSync(join(b.repo, 'README.md'), 'utf8'), 'base\n')
})

test('identity option writes the same repo-level config as git config user.* without spawning git', t => {
  const root = scratch(t)
  const identity = { name: 'Other Tester', email: 'other@example.invalid' }
  const { repo } = makeFixtureRepo('empty-main', { repo: join(root, 'r'), identity })
  const twin = join(root, 'twin')
  initFixtureRepoWithGit(twin, identity)
  assert.equal(
    readFileSync(join(repo, '.git/config'), 'utf8'),
    readFileSync(join(twin, '.git/config'), 'utf8'),
  )
  assert.equal(git(repo, 'config', 'user.name'), 'Other Tester')
  assert.equal(git(repo, 'config', 'user.email'), 'other@example.invalid')
})

test('bare-origin-and-worktree copy points at its own origin and round-trips a push', t => {
  const root = scratch(t)
  const made = makeFixtureRepo('bare-origin-and-worktree', {
    repo: join(root, 'repo'),
    origin: join(root, 'origin.git'),
  })
  assert.equal(git(made.repo, 'remote', 'get-url', 'origin'), made.origin)
  assert.equal(git(made.origin, 'rev-parse', '--is-bare-repository'), 'true')
  assert.equal(git(made.repo, 'rev-parse', 'origin/main'), made.head)
  git(made.origin, 'fsck', '--strict', '--no-progress')
  git(
    made.repo,
    '-c',
    'user.name=n',
    '-c',
    'user.email=n@example.invalid',
    'commit',
    '-q',
    '--allow-empty',
    '-m',
    'next',
  )
  git(made.repo, 'push', '-q', 'origin', 'main')
  assert.equal(git(made.origin, 'rev-parse', 'main'), git(made.repo, 'rev-parse', 'HEAD'))
})

test('makeFixtureRepo refuses a non-empty destination', t => {
  const root = scratch(t)
  writeFileSync(join(root, 'occupied'), 'x')
  assert.throws(() => makeFixtureRepo('empty-main', { repo: root }), /not empty/)
})

function schemaDump(db: DatabaseSync): unknown[] {
  return db
    .prepare(
      "SELECT type, name, tbl_name, sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name",
    )
    .all()
}

test('openPrimedStore matches new Store(fresh): user_version + full sqlite_master dump', t => {
  const root = scratch(t)
  const fresh = new Store(join(root, 'fresh'))
  const primed = openPrimedStore(join(root, 'primed'))
  t.after(() => {
    fresh.close()
    primed.close()
  })
  assert.equal(readUserVersion(fresh.client), latestStoreSchemaVersion())
  assert.equal(readUserVersion(primed.client), readUserVersion(fresh.client))
  assert.deepEqual(schemaDump(primed.client), schemaDump(fresh.client))
  primed.verifySchema()
  const template = new DatabaseSync(primedStoreTemplatePath(), { readOnly: true })
  try {
    assert.equal(readUserVersion(template), latestStoreSchemaVersion())
    assert.deepEqual(schemaDump(template), schemaDump(fresh.client))
  } finally {
    template.close()
  }
})

test('primed stores mint their own workspace and refuse to overwrite an existing data dir', t => {
  const root = scratch(t)
  const a = openPrimedStore(join(root, 'a'))
  const b = openPrimedStore(join(root, 'b'))
  t.after(() => {
    a.close()
    b.close()
  })
  assert.notEqual(a.workspace.id, b.workspace.id)
  const count = (s: Store) =>
    (s.client.prepare('SELECT count(*) AS n FROM workspaces').get() as { n: number }).n
  assert.equal(count(a), 1)
  assert.equal(count(b), 1)
  assert.throws(() => openPrimedStore(join(root, 'a')), /already exists/)
  assert.ok(existsSync(join(root, 'a', 'kovo.sqlite')))
})
