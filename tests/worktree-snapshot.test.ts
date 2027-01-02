/** A worktree snapshot (scripts/lib/worktree-snapshot.mts) holds the working tree as it is, and reads only what changed. */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  rmSync,
  statSync,
  symlinkSync,
  unlinkSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { computeDirtyPatch } from '../scripts/lib/pool-exec-remote.mts'
import { snapshotWorktree } from '../scripts/lib/worktree-snapshot.mts'

function repoRig(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-snapshot-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const env = { ...process.env, KOVO_TMPDIR: root }
  const git = (...args: string[]) =>
    execFileSync(
      'git',
      ['-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@t.invalid', ...args],
      {
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'ignore'],
      },
    ).trim()
  const write = (file: string, text: string) => writeFileSync(join(repo, file), text)
  mkdirSync(join(repo, 'dir'), { recursive: true })
  git('init', '-q', '-b', 'main')
  write('.gitignore', 'ignored/\n')
  for (const f of ['a', 'b', 'c', 'dir/d']) write(f, `${f} one\n`)
  git('add', '-A')
  git('commit', '-qm', 'first')
  /** The tree git makes from nothing but HEAD and the files: no stat of any index is trusted. */
  const reference = (): string => {
    const index = join(root, 'reference.index')
    rmSync(index, { force: true })
    const run = (...args: string[]) =>
      execFileSync('git', ['-C', repo, ...args], {
        encoding: 'utf8',
        env: { ...env, GIT_INDEX_FILE: index },
      }).trim()
    run('read-tree', 'HEAD')
    run('add', '-A', '--', '.')
    return run('write-tree')
  }
  return { root, repo, env, git, write, reference }
}

test('an unchanged tree is HEAD itself, each time', t => {
  const { repo, env, git } = repoRig(t)
  assert.equal(snapshotWorktree(repo, env), git('rev-parse', 'HEAD'))
  assert.equal(snapshotWorktree(repo, env), git('rev-parse', 'HEAD'))
})

const changes: Readonly<Record<string, (r: ReturnType<typeof repoRig>) => void>> = {
  'an edit, a deletion, a new file and a link': r => {
    r.write('a', 'a two\n')
    unlinkSync(join(r.repo, 'b'))
    r.write('dir/new', 'new\n')
    symlinkSync('a', join(r.repo, 'link'))
  },
  'a staged edit that was edited again': r => {
    r.write('a', 'a two\n')
    r.git('add', 'a')
    r.write('a', 'a three\n')
  },
  'an executable bit': r => chmodSync(join(r.repo, 'a'), 0o755),
  'an ignored file that was staged by force stays out': r => {
    mkdirSync(join(r.repo, 'ignored'))
    r.write('ignored/x', 'x\n')
    r.git('add', '-f', 'ignored/x')
    r.write('c', 'c two\n')
  },
  'a merge with a conflict': r => {
    r.git('checkout', '-qb', 'other')
    r.write('a', 'a other\n')
    r.git('commit', '-qam', 'other')
    r.git('checkout', '-q', 'main')
    r.write('a', 'a main\n')
    r.git('commit', '-qam', 'main')
    assert.throws(() => r.git('merge', 'other'))
  },
  'an edit of the same size in the second the index was saved': r => {
    r.write('a', 'a two\n')
    const { mtimeMs } = statSync(join(r.repo, '.git/index'))
    utimesSync(join(r.repo, 'a'), mtimeMs / 1000, mtimeMs / 1000)
  },
}
for (const [what, change] of Object.entries(changes))
  test(`the snapshot holds the files as they are: ${what}`, t => {
    const r = repoRig(t)
    change(r)
    const before = r.git('status', '--porcelain')
    const commit = snapshotWorktree(r.repo, r.env)
    assert.notEqual(r.reference(), r.git('rev-parse', 'HEAD^{tree}'))
    assert.equal(r.git('rev-parse', `${commit}^{tree}`), r.reference())
    assert.equal(r.git('rev-parse', `${commit}^`), r.git('rev-parse', 'HEAD'))
    assert.equal(r.git('status', '--porcelain'), before, 'the own index is untouched')
  })

test('files that did not change are not read', { skip: process.getuid?.() === 0 }, async t => {
  const { root, repo, env, git, write, reference } = repoRig(t)
  // Older than the index: its stats prove that it did not change. The chmod below must not count as a change (ctime).
  git('config', 'core.trustctime', 'false')
  utimesSync(join(repo, 'b'), 1_700_000_000, 1_700_000_000)
  git('update-index', '--refresh')
  write('a', 'a two\n')
  const want = reference()
  chmodSync(join(repo, 'b'), 0o000)
  try {
    assert.equal(git('rev-parse', `${snapshotWorktree(repo, env)}^{tree}`), want)
    const patch = await computeDirtyPatch(repo, root, { env })
    assert.ok(patch.hasPatch, JSON.stringify(patch))
  } finally {
    chmodSync(join(repo, 'b'), 0o644)
  }
})

test('a repo without an index yet', t => {
  const { repo, env, git, write, reference } = repoRig(t)
  unlinkSync(join(repo, '.git/index'))
  write('a', 'a two\n')
  assert.equal(git('rev-parse', `${snapshotWorktree(repo, env)}^{tree}`), reference())
})
