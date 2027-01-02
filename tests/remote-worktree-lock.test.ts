/**
 * The lock on a worker's repository covers only git's list of worktrees. Writing or deleting the files of a checkout under
 * it makes every other job of that worker wait for its start (`remoteWorktreeLifecycle`, `REMOTE_TMP_GC_JS`).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { REMOTE_OWNER_FILE } from '../scripts/lib/node-boot-identity.mts'
import { remoteWorktreeLifecycle } from '../scripts/lib/pool-remote-run.mts'
import { REMOTE_TMP_GC_JS } from '../scripts/lib/remote-tmp-gc.mts'

/** A repository with one file whose checkout notes whether the lock is free, and a shell with `rm` doing the same. */
function rig(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-wt-lock-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const [repo, bin, notes] = [join(dir, 'repo'), join(dir, 'bin'), join(dir, 'notes')]
  const lock = join(repo, '.git/kovo-worktree.lock')
  const note = (what: string) =>
    `if flock -n '${lock}' true; then echo '${what} free' >> '${notes}'; else echo '${what} locked' >> '${notes}'; fi`
  const executable = (name: string, body: string) => {
    writeFileSync(join(bin, name), `#!/bin/sh\n${body}\n`)
    chmodSync(join(bin, name), 0o755)
  }
  for (const d of [repo, bin]) mkdirSync(d)
  executable('smudge', `${note('write')}\ncat`)
  executable('rm', `case "$*" in *"/wt"*) ${note('delete')} ;; esac\nexec /bin/rm "$@"`)
  const env = { ...process.env, PATH: `${bin}:${process.env.PATH}` }
  const git = (...args: string[]) => {
    const r = spawnSync('git', ['-C', repo, ...args], { encoding: 'utf8', env })
    assert.equal(r.status, 0, r.stderr)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  git('config', 'user.name', 'test')
  git('config', 'user.email', 'test@example.invalid')
  git('config', 'filter.note.smudge', join(bin, 'smudge'))
  writeFileSync(join(repo, '.gitattributes'), 'noted.txt filter=note\n')
  writeFileSync(join(repo, 'noted.txt'), 'content\n')
  git('add', '.')
  git('commit', '-qm', 'one file')
  const run = (wt: string, command: string) =>
    spawnSync(
      'sh',
      ['-euc', `REMOTE_REPO=$1 WT=$2\n${remoteWorktreeLifecycle(75)}\n${command}`, 'sh', repo, wt],
      { encoding: 'utf8', env },
    )
  return { dir, git, run, notes: () => (existsSync(notes) ? readFileSync(notes, 'utf8') : '') }
}

test('a checkout is complete, and its files are written and deleted while others can take the lock', t => {
  const { dir, git, run, notes } = rig(t)
  const wt = join(dir, 'wt')
  const added = run(wt, 'remote_worktree add --quiet -B job "$WT" main')
  assert.equal(added.status, 0, added.stderr)
  assert.equal(readFileSync(join(wt, 'noted.txt'), 'utf8'), 'content\n')
  assert.equal(git('-C', wt, 'status', '--porcelain'), '')
  assert.equal(git('-C', wt, 'symbolic-ref', '--short', 'HEAD'), 'job')
  assert.equal(notes(), 'write free\n')

  const removed = run(wt, 'remote_worktree remove "$WT"')
  assert.equal(removed.status, 0, removed.stderr)
  assert.equal(existsSync(wt), false)
  assert.equal(git('worktree', 'list', '--porcelain').match(/^worktree /gm)?.length, 1)
  assert.equal(notes(), 'write free\ndelete free\n')
})

test('a checkout that cannot be made fails the job instead of starting it without files', t => {
  const { dir, run } = rig(t)
  const r = run(join(dir, 'wt'), 'remote_worktree add --quiet --detach "$WT" no-such-commit; echo started')
  assert.notEqual(r.status, 0)
  assert.doesNotMatch(r.stdout, /started/)
})

test('the sweep of dead job folders takes its checkout off the list', t => {
  const { dir, git, run } = rig(t)
  const root = join(dir, 'tmp')
  const job = join(root, 'kovo-remote-AbC123')
  mkdirSync(job, { recursive: true })
  const added = run(join(job, 'wt'), 'remote_worktree add --quiet --detach "$WT" main')
  assert.equal(added.status, 0, added.stderr)
  git('worktree', 'lock', join(job, 'wt'))
  writeFileSync(join(job, REMOTE_OWNER_FILE), 'an-earlier-boot 1\n')
  const r = spawnSync(process.execPath, ['-e', REMOTE_TMP_GC_JS, '--', root, '0', '-'], {
    encoding: 'utf8',
  })
  assert.match(r.stdout, /removed=1/, r.stdout + r.stderr)
  assert.equal(existsSync(job), false)
  assert.equal(git('worktree', 'list', '--porcelain').match(/^worktree /gm)?.length, 1)
})
