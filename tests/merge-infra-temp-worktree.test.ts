/**
 * Merge-infra temp worktrees never outlive their owner: the next open sweeps a worktree whose owner pid is dead (a
 * SIGKILLed owner whose finally never ran), removes an unowned one git left locked "initializing" (a killed add; a
 * single `--force` refuses it), and keeps a live owner's worktree.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { isAbsolute, join, resolve } from 'node:path'
import { resolveKovoTmpDir } from '../scripts/lib/kovo-tmpdir.mjs'
import { closeTempWorktree, openTempWorktree } from '../scripts/lib/merge-infra-temp-worktree.mts'
import { makeFixtureRepo } from './helpers/git-fixture-template.ts'

const PREFIX = 'kovo-merge-manifest-'
const OWNER_TAG = 'kovo-temp-worktree owner pid='

/** A pid with no live process (searched down from the kernel's pid_max). */
function deadPid(): number {
  for (let pid = Number(readFileSync('/proc/sys/kernel/pid_max', 'utf8')) - 1; pid > 1; pid--) {
    try {
      process.kill(pid, 0)
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ESRCH') return pid
    }
  }
  throw new Error('no free pid')
}

/** Rewrite the worktree's git lock reason (`$GIT_DIR/worktrees/<id>/locked`) as a killed process would leave it. */
function setLock(wt: string, reason: string): void {
  const gitdir = readFileSync(join(wt, '.git'), 'utf8')
    .replace(/^gitdir: /, '')
    .trim()
  const admin = isAbsolute(gitdir) ? gitdir : resolve(wt, gitdir)
  assert.ok(
    readFileSync(join(admin, 'locked'), 'utf8').startsWith(OWNER_TAG),
    'helper locks with its owner pid',
  )
  writeFileSync(join(admin, 'locked'), reason)
}

function open(repo: string, env: NodeJS.ProcessEnv): string {
  const o = openTempWorktree(repo, 'HEAD', PREFIX, env)
  assert.ok(o.ok, o.ok ? '' : o.err)
  return o.wt
}

test('a dead owner is swept, an "initializing" orphan is removed, a live owner is kept', () => {
  const root = mkdtempSync(join(resolveKovoTmpDir(), 'temp-wt-test-'))
  try {
    const { repo } = makeFixtureRepo('initial-commit', { repo: join(root, 'repo') })
    const env = { ...process.env, KOVO_TMPDIR: join(root, 'tmp') }

    const [killed, orphan, live] = [open(repo, env), open(repo, env), open(repo, env)]
    setLock(killed, `${OWNER_TAG}${deadPid()}`)
    setLock(orphan, 'initializing') // `live` keeps this (live) test process as owner
    assert.ok([killed, orphan, live].every(existsSync))

    const next = open(repo, env)
    assert.ok(!existsSync(killed), 'dead owner swept')
    assert.ok(!existsSync(orphan), 'initializing orphan removed')
    assert.ok(existsSync(live), 'live owner kept')

    for (const wt of [live, next]) closeTempWorktree(repo, wt, env)
    assert.ok(!existsSync(live) && !existsSync(next), 'own worktrees removed')
    assert.ok(!existsSync(join(repo, '.git', 'worktrees')), 'every registration pruned')
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})
