/**
 * kovo-dispatch auto-repair rebase vs a stale `index.lock`: a crashed git's leftover lock made the repair `git rebase
 * main` fail silently and the gate re-tested a tree 36 commits behind main. Real temp repos + real git, and the
 * rebase step runs in a real `node` child importing `scripts/lib/kovo-dispatch-dag.mjs` (no stubs):
 *   - an old lock with no live git is cleared (`STALE_INDEX_LOCK_CLEARED path=... age_ms=...`) and the rebase lands;
 *   - an old lock with a live git working in the worktree is left alone and the rebase is refused loudly;
 *   - any non-conflict rebase failure stops the auto-repair loop (no re-merge, no re-dispatch on the old tree).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, rmSync, utimesSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { after, describe, it } from 'node:test'
import { STALE_INDEX_LOCK_MIN_AGE_MS } from '../scripts/lib/kovo-dispatch-stale-index-lock.mts'

const ROOT = resolve(import.meta.dirname, '..')
const DAG = pathToFileURL(join(ROOT, 'scripts', 'lib', 'kovo-dispatch-dag.mjs')).href
const RESULTS = pathToFileURL(join(ROOT, 'scripts', 'lib', 'kovo-dispatch-results.mjs')).href

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})

function git(cwd: string, ...args: string[]): string {
  const r = spawnSync('git', ['-c', 'maintenance.auto=false', ...args], { cwd, encoding: 'utf8' })
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  return r.stdout.trim()
}

/** main + a linked worktree on `agents/s` one commit behind main, with an aged `index.lock` in its git dir. */
function fixture(): { worktree: string; lock: string } {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-stale-lock-'))
  roots.push(repo)
  git(repo, 'init', '-q', '-b', 'main')
  git(repo, 'config', 'user.name', 't')
  git(repo, 'config', 'user.email', 't@t')
  writeFileSync(join(repo, 'a.txt'), 'a\n')
  git(repo, 'add', '.')
  git(repo, 'commit', '-qm', 'base')
  const worktree = join(repo, 'wt')
  git(repo, 'worktree', 'add', '-q', '-b', 'agents/s', worktree)
  writeFileSync(join(worktree, 'b.txt'), 'b\n')
  git(worktree, 'add', '.')
  git(worktree, 'commit', '-qm', 'stream')
  writeFileSync(join(repo, 'c.txt'), 'c\n')
  git(repo, 'add', '.')
  git(repo, 'commit', '-qm', 'main moved')
  const lock = join(git(worktree, 'rev-parse', '--absolute-git-dir'), 'index.lock')
  writeFileSync(lock, '')
  const aged = (Date.now() - STALE_INDEX_LOCK_MIN_AGE_MS - 60_000) / 1000
  utimesSync(lock, aged, aged)
  return { worktree, lock }
}

/**
 * Run the production `rebaseStreamOntoMain` (real `defaultGit`) in a child node process. `holdGit` first starts a live
 * `git cat-file --batch` in the worktree inside that child (killed before it exits), so no handle outlives the child.
 */
function rebaseInChild(
  worktree: string,
  holdGit = false,
): { verdict: Record<string, unknown>; holderPid: number | null; log: string } {
  const src = `
    const { spawn } = await import('node:child_process')
    const holder = ${holdGit}
      ? spawn('git', ['cat-file', '--batch'], { cwd: ${JSON.stringify(worktree)}, stdio: 'pipe' })
      : null
    if (holder) await new Promise((ok, no) => holder.once('spawn', ok).once('error', no))
    const dag = await import(${JSON.stringify(DAG)})
    const { defaultGit } = await import(${JSON.stringify(RESULTS)})
    const v = dag.rebaseStreamOntoMain({
      repoRoot: ${JSON.stringify(worktree)}, branch: 'agents/s', worktree: ${JSON.stringify(worktree)},
      baseSha: 'main', env: process.env, git: defaultGit, say: line => console.error(line),
    })
    holder?.kill('SIGKILL')
    process.stdout.write(JSON.stringify({ v, holderPid: holder?.pid ?? null }))`
  const env = { ...process.env }
  delete env.NODE_TEST_CONTEXT
  const r = spawnSync(process.execPath, ['--input-type=module', '-e', src], {
    cwd: ROOT,
    env,
    encoding: 'utf8',
  })
  assert.equal(r.status, 0, r.stderr)
  const out = JSON.parse(r.stdout) as { v: Record<string, unknown>; holderPid: number | null }
  return { verdict: out.v, holderPid: out.holderPid, log: r.stderr }
}

describe('auto-repair rebase vs a stale index.lock (real git, real process)', () => {
  it('clears an old lock no live git holds, logs it, and the rebase lands on main', () => {
    const { worktree, lock } = fixture()
    const { verdict, log } = rebaseInChild(worktree)
    assert.match(log, /STALE_INDEX_LOCK_CLEARED path=\S+index\.lock age_ms=\d+/)
    assert.equal(verdict.ok, true, String(verdict.note))
    assert.equal(existsSync(lock), false)
    assert.equal(git(worktree, 'merge-base', '--is-ancestor', 'main', 'HEAD'), '')
  })

  it('refuses loudly (no rebase, lock kept) while a live git process works in the worktree', () => {
    const { worktree, lock } = fixture()
    const head = git(worktree, 'rev-parse', 'HEAD')
    const { verdict, holderPid, log } = rebaseInChild(worktree, true)
    assert.ok(holderPid, 'holder git started')
    assert.equal(verdict.ok, false)
    assert.equal(verdict.conflict, false)
    assert.match(String(verdict.note), new RegExp(`held by live git pid=\\S*${holderPid}`))
    assert.doesNotMatch(log, /STALE_INDEX_LOCK_CLEARED/)
    assert.equal(existsSync(lock), true)
    assert.equal(git(worktree, 'rev-parse', 'HEAD'), head, 'tree untouched')
  })

  it('a non-conflict rebase failure stops the repair: no re-merge, no re-dispatch', async () => {
    const dag = (await import(DAG)) as Record<string, any>
    const lines: string[] = []
    const calls: string[] = []
    const row = {
      stream: 's',
      branch: 'agents/s',
      exit: 1,
      detail: 'merge-failed',
      merge: { exit: 1, line: 'merge-stream: BASE_MOVED main advanced' },
    }
    const out = await dag.runAutoRepair(row, {
      attempts: 3,
      mainRedLocked: () => false,
      rebase: async () => ({ ok: false, conflict: false, note: 'rebase not attempted: held' }),
      remerge: async () => (calls.push('remerge'), { exit: 0 }),
      redispatch: async () => (calls.push('redispatch'), { exit: 0 }),
      reformat: async () => (calls.push('reformat'), null),
      say: (l: string) => lines.push(l),
    })
    assert.deepEqual(calls, [])
    assert.equal(out.exit, 1)
    assert.ok(
      lines.some(l => /AUTO_REPAIR_STOP job=s reason=rebase-failed \(rebase not attempted/.test(l)),
      lines.join('\n'),
    )
  })
})
