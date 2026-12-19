/**
 * Merge-infra temp worktrees never outlive their owner: a real child process opens one through the helper, and the
 * next open sweeps it once the owner is dead (SIGKILL, finally never ran), removes an unowned worktree git left locked
 * "initializing", and keeps a live owner's worktree.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { type ChildProcess, spawn, spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { resolveKovoTmpDir } from '../scripts/lib/kovo-tmpdir.mjs'
import { closeTempWorktree, openTempWorktree } from '../scripts/lib/merge-infra-temp-worktree.mts'

const HELPER = pathToFileURL(join(import.meta.dirname, '../scripts/lib/merge-infra-temp-worktree.mts')).href
const PREFIX = 'kovo-merge-manifest-'

function sh(cwd: string, ...args: string[]): string {
  const r = spawnSync('git', args, { cwd, encoding: 'utf8' })
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  return r.stdout.trim()
}

function fixture() {
  const root = mkdtempSync(join(resolveKovoTmpDir(), 'temp-wt-test-'))
  const repo = join(root, 'repo')
  const tmp = join(root, 'tmp')
  spawnSync('git', ['init', '-q', repo])
  for (const kv of [
    ['user.email', 't@example.invalid'],
    ['user.name', 't'],
  ])
    sh(repo, 'config', ...kv)
  sh(repo, 'commit', '-q', '--allow-empty', '-m', 'init')
  const env = { ...process.env, KOVO_TMPDIR: tmp }
  return { root, repo, env, done: () => rmSync(root, { recursive: true, force: true }) }
}

const registered = (repo: string): string[] =>
  sh(repo, 'worktree', 'list', '--porcelain')
    .split('\n')
    .filter(l => l.startsWith('worktree '))
    .map(l => l.slice('worktree '.length))

/** A real owner process: opens a temp worktree, prints its path, then either SIGKILLs itself or idles. */
function owner(repo: string, env: NodeJS.ProcessEnv, mode: 'die' | 'live'): Promise<{ wt: string; child: ChildProcess }> {
  const tail = mode === 'die' ? "process.kill(process.pid, 'SIGKILL')" : 'setInterval(() => {}, 1 << 30)'
  const src = `import { openTempWorktree } from ${JSON.stringify(HELPER)}
const o = openTempWorktree(${JSON.stringify(repo)}, 'HEAD', ${JSON.stringify(PREFIX)}, process.env)
if (!o.ok) { console.error(o.err); process.exit(2) }
process.stdout.write(o.wt + '\\n'); ${tail}`
  const child = spawn(process.execPath, ['--input-type=module', '-e', src], { env, stdio: ['ignore', 'pipe', 'inherit'] })
  return new Promise((res, rej) => {
    let out = ''
    child.stdout!.on('data', d => {
      out += d
      if (out.includes('\n')) res({ wt: out.trim(), child })
    })
    child.on('exit', code => {
      if (!out.includes('\n')) rej(new Error(`owner exited ${code} before opening`))
    })
  })
}

const exited = (c: ChildProcess) =>
  new Promise<void>(res => (c.exitCode !== null || c.signalCode !== null ? res() : c.on('exit', () => res())))

test('a killed owner is swept, an "initializing" orphan is removed, a live owner is kept', async () => {
  const f = fixture()
  try {
    const dead = await owner(f.repo, f.env, 'die')
    await exited(dead.child)
    assert.equal(dead.child.signalCode, 'SIGKILL')
    assert.ok(registered(f.repo).includes(dead.wt), 'killed owner leaves its worktree behind')

    // git's own mid-add lock: no owner tag, no process has it as cwd; a single --force refuses it
    const orphan = join(f.env.KOVO_TMPDIR!, `${PREFIX}orphan`)
    sh(f.repo, 'worktree', 'add', '-q', '--detach', '--lock', '--reason', 'initializing', orphan, 'HEAD')
    assert.notEqual(spawnSync('git', ['worktree', 'remove', '--force', orphan], { cwd: f.repo }).status, 0)

    const live = await owner(f.repo, f.env, 'live')
    try {
      const mine = openTempWorktree(f.repo, 'HEAD', PREFIX, f.env)
      assert.ok(mine.ok)
      const after = registered(f.repo)
      assert.ok(!after.includes(dead.wt) && !existsSync(dead.wt), 'dead owner swept')
      assert.ok(!after.includes(orphan) && !existsSync(orphan), 'initializing orphan removed')
      assert.ok(after.includes(live.wt) && existsSync(live.wt), 'live owner kept')
      closeTempWorktree(f.repo, mine.wt, f.env)
      assert.ok(!registered(f.repo).includes(mine.wt) && !existsSync(mine.wt), 'own worktree removed')
    } finally {
      live.child.kill('SIGKILL')
      await exited(live.child)
    }
    // the next open sweeps the now-dead live owner too
    const next = openTempWorktree(f.repo, 'HEAD', PREFIX, f.env)
    assert.ok(next.ok)
    assert.ok(!registered(f.repo).includes(live.wt))
    closeTempWorktree(f.repo, next.wt, f.env)
    assert.deepEqual(registered(f.repo).length, 1)
  } finally {
    f.done()
  }
})
