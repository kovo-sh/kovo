/**
 * QA bug-hunt 77b38ef76 (proof 3): a DAG node parked on a freshly cut after-branch stays parked while the ref has no
 * own commits, then releases only once the branch's own commit lands on main by fast-forward (no merge subject).
 * Real `kovo-dispatch.mjs` process, temp repo + KOVO_STATE_DIR.
 */
import { it, after } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { spawnDisposable } from './helpers/disposable.ts'

const SCRIPT = join(
  resolve(dirname(fileURLToPath(import.meta.url)), '..'),
  'scripts',
  'kovo-dispatch.mjs',
)
const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
const sleep = (ms: number) => new Promise(r => setTimeout(r, ms))
async function until(cond: () => boolean, what: string, ms = 8000) {
  const deadline = Date.now() + ms
  while (!cond()) {
    assert.ok(Date.now() < deadline, `timed out waiting for ${what}`)
    await sleep(15)
  }
}

it(
  'a fresh ref parks the node; its fast-forward landing releases it',
  { timeout: 20_000 },
  async t => {
    const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-after-fresh-ref-')))
    roots.push(root)
    const repo = join(root, 'repo')
    mkdirSync(repo)
    const git = (...a: string[]) =>
      execFileSync('git', ['-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@t', ...a], {
        encoding: 'utf8',
      })
    git('init', '-q', '-b', 'main')
    writeFileSync(join(repo, 'README.md'), 'x\n')
    git('add', '-A')
    git('commit', '-q', '-m', 'init')
    git('branch', 'agents/up') // freshly cut: no own commits
    const dag = join(root, 'dag.json')
    writeFileSync(
      dag,
      JSON.stringify([{ id: 'gated', cmd: 'touch gated-ran', afterBranches: ['agents/up'] }]),
    )
    const state = join(root, 'state')
    const env = {
      ...process.env,
      KOVO_STATE_DIR: state,
      KOVO_GATE_STATE_DIR: state,
      HOME: root,
      KOVO_POOL_OFF: '1',
      CI: '',
    }
    const argv = [SCRIPT, '--dag', dag, '--queue-poll-ms', '30', '--append-window-sec', '0']
    const runner = spawnDisposable(t, process.execPath, argv, {
      cwd: repo,
      env,
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    let out = ''
    let err = ''
    runner.child.stdout!.on('data', c => (out += c))
    runner.child.stderr!.on('data', c => (err += c))
    const exited = new Promise<number | null>(r => runner.child.on('close', code => r(code)))
    await until(
      () => /QUEUE_WAIT id=gated reason="branch:agents\/up\(no_own_commits\)"/.test(err),
      `park:\n${err}`,
    )
    await sleep(150) // several polls on the fresh ref: still parked
    assert.ok(!existsSync(join(repo, 'gated-ran')), `a fresh ref is not a landing:\n${err}`)
    // The branch gets its own commit, then main fast-forwards onto it (merge-batch buildTip shape).
    git('switch', '-q', 'agents/up')
    writeFileSync(join(repo, 'up.txt'), 'up\n')
    git('add', 'up.txt')
    git('commit', '-q', '-m', 'work up')
    git('switch', '-q', 'main')
    git('merge', '-q', '--ff-only', 'agents/up')
    assert.equal(await exited, 0, `${out}\n${err}`)
    assert.ok(existsSync(join(repo, 'gated-ran')))
    assert.match(err, /QUEUE_READY id=gated waited_s=\d+/)
  },
)
