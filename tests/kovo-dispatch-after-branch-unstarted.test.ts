/**
 * QA bug-hunt 77b38ef76 (proof 1): `--after-branch` on a branch that has not started yet must keep the dispatch parked
 * (fail closed). A never-created ref and a freshly cut ref with no own commits (trivially an ancestor of main) both
 * used to release at once when no live `--dag` run listed the stream. Real `kovo-dispatch.mjs` process, temp repo +
 * KOVO_STATE_DIR; each wait times out with exit 75 after reporting how long it waited.
 */
import { it, after } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const SCRIPT = join(
  resolve(dirname(fileURLToPath(import.meta.url)), '..'),
  'scripts',
  'kovo-dispatch.mjs',
)
const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})

function fixture() {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-after-unstarted-')))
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
  const state = join(root, 'state')
  const env = { ...process.env, KOVO_STATE_DIR: state, KOVO_GATE_STATE_DIR: state, HOME: root }
  return { root, repo, git, env: { ...env, KOVO_POOL_OFF: '1', CI: '' } }
}

function dispatchAfter(fx: ReturnType<typeof fixture>, branch: string) {
  const dag = join(fx.root, 'dag.json')
  writeFileSync(dag, JSON.stringify([{ id: 'n', cmd: 'touch n-ran' }]))
  const argv = [
    '--dag',
    dag,
    '--after-branch',
    branch,
    '--queue-max-wait-sec',
    '1',
    '--queue-poll-ms',
    '50',
  ]
  return spawnSync(process.execPath, [SCRIPT, ...argv], {
    cwd: fx.repo,
    env: fx.env,
    encoding: 'utf8',
  })
}

it('an after-branch that was never created keeps the dispatch parked until the wait budget', () => {
  const fx = fixture()
  const r = dispatchAfter(fx, 'agents/unstarted')
  assert.equal(r.status, 75, r.stderr)
  assert.match(r.stderr, /QUEUE_WAIT reason="branch:agents\/unstarted\(missing\)"/)
  assert.match(r.stderr, /QUEUE_WAIT_TIMEOUT waited_s=1 /)
  assert.ok(!existsSync(join(fx.repo, 'n-ran')), 'nothing dispatched')
})

it('a freshly cut after-branch (no own commits, ancestor of main) is not landed', () => {
  const fx = fixture()
  fx.git('branch', 'agents/fresh')
  const r = dispatchAfter(fx, 'agents/fresh')
  assert.equal(r.status, 75, r.stderr)
  assert.match(r.stderr, /QUEUE_WAIT reason="branch:agents\/fresh\(no_own_commits\)"/)
  assert.doesNotMatch(r.stderr, /QUEUE_READY/)
  assert.ok(!existsSync(join(fx.repo, 'n-ran')), 'nothing dispatched')
})

it('an unstarted reuse of a landed stream name is not landed by the old merge subject', () => {
  const fx = fixture()
  fx.git('switch', '-q', '-c', 'agents/reused')
  writeFileSync(join(fx.repo, 'old.txt'), 'old\n')
  fx.git('add', '-A')
  fx.git('commit', '-q', '-m', 'old work')
  fx.git('switch', '-q', 'main')
  fx.git('merge', '-q', '--no-ff', '-m', 'Merge agents/reused (merge batch)', 'agents/reused')
  fx.git('branch', '-q', '-D', 'agents/reused') // the earlier run landed and was cleaned up
  const r = dispatchAfter(fx, 'agents/reused')
  assert.equal(r.status, 75, r.stderr)
  assert.match(r.stderr, /QUEUE_WAIT reason="branch:agents\/reused\(missing\)"/)
  assert.ok(!existsSync(join(fx.repo, 'n-ran')), 'nothing dispatched')
})
