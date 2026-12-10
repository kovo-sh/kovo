/**
 * Merge-train queue settlement + `merge-queue-daemon.mjs --once` routing (bls-04 A-1 / A-2):
 *  1. A gate-passed ticket whose landing lost a ref race (`FF_FAILED`) re-queues, bounded by MAX_ATTEMPTS.
 *  2. `--once --branches b --cleanup-worktrees` runs the direct pass for exactly `b` (and cleans it up) even while
 *     another ticket is queued; flags the queue path cannot honor are usage errors (exit 2), never a silent drain.
 * Hermetic: temp git repo, fake merge command, isolated gate state dir; no network, no real gate.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const DAEMON = join(REPO_ROOT, 'scripts/merge-queue-daemon.mjs')
const q = await import(pathToFileURL(join(REPO_ROOT, 'scripts/lib/merge-train-queue.mjs')).href)
const fakeSha = (i: number) => i.toString(16).padStart(40, 'b')

function tmp(t: TestContext, prefix: string) {
  const d = realpathSync(mkdtempSync(join(tmpdir(), prefix)))
  t.after(() => rmSync(d, { recursive: true, force: true }))
  return d
}

test('FF_FAILED after a passing gate re-queues until the attempt budget is spent', t => {
  const file = join(tmp(t, 'kovo-ffr-q-'), 'merge-train-queue.json')
  q.enqueueBranch({ branch: 'agents/race', sha: fakeSha(1) }, { file })
  const settle = () =>
    q.applyBatchResults(
      q.dequeueReadyBatch({ file }),
      [{ branch: 'agents/race', status: 'FF_FAILED' }],
      {
        file,
        mainSha: fakeSha(9),
      },
    )
  for (let i = 1; i < q.MAX_ATTEMPTS; i++)
    assert.deepEqual(settle().requeued, ['agents/race'], `attempt ${i}`)
  assert.deepEqual(settle().failed, ['agents/race'])
  const entry = q.readQueue(file).entries[0]
  assert.equal(entry.state, 'failed')
  assert.match(entry.reason, /budget exhausted/)
})

function setup(t: TestContext) {
  const root = tmp(t, 'kovo-ffr-repo-')
  const repo = join(root, 'repo')
  const stateDir = join(root, 'state')
  const gitEnv = {
    ...process.env,
    GIT_AUTHOR_NAME: 'ffr-test',
    GIT_AUTHOR_EMAIL: 'ffr@test.local',
    GIT_COMMITTER_NAME: 'ffr-test',
    GIT_COMMITTER_EMAIL: 'ffr@test.local',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
  }
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: gitEnv })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  mkdirSync(repo)
  mkdirSync(stateDir)
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'README.md'), 'base\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  for (const b of ['agents/x', 'agents/y']) {
    git('checkout', '-q', '-b', b, 'main')
    writeFileSync(join(repo, `${b.replace('/', '-')}.txt`), b)
    git('add', '-A')
    git('commit', '-q', '-m', b)
  }
  git('checkout', '-q', '--detach', 'main')
  const calls = join(root, 'calls.log')
  const mergeCmd = join(root, 'merge.sh')
  writeFileSync(
    mergeCmd,
    `#!/usr/bin/env bash
echo "$*" >>${JSON.stringify(calls)}
tree="$(git merge-tree --write-tree main refs/heads/agents/x)" || exit 1
git update-ref refs/heads/main "$(git commit-tree "$tree" -p main -p refs/heads/agents/x -m 'merge agents/x')"
echo 'TRAIN_MERGED=agents/x TRAIN_FAILED= TRAIN_CONFLICT= TRAIN_SKIP_KERNEL='
echo 'merge-stream: TRAIN_PASS'
`,
  )
  chmodSync(mergeCmd, 0o755)
  const env: NodeJS.ProcessEnv = {
    ...gitEnv,
    KOVO_GATE_STATE_DIR: stateDir,
    KOVO_MERGE_NO_PUSH: '1',
  }
  delete env.KOVO_STATE_DIR // the runner pins it; the daemon and its queue must both follow KOVO_GATE_STATE_DIR
  const run = (...args: string[]) =>
    spawnSync(process.execPath, [DAEMON, ...args, '--merge-cmd', `bash ${mergeCmd}`], {
      cwd: repo,
      env,
      encoding: 'utf8',
      timeout: 60_000,
    })
  const queueFile = join(stateDir, 'merge-train-queue.json')
  q.enqueueBranch({ branch: 'agents/y', sha: git('rev-parse', 'agents/y') }, { file: queueFile })
  const called = () => (existsSync(calls) ? readFileSync(calls, 'utf8').trim().split('\n') : [])
  return { repo, run, queueFile, called }
}

test('--once --branches --cleanup-worktrees is honored while another ticket is queued', t => {
  const env = setup(t)
  for (const args of [
    ['--once', '--cleanup-worktrees'],
    ['--once', '--queued-only', '--branches', 'agents/x'],
  ]) {
    const r = env.run(...args)
    assert.equal(r.status, 2, `${args.join(' ')} must be a usage error:\n${r.stdout}\n${r.stderr}`)
  }
  assert.deepEqual(env.called(), [], 'usage errors never reach the merge command')

  const r = env.run('--once', '--json', '--branches', 'agents/x', '--cleanup-worktrees')
  assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
  assert.deepEqual(env.called(), ['--train agents/x --remote-gate auto'])
  const pass = JSON.parse(r.stdout.trim().split('\n').at(-1) ?? '{}')
  assert.deepEqual(pass.train.merged, ['agents/x'])
  assert.deepEqual(
    pass.train.cleanup.map((c: { branch: string; ok: boolean }) => [c.branch, c.ok]),
    [['agents/x', true]],
  )
  const ref = spawnSync('git', ['rev-parse', '--verify', '--quiet', 'refs/heads/agents/x'], {
    cwd: env.repo,
  })
  assert.notEqual(ref.status, 0, 'merged branch was cleaned up')
  const y = q
    .readQueue(env.queueFile)
    .entries.find((e: { branch: string }) => e.branch === 'agents/y')
  assert.equal(y.state, 'queued', 'the unrelated queued ticket is left for the consumer')
})
