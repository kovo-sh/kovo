/**
 * Merge train vs an origin whose push protection refuses one branch's landing (a pre-receive hook in a real bare
 * origin). That refusal is a verdict on the landing's content: re-pushing the same commits is refused again every
 * time, so the ticket must spend a re-queue attempt per pass and end `failed` within MAX_ATTEMPTS passes, never be
 * re-queued with its attempt refunded forever. Clean twin: an unreachable origin (transport, no ref status) is a
 * real infra fault and keeps being re-queued without spending an attempt.
 * Hermetic: temp git repo + bare origin, real merge-batch.mjs processes, real queue file via the queue API.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const queue = await import(
  pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', 'merge-train-queue.mjs')).href
)

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'budget-test',
  GIT_AUTHOR_EMAIL: 'budget@test.local',
  GIT_COMMITTER_NAME: 'budget-test',
  GIT_COMMITTER_EMAIL: 'budget@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
const PROTECTION_HOOK = `#!/bin/sh
echo "error: GH013: Repository rule violations found for refs/heads/main." >&2
echo "- GITHUB PUSH PROTECTION: Push cannot contain secrets" >&2
exit 1
`

function tmp(t: TestContext, prefix: string) {
  const d = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(d, { recursive: true, force: true }))
  return d
}

function setup(t: TestContext) {
  const repo = tmp(t, 'kovo-budget-repo-')
  const stateDir = tmp(t, 'kovo-budget-state-')
  const origin = join(tmp(t, 'kovo-budget-origin-'), 'origin.git')
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  git('config', 'maintenance.auto', 'false')
  git('config', 'gc.auto', '0')
  writeFileSync(join(repo, 'README.md'), 'base\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  git('checkout', '-q', '-b', 'b1', 'main')
  writeFileSync(join(repo, 'b1.txt'), 'b1\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'b1')
  const sha = git('rev-parse', 'HEAD')
  git('checkout', '-q', 'main')
  assert.equal(spawnSync('git', ['init', '-q', '--bare', origin], { env: GIT_ENV }).status, 0)
  git('remote', 'add', 'origin', origin)
  git('push', '-q', 'origin', 'main')
  const queueFile = join(stateDir, 'merge-train-queue.json')
  return { repo, stateDir, origin, git, sha, queueFile }
}

function runMergeBatch(t: TestContext, env: ReturnType<typeof setup>) {
  const r = spawnSync(
    process.execPath,
    [
      join(REPO_ROOT, 'scripts', 'merge-batch.mjs'),
      'b1',
      '--push',
      '--remote-gate',
      'off',
      '--no-opus-review',
      '--json',
    ],
    {
      cwd: env.repo,
      encoding: 'utf8',
      timeout: 20_000,
      env: {
        ...GIT_ENV,
        KOVO_MERGE_BATCH_GATE_CMD: 'true',
        KOVO_GATE_STATE_DIR: env.stateDir,
        KOVO_MERGE_LOCK_DIR: join(tmp(t, 'kovo-budget-lock-'), 'merge.lock'),
        KOVO_MERGE_NO_PUSH: '',
      },
    },
  )
  return JSON.parse(r.stdout).results as { branch: string; status: string; outcome: string }[]
}

/** Drive the queue like the train consumer: claim -> merge-batch --push -> applyBatchResults, until settled. */
function drainPasses(t: TestContext, env: ReturnType<typeof setup>, passes: number) {
  const qenv = { ...process.env, KOVO_GATE_STATE_DIR: env.stateDir }
  queue.enqueueBranch({ branch: 'b1', sha: env.sha }, { file: env.queueFile, env: qenv })
  const rows: { status: string; outcome: string }[] = []
  for (let i = 0; i < passes; i++) {
    const claimed = queue.dequeueReadyBatch({ file: env.queueFile, env: qenv })
    if (!claimed.length) break
    const results = runMergeBatch(t, env)
    rows.push(results[0]!)
    queue.applyBatchResults(claimed, results, {
      file: env.queueFile,
      mainSha: env.git('rev-parse', 'main'),
    })
  }
  const entry = queue
    .readQueue(env.queueFile)
    .entries.find((e: { branch: string }) => e.branch === 'b1')
  return { rows, entry }
}

describe(
  'merge train: push-protection refusal spends the re-queue budget',
  { concurrency: true },
  () => {
    test('a landing origin push protection refuses every pass ends failed within MAX_ATTEMPTS', t => {
      const env = setup(t)
      const hook = join(env.origin, 'hooks', 'pre-receive')
      writeFileSync(hook, PROTECTION_HOOK)
      chmodSync(hook, 0o755)
      const { rows, entry } = drainPasses(t, env, queue.MAX_ATTEMPTS)
      assert.ok(rows.length >= 1 && rows.every(r => r.status === 'FF_FAILED'), JSON.stringify(rows))
      assert.equal(
        entry.state,
        'failed',
        `push_protection refusal re-queued with attempt refunded (attempts=${entry.attempts}, rows=${JSON.stringify(rows)})`,
      )
    })

    test('clean twin: an unreachable origin (transport) stays an infra fault, re-queued without spending', t => {
      const env = setup(t)
      env.git('remote', 'set-url', 'origin', join(env.stateDir, 'no-such-origin.git'))
      const { rows, entry } = drainPasses(t, env, 2)
      assert.equal(rows.length, 2)
      assert.ok(
        rows.every(r => r.status === 'FF_FAILED' && r.outcome === 'infra_fault'),
        JSON.stringify(rows),
      )
      assert.equal(entry.state, 'queued')
      assert.equal(entry.attempts, 0)
    })
  },
)
