/**
 * Merge train vs an origin whose push protection refuses a GROUP landing because ONE member's commit trips it
 * (a pre-receive hook in a real bare origin refusing any tip that contains `leaked.txt`). The refusal is a verdict on
 * one member's content: the innocent co-batched member must be isolated (land solo) and never spend its re-queue
 * budget to the end alongside the offender. Clean twin: a batch with no offending member lands whole.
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
  GIT_AUTHOR_NAME: 'group-blame-test',
  GIT_AUTHOR_EMAIL: 'group-blame@test.local',
  GIT_COMMITTER_NAME: 'group-blame-test',
  GIT_COMMITTER_EMAIL: 'group-blame@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
// Refuses only a pushed tip whose tree carries the benign canary file `leaked.txt`.
const PROTECTION_HOOK = `#!/bin/sh
while read old new ref; do
  if git cat-file -e "$new:leaked.txt" 2>/dev/null; then
    echo "error: GH013: Repository rule violations found for $ref." >&2
    echo "- GITHUB PUSH PROTECTION: Push cannot contain secrets" >&2
    exit 1
  fi
done
exit 0
`

function tmp(t: TestContext, prefix: string) {
  const d = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(d, { recursive: true, force: true }))
  return d
}

function setup(t: TestContext, files: Record<string, string>) {
  const repo = tmp(t, 'kovo-gblame-repo-')
  const stateDir = tmp(t, 'kovo-gblame-state-')
  const origin = join(tmp(t, 'kovo-gblame-origin-'), 'origin.git')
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
  const shas: Record<string, string> = {}
  for (const [branch, file] of Object.entries(files)) {
    git('checkout', '-q', '-b', branch, 'main')
    writeFileSync(join(repo, file), `${branch}\n`)
    git('add', '-A')
    git('commit', '-q', '-m', branch)
    shas[branch] = git('rev-parse', 'HEAD')
    git('checkout', '-q', 'main')
  }
  assert.equal(spawnSync('git', ['init', '-q', '--bare', origin], { env: GIT_ENV }).status, 0)
  git('remote', 'add', 'origin', origin)
  git('push', '-q', 'origin', 'main')
  const hook = join(origin, 'hooks', 'pre-receive')
  writeFileSync(hook, PROTECTION_HOOK)
  chmodSync(hook, 0o755)
  return { repo, stateDir, origin, git, shas, queueFile: join(stateDir, 'merge-train-queue.json') }
}

type Env = ReturnType<typeof setup>
type Row = { branch: string; status: string; outcome: string }

function runMergeBatch(t: TestContext, env: Env, branches: string[]) {
  const r = spawnSync(
    process.execPath,
    [
      join(REPO_ROOT, 'scripts', 'merge-batch.mjs'),
      ...branches,
      '--push',
      '--remote-gate',
      'off',
      '--no-opus-review',
      '--json',
    ],
    {
      cwd: env.repo,
      encoding: 'utf8',
      timeout: 30_000,
      env: {
        ...GIT_ENV,
        KOVO_MERGE_BATCH_GATE_CMD: 'true',
        KOVO_GATE_STATE_DIR: env.stateDir,
        KOVO_MERGE_LOCK_DIR: join(tmp(t, 'kovo-gblame-lock-'), 'merge.lock'),
        KOVO_MERGE_NO_PUSH: '',
      },
    },
  )
  assert.ok(r.stdout, `merge-batch produced no JSON: ${r.stderr}`)
  return JSON.parse(r.stdout).results as Row[]
}

/** Drive the queue like the train consumer: claim -> merge-batch --push -> applyBatchResults, until settled. */
function drainPasses(t: TestContext, env: Env, passes: number) {
  const qenv = { ...process.env, KOVO_GATE_STATE_DIR: env.stateDir }
  for (const [branch, sha] of Object.entries(env.shas))
    queue.enqueueBranch({ branch, sha }, { file: env.queueFile, env: qenv })
  const passRows: Row[][] = []
  for (let i = 0; i < passes; i++) {
    const claimed = queue.dequeueReadyBatch({ file: env.queueFile, env: qenv })
    if (!claimed.length) break
    const results = runMergeBatch(
      t,
      env,
      claimed.map((e: { branch: string }) => e.branch),
    )
    passRows.push(results)
    queue.applyBatchResults(claimed, results, {
      file: env.queueFile,
      mainSha: env.git('rev-parse', 'main'),
    })
  }
  const entries = queue.readQueue(env.queueFile).entries as {
    branch: string
    state: string
    attempts: number
  }[]
  const originMain = spawnSync('git', ['--git-dir', env.origin, 'ls-tree', '--name-only', 'main'], {
    encoding: 'utf8',
  }).stdout
  return { passRows, entries, originFiles: originMain.split('\n').filter(Boolean) }
}

describe(
  'merge train: push-protection refusal of a group landing isolates the offending member',
  { concurrency: true },
  () => {
    test('the innocent co-batched member lands; only the offender spends its budget', t => {
      const env = setup(t, { innocent: 'innocent.txt', offender: 'leaked.txt' })
      const { passRows, entries, originFiles } = drainPasses(t, env, queue.MAX_ATTEMPTS + 1)
      const trace = JSON.stringify({ passRows, entries })
      const innocent = entries.find(e => e.branch === 'innocent')
      assert.notEqual(
        innocent?.state,
        'failed',
        `innocent member blamed for co-member's push-protection refusal: ${trace}`,
      )
      assert.ok(
        originFiles.includes('innocent.txt'),
        `innocent member never landed on origin: ${trace}`,
      )
      assert.ok(!originFiles.includes('leaked.txt'), `offending content reached origin: ${trace}`)
      assert.equal(entries.find(e => e.branch === 'offender')?.state, 'failed', trace)
    })

    test('clean twin: a group with no offending member lands whole in one pass', t => {
      const env = setup(t, { first: 'first.txt', second: 'second.txt' })
      const { passRows, originFiles } = drainPasses(t, env, 1)
      assert.deepEqual(
        passRows[0]?.map(r => r.status).sort(),
        ['MERGED', 'MERGED'],
        JSON.stringify(passRows),
      )
      assert.ok(originFiles.includes('first.txt') && originFiles.includes('second.txt'))
    })
  },
)
