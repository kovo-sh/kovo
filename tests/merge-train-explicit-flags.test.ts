/**
 * What an operator typed is what the merge train runs. An explicit `--no-push` survives KOVO_MERGE_AUTO_PUSH=1 through
 * every merge-batch child the train spawns, a gate placement the train cannot honor is refused instead of run as
 * `auto`, and the queue CLI refuses a flag it does not know instead of dropping it with the next argument.
 * Real process: the consumer, the fast lane and merge-batch land on a scratch repo with a bare origin; only the gate
 * command is a stub.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'

const SCRIPTS = join(resolve(dirname(fileURLToPath(import.meta.url)), '..'), 'scripts')
const load = (rel: string) => import(pathToFileURL(join(SCRIPTS, rel)).href)
const { enqueueBranch } = await load('lib/merge-train-queue-store.mts')
const { batchLandingArgs, resolveBatchPush } = await load('lib/merge-batch-ticket-landing.mts')
const { computeVelocity } = await load('velocity-gate.mjs')
const DAEMON = 'merge-queue-daemon.mjs'
const QUEUE_CLI = 'lib/merge-train-queue.mjs'
const BRANCH = 'agents/app-a'

/** `main` checked out with one branch ready to land, a bare origin, and KOVO_MERGE_AUTO_PUSH=1 in the environment. */
function rig(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-explicit-flags-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const [repo, origin, state] = ['repo', 'origin.git', 'state'].map(d => join(root, d))
  mkdirSync(repo!)
  seedThisHostTrainRecord(state!)
  const env: NodeJS.ProcessEnv = {
    ...Object.fromEntries(
      Object.entries(process.env).filter(([k]) => !/^(?:_?KOVO_|GIT_|NODE_TEST)/.test(k)),
    ),
    HOME: root,
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    KOVO_TMPDIR: join(root, 'tmp'),
    KOVO_COMPUTE_POOL: JSON.stringify({ nodes: ['local'] }),
    KOVO_POOL_LEASES_PATH: join(root, 'pool-leases.json'),
    KOVO_MERGE_BATCH_GATE_CMD: 'true',
    KOVO_MERGE_AUTO_PUSH: '1',
    KOVO_NO_OPUS_REVIEW: '1',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_AUTHOR_NAME: 't',
    GIT_AUTHOR_EMAIL: 't@example.invalid',
    GIT_COMMITTER_NAME: 't',
    GIT_COMMITTER_EMAIL: 't@example.invalid',
  }
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, env, encoding: 'utf8' })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  git('commit', '-q', '--allow-empty', '-m', 'base')
  git('checkout', '-q', '-b', BRANCH)
  writeFileSync(join(repo!, 'note.md'), 'note\n')
  git('add', '.')
  git('commit', '-q', '-m', 'note')
  const sha = git('rev-parse', 'HEAD')
  git('checkout', '-q', 'main')
  git('clone', '-q', '--bare', repo!, origin!)
  git('remote', 'add', 'origin', origin!)
  const base = git('rev-parse', 'main')
  const queue = join(state!, 'merge-train-queue.json')
  const run = (script: string, ...args: string[]) => {
    const r = spawnSync(process.execPath, [join(SCRIPTS, script), ...args], {
      ...{ cwd: repo, env, encoding: 'utf8' },
    })
    return { status: r.status, stderr: r.stderr, ctx: `${r.stdout}\n${r.stderr}` }
  }
  return {
    ...{ repo: repo!, env, sha, base, queue, run },
    enqueue: () => enqueueBranch({ branch: BRANCH, sha, nonKernel: true }, { file: queue, env }),
    main: () => git('rev-parse', 'main'),
    originMain: () => git('ls-remote', origin!, 'refs/heads/main').split('\t')[0],
  }
}

const LANDINGS = {
  'the queue consumer': [DAEMON, '--drain', '--remote-gate', 'local'],
  'the fast lane': [DAEMON, '--fast-lane', BRANCH, '--remote-gate', 'local'],
  'merge-batch itself': ['merge-batch.mjs', BRANCH, '--remote-gate', 'off'],
} as const

for (const [who, [script, ...args]] of Object.entries(LANDINGS))
  for (const flag of ['--no-push', '--push'] as const)
    test(`${who} with ${flag} lands, and origin ${flag === '--push' ? 'follows' : 'never moves'}`, t => {
      const r = rig(t)
      r.enqueue()
      const { ctx } = r.run(script, ...args, flag)
      assert.equal(r.main(), r.sha, ctx)
      assert.equal(r.originMain(), flag === '--push' ? r.sha : r.base, ctx)
    })

test('push precedence: the kill switch, then the flag, then the opt-in', () => {
  const [auto, never] = [{ KOVO_MERGE_AUTO_PUSH: '1' }, { KOVO_MERGE_NO_PUSH: '1' }]
  const rows = [undefined, null, false, true].map(flag => [
    resolveBatchPush(flag, {}),
    resolveBatchPush(flag, auto),
    resolveBatchPush(flag, { ...auto, ...never }),
  ])
  assert.deepEqual(rows, [
    [false, true, false],
    [false, true, false],
    [false, false, false],
    [true, true, false],
  ])
  assert.deepEqual(batchLandingArgs({ remoteGate: 'local', push: null }), ['--remote-gate', 'off'])
})

test('a gate placement the train cannot honor is refused, never run as auto', t => {
  const r = rig(t)
  r.enqueue()
  for (const value of ['node-a', 'off']) {
    const { status, stderr } = r.run(DAEMON, '--drain', '--remote-gate', value)
    assert.equal(status, 2, stderr)
    assert.ok(stderr.includes(`invalid --remote-gate '${value}'`), stderr)
  }
  assert.equal(r.main(), r.base, 'nothing landed')
})

test("a gate host exported for merge-stream.sh is not the train's: a consumer that inherits it still lands", t => {
  const r = rig(t)
  r.enqueue()
  r.env.KOVO_MERGE_REMOTE_GATE = 'node-a'
  const { status, ctx } = r.run(DAEMON, '--once', '--queued-only', '--no-push')
  assert.equal(status, 0, ctx)
  assert.equal(r.main(), r.sha, ctx)
})

test('the queue CLI refuses an unknown flag or a missing value and leaves the queue alone', t => {
  const r = rig(t)
  const enqueue = ['enqueue', '--branch', BRANCH]
  for (const [args, message] of [
    [[...enqueue, '--prioritty', 'critical'], 'unknown flag: --prioritty'],
    [['status', '--bogus', 'x'], 'unknown flag: --bogus'],
    [[...enqueue, '--sha'], '--sha requires a value'],
    [[...enqueue, '--sha', '--skip-check'], '--sha requires a value'],
  ] as const) {
    const { status, stderr } = r.run(QUEUE_CLI, ...args)
    assert.deepEqual([status, stderr.trim()], [2, `merge-train-queue: ${message}`])
  }
  assert.equal(existsSync(r.queue), false)
})

test('the velocity gate reads landings from the gate dir when KOVO_STATE_DIR points elsewhere', t => {
  const home = mkdtempSync(join(tmpdir(), 'kovo-velocity-dirs-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const logs = join(home, '.config', 'kovo', 'merge-logs')
  mkdirSync(logs, { recursive: true })
  for (const n of [1, 2, 3])
    writeFileSync(
      join(logs, `merge-batch-${n}.log`),
      `LANDING_TIMING group=1 sha=${'a'.repeat(39)}${n} total=190.0 phases=preflight:90.0,gate:100.0 detail=push:1.0 branches=agents/x\n`,
    )
  const none = join(home, 'none')
  const { metrics, tripped } = computeVelocity({
    env: { HOME: home, KOVO_STATE_DIR: join(home, 'elsewhere') },
    ...{ skipGh: true, workerLogsDir: none, timingsFile: none, redLock: none },
  })
  assert.equal(metrics.merge_overhead_median_sec.sampleCount, 3)
  assert.deepEqual(
    tripped.map((x: { id: string }) => x.id),
    ['merge_overhead_median_sec'],
  )
})
