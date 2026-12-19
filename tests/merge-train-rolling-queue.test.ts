/**
 * scripts/lib/merge-train-queue.mjs — single rolling merge-train queue + its merge-batch / red-lock wiring.
 * Hermetic: temp git repos, injected gate / Opus review, stub `gh`; no network, no worker-gate.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawn, spawnSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { landedAwareRelease } from '../scripts/lib/merge-train-settle.mts'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const LIB = join(REPO_ROOT, 'scripts', 'lib', 'merge-train-queue.mjs')
const q = await import(pathToFileURL(LIB).href)
const mb = await import(pathToFileURL(join(REPO_ROOT, 'scripts', 'merge-batch.mjs')).href)

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'mtq-test',
  GIT_AUTHOR_EMAIL: 'mtq@test.local',
  GIT_COMMITTER_NAME: 'mtq-test',
  GIT_COMMITTER_EMAIL: 'mtq@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
  // Spawned `enqueue` CLIs run the pre-enqueue check: pin it local (a loaded host would place it on a pool node).
  KOVO_POOL_OFF: '1',
}
const REVIEWER = 'claude-opus-5-5'
const fakeSha = (i: number) => i.toString(16).padStart(40, 'a')

function tmp(t: TestContext, prefix: string) {
  const d = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(d, { recursive: true, force: true }))
  return d
}

function setupRepo(t: TestContext, branches: string[]) {
  const repo = tmp(t, 'kovo-mtq-repo-')
  const stateDir = tmp(t, 'kovo-mtq-state-')
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (file: string, body: string) => {
    mkdirSync(dirname(join(repo, file)), { recursive: true })
    writeFileSync(join(repo, file), body)
    git('add', '-A')
    git('commit', '-q', '-m', `touch ${file}`)
    return git('rev-parse', 'HEAD')
  }
  git('init', '-q', '-b', 'main')
  commit('README.md', 'base\n')
  commit('scripts/kernel-manifest.json', '{"version":1,"files":["src/server/kernel/example.ts"]}\n')
  for (const b of branches) {
    git('checkout', '-q', '-b', b, 'main')
    commit(`${b}.txt`, b)
  }
  git('checkout', '-q', 'main')
  const file = join(stateDir, 'merge-train-queue.json')
  const head = (ref: string) => git('rev-parse', ref)
  const note = (sha: string, fields: Record<string, string>) =>
    git(
      'notes',
      `--ref=${q.PREMERGE_NOTES_REF}`,
      'add',
      '-f',
      '-m',
      q.formatPremergeReviewNote(fields),
      sha,
    )
  return { repo, stateDir, file, git, commit, head, note }
}

const okKernel = () => ({ ok: true })

/** Run `script` (ESM, `lib` bound to the queue module) in N concurrent node processes. */
function runConcurrent(n: number, script: (i: number) => string): Promise<string[]> {
  return Promise.all(
    Array.from(
      { length: n },
      (_, i) =>
        new Promise<string>((res, rej) => {
          const src = `const lib = await import(${JSON.stringify(pathToFileURL(LIB).href)});\n${script(i)}`
          const c = spawn(process.execPath, ['--input-type=module', '-e', src], {
            stdio: ['ignore', 'pipe', 'pipe'],
          })
          let out = ''
          let err = ''
          c.stdout.on('data', d => {
            out += d
          })
          c.stderr.on('data', d => {
            err += d
          })
          c.on('close', code =>
            code === 0 ? res(out.trim()) : rej(new Error(`child ${i} rc=${code}: ${err}`)),
          )
        }),
    ),
  )
}

describe('merge-train queue: atomic concurrent producers / consumers', () => {
  test('concurrent enqueue from 6 processes loses no ticket and never tears the file', async t => {
    const file = join(tmp(t, 'kovo-mtq-c-'), 'merge-train-queue.json')
    await runConcurrent(
      6,
      i =>
        `for (let k = 0; k < 5; k++) lib.enqueueBranch({ branch: 'agents/p${i}-' + k, sha: '${'b'.repeat(38)}${i}' + k }, { file: ${JSON.stringify(file)} })`,
    )
    const data = q.readQueue(file)
    assert.equal(data.entries.length, 30)
    assert.ok(data.entries.every((e: { state: string }) => e.state === 'queued'))
  })

  test('concurrent dequeue claims every ticket exactly once', async t => {
    const file = join(tmp(t, 'kovo-mtq-d-'), 'merge-train-queue.json')
    for (let i = 0; i < 20; i++)
      q.enqueueBranch({ branch: `agents/s${i}`, sha: fakeSha(i) }, { file })
    // Claims are owned by this (live) test process so no consumer reclaims a sibling's claim as dead.
    const outs = await runConcurrent(
      4,
      () =>
        `console.log(JSON.stringify(lib.dequeueReadyBatch({ file: ${JSON.stringify(file)}, max: 7, claimant: ${process.pid}, soloSlots: 4 }).map((e) => e.branch)))`,
    )
    const claimed = outs.flatMap(o => JSON.parse(o) as string[])
    assert.equal(claimed.length, 20)
    assert.equal(new Set(claimed).size, 20)
    assert.equal(q.dequeueReadyBatch({ file }).length, 0)
  })

  test('same-head re-enqueue is idempotent; a failed head stays failed until the branch moves', t => {
    const file = join(tmp(t, 'kovo-mtq-i-'), 'merge-train-queue.json')
    q.enqueueBranch(
      { branch: 'agents/x', sha: fakeSha(1), stream: 'x-stream', preflightVerified: true },
      { file },
    )
    assert.equal(q.enqueueBranch({ branch: 'agents/x', sha: fakeSha(1) }, { file }).enqueued, false)
    const [c] = q.dequeueReadyBatch({ file })
    assert.equal(c.stream, 'x-stream')
    assert.equal(c.preflightVerified, true)
    assert.equal(q.markFailed('agents/x', fakeSha(1), { file, status: 'GATE_FAILED' }), true)
    q.enqueueBranch({ branch: 'agents/x', sha: fakeSha(1) }, { file })
    assert.equal(q.dequeueReadyBatch({ file }).length, 0)
    q.enqueueBranch({ branch: 'agents/x', sha: fakeSha(2) }, { file })
    assert.deepEqual(
      q.dequeueReadyBatch({ file }).map((e: { sha: string }) => e.sha),
      [fakeSha(2)],
    )
  })

  test('fix-on-sight: a failed (branch, sha) re-queues only once main has advanced', t => {
    const file = join(tmp(t, 'kovo-mtq-m-'), 'merge-train-queue.json')
    const ticket = (mainSha: string) => ({ branch: 'agents/f', sha: fakeSha(7), mainSha })
    q.enqueueBranch(ticket(fakeSha(100)), { file })
    const claimed = q.dequeueReadyBatch({ file })
    const s = q.applyBatchResults(claimed, [{ branch: 'agents/f', status: 'GATE_FAILED' }], {
      file,
      mainSha: fakeSha(100),
    })
    assert.deepEqual(s.failed, ['agents/f'])
    assert.equal(q.readQueue(file).entries[0].failedMainSha, fakeSha(100))
    const same = q.enqueueBranch(ticket(fakeSha(100)), { file })
    assert.equal(same.enqueued, false)
    assert.equal(same.state, 'failed')
    assert.equal(q.dequeueReadyBatch({ file }).length, 0)
    const moved = q.enqueueBranch(ticket(fakeSha(101)), { file })
    assert.equal(moved.enqueued, true)
    assert.equal(moved.state, 'queued')
    assert.equal(moved.attempts, 0)
    assert.equal(moved.failedMainSha, null)
    assert.deepEqual(
      q.dequeueReadyBatch({ file }).map((e: { sha: string }) => e.sha),
      [fakeSha(7)],
    )
    assert.equal(q.markFailed('agents/f', fakeSha(7), { file, mainSha: fakeSha(101) }), true)
    assert.equal(q.enqueueBranch(ticket(fakeSha(101)), { file }).state, 'failed')
  })

  test('fix-on-sight CLI: `enqueue` re-arms a failed ticket only after real main advances', t => {
    const env = setupRepo(t, ['agents/cli'])
    const run = () =>
      spawnSync(process.execPath, [LIB, 'enqueue', '--branch', 'agents/cli', '--repo', env.repo], {
        encoding: 'utf8',
        env: {
          ...GIT_ENV,
          KOVO_STATE_DIR: seedThisHostTrainRecord(env.stateDir),
          KOVO_POOL_OFF: '1',
        },
      })
    const enqueue = () => {
      const r = run()
      assert.equal(r.status, 0, r.stderr)
      return JSON.parse(r.stdout)
    }
    assert.equal(enqueue().state, 'queued')
    assert.equal(q.dequeueReadyBatch({ file: env.file }).length, 1)
    q.markFailed('agents/cli', env.head('agents/cli'), {
      file: env.file,
      mainSha: env.head('main'),
    })
    const same = run() // same branch sha + same main stays failed, and the CLI says so (never a silent no-op)
    assert.equal(same.status, 1, same.stdout)
    assert.match(same.stderr, /ENQUEUE_REFUSED_NOT_REARMED branch=agents\/cli .*state=failed/)
    assert.equal(q.readQueue(env.file).entries[0].state, 'failed')
    env.commit('base-fix.txt', 'fix\n')
    const rearmed = enqueue()
    assert.equal(rearmed.state, 'queued', 'advanced main re-queues the stale failure')
    assert.equal(rearmed.sha, env.head('agents/cli'))
  })

  test('SHA-guarded settlement + requeue budget + dead-consumer reclaim', t => {
    const file = join(tmp(t, 'kovo-mtq-g-'), 'merge-train-queue.json')
    q.enqueueBranch({ branch: 'agents/a', sha: fakeSha(1) }, { file })
    q.enqueueBranch({ branch: 'agents/b', sha: fakeSha(2) }, { file })
    const claimed = q.dequeueReadyBatch({ file })
    q.enqueueBranch({ branch: 'agents/a', sha: fakeSha(3) }, { file }) // new head arrives while in flight
    const s = q.applyBatchResults(
      claimed,
      [
        { branch: 'agents/a', status: 'MERGED' },
        { branch: 'agents/b', status: 'CONFLICT_DEFERRED' },
      ],
      { file },
    )
    assert.deepEqual(s, { landed: [], requeued: ['agents/b'], failed: [], stale: ['agents/a'] })
    for (let i = 0; i < q.MAX_ATTEMPTS; i++) {
      const c = q.dequeueReadyBatch({ file })
      q.applyBatchResults(
        c,
        [
          { branch: 'agents/a', status: 'BLOCKED_RED_MAIN' },
          { branch: 'agents/b', status: 'BASE_MOVED' },
        ],
        { file },
      )
    }
    const b = q.readQueue(file).entries.find((e: { branch: string }) => e.branch === 'agents/b')
    assert.equal(b.state, 'failed')
    assert.match(b.reason, /budget exhausted/)
    q.dequeueReadyBatch({ file, claimant: 2 ** 22 + 7 }) // a consumer pid that is not alive
    assert.deepEqual(
      q.dequeueReadyBatch({ file }).map((e: { branch: string }) => e.branch),
      ['agents/a'],
    )
  })
})

describe('merge-train queue: rolling drain through merge-batch runQueuedBatch', () => {
  for (const validNote of [true, false]) {
    test(`a DAG ticket shares a batch with a legacy ticket and still gets the post-merge review (valid note: ${validNote})`, async t => {
      const env = setupRepo(t, ['agents/dag', 'agents/legacy'])
      const dagSha = env.head('agents/dag')
      const legacySha = env.head('agents/legacy')
      q.enqueueBranch(
        { branch: 'agents/dag', sha: dagSha, skipPreflightReview: true },
        { file: env.file },
      )
      q.enqueueBranch(
        { branch: 'agents/legacy', sha: legacySha, preflightVerified: true },
        { file: env.file },
      )
      env.note(legacySha, {
        tree: env.git('rev-parse', 'agents/legacy^{tree}'),
        base: validNote ? env.head('main') : legacySha,
        reviewer: REVIEWER,
      })
      let reviews = 0
      const s = await mb.runQueuedBatch(
        { repo: env.repo, stateDir: env.stateDir, remoteGate: 'off' },
        {
          gate: async () => ({ ok: true }),
          kernelReview: okKernel,
          postMergeReview: () => {
            reviews++
            return { started: true }
          },
          skipSync: true,
        },
        { file: env.file },
      )
      assert.deepEqual(s.merged, ['agents/dag', 'agents/legacy'])
      assert.equal(s.gateCalls, 1)
      // The DAG ticket has no premerge note, so the landed range is reviewed either way.
      assert.equal(reviews, 1)
    })
  }

  test('a post-push settle error is deferred: ticket lands, post-merge review still runs', async t => {
    const env = setupRepo(t, ['agents/a'])
    q.enqueueBranch({ branch: 'agents/a', sha: env.head('agents/a') }, { file: env.file })
    const lines: string[] = []
    let throws = 1
    let reviews = 0
    const s = await mb.runQueuedBatch(
      { repo: env.repo, stateDir: env.stateDir, remoteGate: 'off' },
      {
        gate: async () => ({ ok: true }),
        kernelReview: okKernel,
        postMergeReview: () => {
          reviews++
          return { started: true }
        },
        skipSync: true,
        settle: {
          markLanded: (...a: unknown[]) => {
            if (throws-- > 0) throw new Error('queue lock busy')
            return q.markLanded(...a)
          },
          log: (l: string) => lines.push(l),
        },
      },
      { file: env.file },
    )
    assert.deepEqual(s.merged, ['agents/a'])
    assert.equal(reviews, 1)
    assert.ok(
      lines.some(l => /^QUEUE_SETTLE_DEFERRED branch=agents\/a .*queue lock busy/.test(l)),
      lines.join('\n'),
    )
    const e = q.readQueue(env.file).entries.find((x: { branch: string }) => x.branch === 'agents/a')
    assert.equal(e.state, 'landed', 'cycle-end applyBatchResults settles the deferred ticket')
  })

  test('a throw after landing never re-queues a claim already contained in main', async t => {
    const env = setupRepo(t, ['agents/a', 'agents/b'])
    for (const b of ['agents/a', 'agents/b'])
      q.enqueueBranch({ branch: b, sha: env.head(b) }, { file: env.file })
    const lines: string[] = []
    await assert.rejects(
      mb.runQueuedBatch(
        { repo: env.repo, stateDir: env.stateDir, remoteGate: 'off' },
        {
          gate: async () => ({ ok: true }),
          skipSync: true,
          settle: { log: (l: string) => lines.push(l) },
          speculative: {
            runMergeBatch: async () => {
              env.git('merge', '-q', '--ff-only', 'agents/a') // landed, then the pass crashes
              throw new Error('post-push crash')
            },
          },
        },
        { file: env.file },
      ),
      /post-push crash/,
    )
    const state = (b: string) =>
      q.readQueue(env.file).entries.find((x: { branch: string }) => x.branch === b).state
    assert.equal(state('agents/a'), 'landed')
    assert.equal(state('agents/b'), 'queued')
    assert.ok(
      lines.some(l => l.startsWith('QUEUE_RELEASE_LANDED branch=agents/a ')),
      lines.join('\n'),
    )
  })

  test('one gate per batch; a branch arriving mid-gate lands in the same cycle (pipeline stays open)', async t => {
    const env = setupRepo(t, ['agents/a', 'agents/b', 'agents/late'])
    for (const b of ['agents/a', 'agents/b'])
      q.enqueueBranch({ branch: b, sha: env.head(b) }, { file: env.file })
    let gates = 0
    const gate = async () => {
      gates += 1
      if (gates === 1)
        q.enqueueBranch({ branch: 'agents/late', sha: env.head('agents/late') }, { file: env.file })
      return { ok: true, host: 'mock' }
    }
    const runCycle = () =>
      mb.runQueuedBatch(
        {
          base: 'main',
          repo: env.repo,
          remoteGate: 'off',
          stateDir: env.stateDir,
          opusReview: false,
        },
        { gate, kernelReview: okKernel, skipSync: true },
        { file: env.file },
      )
    const r = await q.drainRollingTrain(
      { base: 'main' },
      {
        file: env.file,
        lockPath: join(env.stateDir, 'merge-queue.lock'),
        redLock: join(env.stateDir, 'main-red.lock'),
        stopped: () => false,
        runCycle: async () => {
          const s = await runCycle()
          return { dequeued: s.queue.dequeued, merged: s.merged, queue: s.queue }
        },
      },
    )
    assert.equal(r.status, 'DRAINED')
    assert.deepEqual(
      r.cycles.map((c: { dequeued: number }) => c.dequeued),
      [3],
    )
    assert.equal(gates, 2)
    for (const b of ['agents/a', 'agents/b', 'agents/late']) {
      assert.equal(
        spawnSync('git', ['merge-base', '--is-ancestor', env.head(b), 'main'], { cwd: env.repo })
          .status,
        0,
        b,
      )
    }
    assert.ok(q.readQueue(env.file).entries.every((e: { state: string }) => e.state === 'landed'))
  })

  test('drain stops at main-red.lock and surfaces its structured diagnostics', async t => {
    const stateDir = tmp(t, 'kovo-mtq-r-')
    const redLock = join(stateDir, 'main-red.lock')
    writeFileSync(
      redLock,
      'locked_at=x\nreason=CI verify.yml run #9 concluded failure on main\nfailed_jobs=unit > test\nfailed_tests=tests/a.test.ts\n',
    )
    let cycles = 0
    const r = await q.drainRollingTrain(
      { base: 'main' },
      {
        file: join(stateDir, 'q.json'),
        lockPath: join(stateDir, 'l'),
        redLock,
        stopped: () => false,
        runCycle: async () => {
          cycles += 1
          return { dequeued: 0 }
        },
      },
    )
    assert.equal(r.status, 'BLOCKED_RED_LOCK')
    assert.equal(cycles, 0)
    assert.match(r.redLock, /failed_jobs=unit > test; failed_tests=tests\/a\.test\.ts/)
  })
})

describe('merge-batch: tree-SHA-bound premerge Opus review note skips the post-merge review', () => {
  async function reviewCalls(
    t: TestContext,
    stamp: (env: ReturnType<typeof setupRepo>) => void,
    extra = {},
  ) {
    const env = setupRepo(t, ['agents/r'])
    const prevKill = process.env.KOVO_NO_OPUS_REVIEW
    delete process.env.KOVO_NO_OPUS_REVIEW // these cases assert whether the post-merge review starts at all
    t.after(() => {
      if (prevKill !== undefined) process.env.KOVO_NO_OPUS_REVIEW = prevKill
    })
    stamp(env)
    let reviews = 0
    let gates = 0
    const s = await mb.runMergeBatch(
      {
        repo: env.repo,
        branches: ['agents/r'],
        base: 'main',
        remoteGate: 'off',
        stateDir: env.stateDir,
        ...extra,
      },
      {
        kernelReview: okKernel,
        skipSync: true,
        gate: async () => {
          gates += 1
          return { ok: true }
        },
        postMergeReview: () => {
          reviews += 1
          return { started: true }
        },
      },
    )
    assert.deepEqual(s.merged, ['agents/r'])
    assert.equal(gates, 1, 'the merged-tree gate always runs')
    return reviews
  }
  const tree = (env: ReturnType<typeof setupRepo>, ref: string) =>
    env.git('rev-parse', `${ref}^{tree}`)

  test('fresh note bound to exact tree + base skips only the post-merge seam review', async t => {
    const n = await reviewCalls(t, env =>
      env.note(env.head('agents/r'), {
        tree: tree(env, 'agents/r'),
        base: env.head('main'),
        reviewer: REVIEWER,
      }),
    )
    assert.equal(n, 0)
  })

  for (const [name, mk] of [
    [
      'tampered tree SHA',
      (env: ReturnType<typeof setupRepo>) => ({
        tree: tree(env, 'main'),
        base: env.head('main'),
        reviewer: REVIEWER,
      }),
    ],
    [
      'moved base SHA',
      (env: ReturnType<typeof setupRepo>) => ({
        tree: tree(env, 'agents/r'),
        base: env.head('agents/r'),
        reviewer: REVIEWER,
      }),
    ],
    [
      'placeholder reviewer',
      (env: ReturnType<typeof setupRepo>) => ({
        tree: tree(env, 'agents/r'),
        base: env.head('main'),
        reviewer: 'tbd',
      }),
    ],
    [
      'non-PASS verdict',
      (env: ReturnType<typeof setupRepo>) => ({
        verdict: 'BLOCK',
        tree: tree(env, 'agents/r'),
        base: env.head('main'),
        reviewer: REVIEWER,
      }),
    ],
  ] as const) {
    test(`${name} -> full review runs (fail-closed)`, async t => {
      assert.equal(await reviewCalls(t, env => env.note(env.head('agents/r'), mk(env))), 1)
    })
  }

  test('ticket opusReviewSha naming an older head -> full review even with a valid note', async t => {
    const n = await reviewCalls(
      t,
      env =>
        env.note(env.head('agents/r'), {
          tree: tree(env, 'agents/r'),
          base: env.head('main'),
          reviewer: REVIEWER,
        }),
      { opusReviewShas: { 'agents/r': fakeSha(9) } },
    )
    assert.equal(n, 1)
  })
})

describe('main-red.lock structured diagnostics', () => {
  const JOBS = JSON.stringify({
    jobs: [
      {
        name: 'unit',
        conclusion: 'failure',
        steps: [
          { name: 'setup', conclusion: 'success' },
          { name: 'node --test', conclusion: 'failure' },
        ],
      },
      { name: 'lint', conclusion: 'success', steps: [] },
    ],
  })
  // A run-fast-tests failure tail: only the runner's FAIL verdicts name failing files, never timing lines.
  const LOG = [
    'Fast-test summary (61s): 40/41 files passed, 1 failed (2/3 cases passed)',
    'GATE_FILE_MS {"tests/merge-train-rolling-queue.test.ts":812,"tests/passing.test.ts":90}',
    '  FAIL tests/merge-train-rolling-queue.test.ts (1 unlisted / 3 cases, 812ms) — queue drains',
    '    - [unlisted] queue drains, under load',
    '      at file:///w/tests/stack-frame-only.test.ts:10:3',
  ]
    .map(m => `unit\tnode --test\t2026-12-07T10:00:00.0000000Z ${m}`)
    .join('\n')

  test('jobs + failed log -> failed_jobs / failed_tests fields that round-trip through parseRedLock', () => {
    const run = (_bin: string, args: string[]) => ({
      status: 0,
      stdout: args.includes('--json') ? JOBS : LOG,
    })
    const diag = q.diagnoseCiRun({ runId: '42', run })
    const fields = q.redLockFields(diag)
    assert.match(fields, /^failed_jobs=unit > node --test$/m)
    const parsed = q.parseRedLock(`reason=r\n${fields}`)
    assert.deepEqual(parsed.failedJobs, ['unit > node --test'])
    assert.deepEqual(parsed.failedTests, ['tests/merge-train-rolling-queue.test.ts'])
    assert.doesNotMatch(fields, /diagnostics_error/)
  })

  test('gh failure is reported explicitly, never silently dropped', () => {
    const fields = q.redLockFields(
      q.diagnoseCiRun({ runId: '42', run: () => ({ status: 1, stdout: '' }) }),
    )
    assert.match(fields, /^failed_jobs=none$/m)
    assert.match(fields, /^diagnostics_error=gh run view --json jobs rc 1$/m)
  })

  test('CLI (as merge-stream.sh invokes it) against a stub gh binary', t => {
    const dir = tmp(t, 'kovo-mtq-gh-')
    const gh = join(dir, 'gh')
    writeFileSync(join(dir, 'jobs.json'), JOBS)
    writeFileSync(join(dir, 'log.txt'), LOG)
    writeFileSync(
      gh,
      `#!/usr/bin/env bash\nfor a in "$@"; do [[ "$a" == --json ]] && exec cat ${JSON.stringify(join(dir, 'jobs.json'))}; done\nexec cat ${JSON.stringify(join(dir, 'log.txt'))}\n`,
    )
    chmodSync(gh, 0o755)
    const r = spawnSync(process.execPath, [LIB, 'red-lock-fields', '--run', '77', '--gh', gh], {
      encoding: 'utf8',
    })
    assert.equal(r.status, 0, r.stderr)
    assert.match(r.stdout, /^failed_tests=tests\/merge-train-rolling-queue\.test\.ts$/m)
  })

  test('merge-batch BLOCKED_RED_MAIN note carries the failing jobs / tests', async t => {
    const env = setupRepo(t, ['agents/z'])
    writeFileSync(
      join(env.stateDir, 'main-red.lock'),
      'locked_at=x\nreason=CI red\nfailed_jobs=unit > node --test\nfailed_tests=tests/x.test.ts\n',
    )
    const s = await mb.runMergeBatch(
      {
        repo: env.repo,
        branches: ['agents/z'],
        base: 'main',
        remoteGate: 'off',
        stateDir: env.stateDir,
      },
      { kernelReview: okKernel, skipSync: true, gate: async () => ({ ok: true }) },
    )
    assert.equal(s.results[0].status, 'BLOCKED_RED_MAIN')
    assert.match(
      s.results[0].note,
      /CI red; failed_jobs=unit > node --test; failed_tests=tests\/x\.test\.ts/,
    )
    assert.ok(readFileSync(join(env.stateDir, 'main-red.lock'), 'utf8').includes('failed_jobs='))
  })
})

describe('landedAwareRelease (release-on-throw settle)', () => {
  const claims = [
    { branch: 'agents/err', sha: 'e'.repeat(40) },
    { branch: 'agents/origin', sha: 'o'.repeat(40) },
    { branch: 'agents/throws', sha: 't'.repeat(40) },
    { branch: 'agents/fresh', sha: 'f'.repeat(40) },
  ]
  test('unknown ancestry never re-queues; origin-only containment lands; a settle throw strands nothing', () => {
    const lines: string[] = []
    const landed: Array<[string, string]> = []
    let released: string[] = []
    const release = landedAwareRelease({
      log: l => lines.push(l),
      markLanded: (branch, _sha, o) => {
        if (branch === 'agents/throws') throw new Error('queue lock busy')
        landed.push([branch, o.landedSha])
      },
      releaseClaims: cs => (released = cs.map(c => c.branch)),
      isAncestor: (sha, ref) =>
        sha === 'e'.repeat(40)
          ? null
          : (sha === 'o'.repeat(40) && ref === 'origin') || sha === 't'.repeat(40),
      landingOf: (sha, ref) => `landing-of-${sha.slice(0, 1)}-in-${ref}`,
      baseRefs: ['main', 'origin'],
    })
    release(claims, {})
    assert.deepEqual(
      released,
      ['agents/fresh'],
      'pmr-69fae3d58e60: only a definite "not landed" is re-queued',
    )
    assert.deepEqual(
      landed,
      [['agents/origin', 'landing-of-o-in-origin']],
      'pmr-6e4c32a01aab: landedSha resolved',
    )
    assert.ok(
      lines.some(l => l.startsWith('QUEUE_RELEASE_DEFERRED branch=agents/err ')),
      lines.join('\n'),
    )
    assert.ok(
      lines.some(l => /^QUEUE_SETTLE_DEFERRED branch=agents\/throws .*queue lock busy/.test(l)),
      lines.join('\n'),
    )
  })
})
