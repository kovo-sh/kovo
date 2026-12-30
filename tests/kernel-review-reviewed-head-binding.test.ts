/**
 * R3-05 head binding (kovo-dispatch-kernel-review.mjs): a review PASS, its reviewer-session record and its memo cover
 * exactly the head the reviewer audited. A kernel commit landing on the branch during the post-review fast guard, the
 * post-review gates or the train-parity check fails the chain closed, records nothing for the new head, and the retry reviews that commit.
 * Hermetic: temp git repo and state dirs; reviewer sessions are a spawn shim, every gate and the train-parity child
 * run the REAL check-kernel-review.ts.
 * The chain is synchronous (spawnSync), so in one process the cases can only queue: this file is also the entry that
 * runs ONE case (`--review-case <name> <root>`), and each case gets its own process, repo and state dirs. Not worker threads:
 * their forks all copy one shared address space and end up slower than the queue.
 */
import assert from 'node:assert/strict'
import { spawnSync, type SpawnSyncOptions } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { spawnTetheredAsync } from './helpers/spawn-async.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CHECKER = join(REPO_ROOT, 'scripts/check-kernel-review.ts')
type Chain = {
  runKernelReviewChain: (job: object, deps: object) => { ok: boolean; reason?: string }
}
let krv: Chain

const K1 = 'src/server/kernel/alpha.ts'
const K2 = 'src/server/kernel/beta.ts'
const MANIFEST = 'scripts/kernel-manifest.json'
const CASE_ID = 'fp-head-binding-case'
const BRANCH = 'agents/feat'
const body = (tag: string, n = 10) =>
  `${Array.from({ length: n }, (_, i) => `export const l${i} = '${tag}'`).join('\n')}\n`

function cleanEnv(state: string): NodeJS.ProcessEnv {
  const {
    NODE_TEST_CONTEXT: _ctx,
    KOVO_STATE_DIR: _s,
    KOVO_GATE_STATE_DIR: _g,
    KOVO_DATA_DIR: _d,
    GIT_DIR: _gd,
    GIT_WORK_TREE: _gw,
    GIT_INDEX_FILE: _gi,
    ...rest
  } = process.env
  return {
    ...rest,
    KOVO_STATE_DIR: join(state, 'state'),
    KOVO_GATE_STATE_DIR: join(state, 'gate'),
    GIT_AUTHOR_NAME: 'binding-test',
    GIT_AUTHOR_EMAIL: 'binding@test.local',
    GIT_COMMITTER_NAME: 'binding-test',
    GIT_COMMITTER_EMAIL: 'binding@test.local',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    KOVO_POOL_OFF: '1', // the post-review guard runs on this host, whatever its compute-pool registry says
    KOVO_ALLOW_LOCAL_HEAVY: '1',
  }
}

/** main (manifest {K1,K2}) + agents/feat: a K1 change and the review pin + Reviewed-by commit (= `reviewed`). */
function setup(root: string) {
  const repo = join(root, 'repo')
  const env = cleanEnv(root)
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const write = (file: string, text: string) => {
    mkdirSync(dirname(join(repo, file)), { recursive: true })
    writeFileSync(join(repo, file), text)
  }
  const commit = (msg: string) => {
    git('add', '-A')
    git('commit', '-q', '--allow-empty', '-m', msg)
    return git('rev-parse', 'HEAD')
  }
  mkdirSync(repo)
  git('init', '-q', '-b', 'main')
  write(MANIFEST, JSON.stringify({ version: 1, files: [K1, K2] }))
  write(K1, body('base'))
  write(K2, 'export const k2 = 0\n')
  const main = commit('base')
  git('checkout', '-q', '-b', BRANCH)
  write(K1, body('base').replace("l0 = 'base'", "l0 = 'feat'"))
  commit('feat: kernel change')
  const pin = { id: CASE_ID, side: 'fp', expected: { confirmed: false } }
  write(`tests/parity/corpus/${CASE_ID}.json`, JSON.stringify(pin))
  write(
    `tests/parity/pin-signatures/${CASE_ID}.json`,
    JSON.stringify({ id: CASE_ID, signature: 's' }),
  )
  const reviewed = commit(
    `review: independent kernel review pin ${CASE_ID}\n\nReviewer verdict: pass. full audit\n\n` +
      `Reviewed-by: claude-opus-5-6 ${CASE_ID}\nAuthor-model: claude-opus-5-6`,
  )
  return { repo, env, git, write, commit, main, reviewed }
}
type Repo = ReturnType<typeof setup>

type Step = 'session' | 'gate' | 'train-parity'
/** The two ways a session approves: this verdict line, or its own commit with this message. */
const PASS_LINE = `KERNEL_REVIEW_VERDICT ${JSON.stringify({ verdict: 'pass', bypassCaseId: CASE_ID, summary: 'ok' })}`
const REVIEW_COMMIT = `review: note\n\nReviewed-by: claude-opus-5-6 ${CASE_ID}\nAuthor-model: claude-opus-5-6`
/**
 * The real chain; reviewer sessions are shimmed, `on(step)` runs just before each real checker child. A session gives a
 * pass verdict unless `sessionStdout` says otherwise ('' = a silent one).
 */
function runChain(
  s: Repo,
  on: (step: Step) => void = () => {},
  lane: { job?: object; sessionStdout?: string } = {},
) {
  const say: string[] = []
  const node = (args: string[], cwd: string) =>
    spawnSync(process.execPath, args, { cwd, encoding: 'utf8', env: s.env, timeout: 60_000 })
  const spawn = (cmd: string, args: string[], opts: SpawnSyncOptions) => {
    if (cmd === 'git') return spawnSync(cmd, args, { ...opts, env: s.env })
    const line = args.join(' ')
    if (line.includes('kernel-format-equivalence.ts')) return { status: 1, stdout: '', stderr: '' }
    if (args.includes('train-parity')) {
      on('train-parity')
      return node([...args, '--script', CHECKER], REPO_ROOT)
    }
    if (args[0] === 'scripts/check-kernel-review.ts') {
      on('gate')
      return node([CHECKER, '--root', String(opts.cwd), ...args.slice(1)], REPO_ROOT)
    }
    if (args.some(a => a.endsWith('dispatch-worker.mjs'))) {
      on('session')
      return { status: 0, stdout: lane.sessionStdout ?? PASS_LINE, stderr: '' }
    }
    return { status: 0, stdout: '', stderr: '' }
  }
  const job = {
    stream: 'feat',
    branch: BRANCH,
    localWorktree: s.repo,
    baseSha: s.main,
    ...lane.job,
  }
  const r = krv.runKernelReviewChain(job, {
    repoRoot: s.repo,
    env: s.env,
    say: (l: string) => say.push(l),
    spawnSync: spawn,
    exists: () => true,
  })
  return { r, log: say.join('\n') }
}
function ledger(s: Repo): Array<Record<string, unknown>> {
  const file = join(s.env.KOVO_STATE_DIR!, 'kernel-reviewer-sessions.jsonl')
  if (!existsSync(file)) return []
  const lines = readFileSync(file, 'utf8').trim().split('\n')
  return lines.map(l => JSON.parse(l) as Record<string, unknown>)
}
/** A hook landing ONE non-reviewer commit on kernel file K2 the first time the chain reaches `at`. */
function lateCommit(s: Repo, at: Step) {
  const late = { sha: '' }
  const on = (step: Step) => {
    if (late.sha || step !== at) return
    s.write(K2, 'export const k2 = 1\n')
    late.sha = s.commit('feat: late kernel edit')
  }
  return { late, on }
}
/**
 * Plant (on main, so it is no branch change) a gate registry with no static check and one guard suite, green or
 * red on its first run only; with `lands` that first run lands ONE non-reviewer commit on K2. Returns its marker file.
 */
function plantGuardSuite(
  s: Repo,
  { lands, guard }: { lands: boolean; guard: 'green' | 'red-once' },
): string {
  const marker = join(dirname(s.repo), 'guard-suite-ran')
  const land = [
    `writeFileSync(${JSON.stringify(K2)}, 'export const k2 = 1\\n')`,
    `execFileSync('git', ['commit', '-qam', 'feat: late kernel edit'])`,
  ]
  s.git('checkout', '-q', 'main')
  s.write('scripts/worker-gate.sh', 'exit 0\n')
  s.write(
    'tests/kernel-parity-pin.test.ts',
    [
      `import { execFileSync } from 'node:child_process'`,
      `import { existsSync, writeFileSync } from 'node:fs'`,
      `import { test } from 'node:test'`,
      `test('guard', () => {`,
      `  if (existsSync(${JSON.stringify(marker)})) return`,
      `  writeFileSync(${JSON.stringify(marker)}, '')`,
      ...(lands ? land : []),
      ...(guard === 'red-once' ? [`throw new Error('red guard')`] : []),
      `})`,
      '',
    ].join('\n'),
  )
  s.commit('chore: guard suite')
  s.git('checkout', '-q', BRANCH)
  s.git('rebase', '-q', 'main')
  return marker
}

const reviewCases = new Map<string, (s: Repo) => void>()
function reviewCase(name: string, run: (s: Repo) => void) {
  assert.ok(!reviewCases.has(name), `duplicate case: ${name}`)
  reviewCases.set(name, run)
}

{
  reviewCase(
    'clean twin: an unmoved branch passes, records the reviewed head and is reused from the memo',
    s => {
      const first = runChain(s)
      assert.equal(first.r.ok, true, first.log)
      assert.deepEqual(ledger(s), [{ branch: BRANCH, from: s.reviewed, to: s.reviewed }])
      assert.match(first.log, /KERNEL_REVIEW_MEMO_RECORDED/)
      const again = runChain(s)
      assert.equal(again.r.ok, true, again.log)
      assert.match(again.log, /KERNEL_REVIEW_MEMO_HIT/)
    },
  )

  const cases: ReadonlyArray<readonly [Step, RegExp]> = [
    ['gate', /branch moved during the review gates/],
    ['train-parity', /branch moved before train parity completed/],
  ]
  for (const [step, reason] of cases)
    reviewCase(
      `a kernel commit landing at the ${step} step fails closed and the retry reviews it`,
      s => {
        const { late, on } = lateCommit(s, step)
        // At the gate step the session approves by its own commit: a verdict line would run the gate once more before.
        const byCommit = step === 'gate'
        const review = (at: Step) => {
          if (byCommit && at === 'session') s.commit(REVIEW_COMMIT)
          on(at)
        }
        const run = runChain(s, review, byCommit ? { sessionStdout: '' } : {})
        assert.ok(late.sha, `the ${step} step ran`)
        assert.equal(run.r.ok, false, run.log)
        assert.match(String(run.r.reason), reason)
        assert.doesNotMatch(run.log, /KERNEL_REVIEW_MEMO_RECORDED|KERNEL_REVIEW_PASS/)
        assert.ok(!ledger(s).some(l => l.to === late.sha))
        const retry = runChain(s)
        assert.match(retry.log, /KERNEL_REVIEW_MEMO_MISS/)
        assert.match(retry.log, /KERNEL_REVIEW_START/)
        const last = ledger(s).at(-1)
        assert.equal(last?.to, late.sha, retry.log)
        if (last?.pass === 'delta') assert.deepEqual(last.files, [K2])
      },
    )

  reviewCase('a kernel commit landing while a memo hit re-runs its gates fails closed', s => {
    assert.equal(runChain(s).r.ok, true)
    const { late, on } = lateCommit(s, 'gate')
    const hit = runChain(s, on)
    assert.ok(late.sha)
    assert.match(hit.log, /KERNEL_REVIEW_MEMO_HIT/)
    assert.equal(hit.r.ok, false, hit.log)
    assert.match(String(hit.r.reason), /branch moved before train parity completed/)
  })

  /** The chain fails for want of a judgment, and leaves no session, memo or pass behind; returns the ledger's length. */
  const assertUnjudged = (s: Repo, run: ReturnType<typeof runChain>, why: RegExp) => {
    assert.equal(run.r.ok, false, run.log)
    assert.match(
      String(run.r.reason),
      /reviewer session ended without a judgment of [0-9a-f]{12}: /,
    )
    assert.match(String(run.r.reason), why)
    assert.match(run.log, /KERNEL_REVIEW_START/)
    assert.doesNotMatch(
      run.log,
      /KERNEL_REVIEW_PASS|_RECORDED|KERNEL_REVIEW_AUTO_REVISE|reject_path/,
    )
    return ledger(s).length
  }
  const PROSE = 'I read the whole diff. It looks sound and the earlier pin still rejects.'
  for (const [name, sessionStdout] of [
    ['silent', ''],
    ['prose-only', PROSE],
  ] as const) {
    reviewCase(`a ${name} session passes nothing on an earlier review's trailer and pin`, s => {
      const run = runChain(s, undefined, { sessionStdout })
      assert.equal(assertUnjudged(s, run, /no pass verdict line \(absent\) and no commit/), 0)
      const retry = runChain(s)
      assert.equal(retry.r.ok, true, retry.log)
      assert.deepEqual(ledger(s), [{ branch: BRANCH, from: s.reviewed, to: s.reviewed }])
    })

    reviewCase(`a ${name} delta session never carries a full pass over a later kernel edit`, s => {
      assert.equal(runChain(s).r.ok, true)
      s.write(K2, 'export const k2 = 1\n')
      const edit = s.commit('feat: kernel edit after the full pass')
      const run = runChain(s, undefined, { sessionStdout })
      assert.match(run.log, /KERNEL_REVIEW_START .*pass=delta/)
      assert.equal(assertUnjudged(s, run, /no pass verdict line \(absent\) and no commit/), 1)
      const retry = runChain(s)
      assert.equal(retry.r.ok, true, retry.log)
      const last = ledger(s).at(-1)
      assert.deepEqual([last?.pass, last?.to, last?.files], ['delta', edit, [K2]])
    })
  }

  const note = 'review: note\n\nAuthor-model: claude-opus-5-6'
  const unjudgedCommits: ReadonlyArray<readonly [string, readonly string[], RegExp]> = [
    ['a commit without the review trailer', [note], /last commit has no "Reviewed-by: claude-opus/],
    ['a commit after its review commit', [REVIEW_COMMIT, note], /last commit has no "Reviewed-by/],
    [
      'a review commit naming no pin',
      [REVIEW_COMMIT.replace(CASE_ID, 'fp-no-such-case')],
      /names a bad case: missing or unparseable corpus pin/,
    ],
  ]
  for (const [name, messages, why] of unjudgedCommits)
    reviewCase(`a session without a verdict line that leaves ${name} passes nothing`, s => {
      const commits = (step: Step) => {
        if (step === 'session') for (const m of messages) s.commit(m)
      }
      const run = runChain(s, commits, { sessionStdout: '' })
      assert.equal(assertUnjudged(s, run, why), 0)
    })

  reviewCase('a pass verdict never covers a foreign kernel commit landed during its session', s => {
    const { late, on } = lateCommit(s, 'session')
    const { r, log } = runChain(s, on)
    assert.ok(late.sha)
    assert.equal(r.ok, false, log)
    assert.match(String(r.reason), /branch moved during the review: .*Author-model trailer/)
    assert.deepEqual(ledger(s), [])
  })

  const guardCases = [
    {
      lane: 'unbound chain, own review commit and no verdict line',
      job: {},
      sessionStdout: '',
      guard: 'green',
    },
    {
      lane: 'sync overlap chain, pass verdict',
      job: { autoMerge: true, kernelLane: true },
      sessionStdout: PASS_LINE,
      guard: 'green',
    },
    { lane: 'unbound chain, fix-up pass', job: {}, sessionStdout: PASS_LINE, guard: 'red-once' },
  ] as const
  for (const { lane, job, sessionStdout, guard } of guardCases) {
    /** Every reviewer session (review, fix-up) lands its own attested commit, so the host runs the post-review guard. */
    const run = (s: Repo, lands: boolean) => {
      const marker = plantGuardSuite(s, { lands, guard })
      const own: string[] = []
      const review = (step: Step) => {
        if (step === 'session') own.push(s.commit(sessionStdout ? note : REVIEW_COMMIT))
      }
      const chain = runChain(s, review, { job, sessionStdout })
      assert.ok(existsSync(marker), 'the guard suite ran')
      assert.equal(own.length, guard === 'green' ? 1 : 2, chain.log)
      if (sessionStdout && !lands) assert.match(chain.log, /KERNEL_REVIEW_HOST_COMMIT_SKIPPED/)
      return { ...chain, own }
    }

    reviewCase(`a kernel commit landing during the post-review guard fails closed (${lane})`, s => {
      const { r, log } = run(s, true)
      assert.match(s.git('log', '--format=%s', `main..${BRANCH}`), /feat: late kernel edit/)
      assert.equal(r.ok, false, log)
      const reason =
        guard === 'green'
          ? /branch moved after the reviewer attestation/
          : /commit\(s\) without the reviewer's Author-model trailer/
      assert.match(String(r.reason), reason)
      assert.doesNotMatch(log, /KERNEL_REVIEW_MEMO_RECORDED|KERNEL_REVIEW_PASS/)
      assert.deepEqual(ledger(s), [])
    })

    reviewCase(`clean twin: the reviewer's own commits pass the post-review guard (${lane})`, s => {
      const { r, log, own } = run(s, false)
      assert.equal(r.ok, true, log)
      assert.equal(ledger(s).at(-1)?.to, own.at(-1))
      assert.match(log, /KERNEL_REVIEW_MEMO_RECORDED/)
    })
  }
}

const CASE_FLAG = '--review-case'
const passedLine = (name: string) => `REVIEW_CASE_PASSED ${name}`
/** Runs one case in its own process; it passes only on exit 0 plus the line printed after its last assertion. */
async function inOwnProcess(t: TestContext, name: string): Promise<void> {
  const root = mkdtempSync(join(tmpdir(), 'kovo-krbind-'))
  const args = [fileURLToPath(import.meta.url), CASE_FLAG, name, root]
  const ran = spawnTetheredAsync(t, process.execPath, args, {
    cwd: process.cwd(),
    signal: t.signal,
  })
  // Registered after the spawn's own teardown, so the case's process group is gone before its files are.
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const { status, signal, stdout, stderr } = await ran
  assert.equal(status, 0, `case process ended with ${signal ?? status}:\n${stdout}\n${stderr}`)
  assert.ok(stdout.split('\n').includes(passedLine(name)), `case never finished:\n${stdout}`)
}

const flagAt = process.argv.indexOf(CASE_FLAG)
if (flagAt < 0)
  describe('a kernel review pass is bound to the reviewed head', { concurrency: true }, () => {
    for (const name of reviewCases.keys()) test(name, t => inOwnProcess(t, name))
  })
else {
  const [name = '', root = ''] = process.argv.slice(flagAt + 1)
  const run = reviewCases.get(name)
  assert.ok(run && root, `unknown case or no root: ${name}`)
  const chain = pathToFileURL(join(REPO_ROOT, 'scripts/lib/kovo-dispatch-kernel-review.mjs')).href
  krv = (await import(chain)) as Chain
  run(setup(root))
  console.log(passedLine(name))
}
