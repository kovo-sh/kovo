/**
 * The R3-05 review chain's session, guard and pass modules (`scripts/lib/kovo-dispatch-kernel-review-{session,guards,
 * pass}.mts`), called directly over a real `git` repo and state dir. Only the dispatch-worker session is a spawn shim.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { type TestContext, test } from 'node:test'
import {
  hostReviewCommit,
  kernelReviewMemoHit,
  reviewerHeadMoveProblem,
} from '../scripts/lib/kovo-dispatch-kernel-review-guards.mts'
import type { KernelReviewer } from '../scripts/lib/kernel-review-spillover-fallback.mts'
import { runReviewPass } from '../scripts/lib/kovo-dispatch-kernel-review-pass.mts'
import {
  AUTHOR_SESSION_PIN,
  runAuthorRevision,
  runPlacedSession,
  runReviewerSession,
} from '../scripts/lib/kovo-dispatch-kernel-review-session.mts'

const BRANCH = 'agents/feat'
const MODEL = 'claude-opus-5-6'
const REVIEWER = { kind: 'opus', model: MODEL, reason: 'test', sumPct: null, node: null } as const

interface Session {
  readonly status?: number
  readonly stdout?: string
  readonly act?: () => void
}

/** A repo on `agents/feat`; `sessions` answers each dispatch-worker spawn in order. */
function chain(t: TestContext, sessions: Session[] = []) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-krmod-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const { NODE_TEST_CONTEXT: _ctx, ...rest } = process.env
  const env: NodeJS.ProcessEnv = {
    ...rest,
    KOVO_STATE_DIR: join(root, 'state'),
    KOVO_GATE_STATE_DIR: join(root, 'gate'),
    KOVO_TMPDIR: mkdtempSync(join(root, 'tmp-')),
    KOVO_POOL_OFF: '1',
    KOVO_ALLOW_LOCAL_HEAVY: '1',
    KOVO_WORKER_MEM_CAP: '0', // without NODE_TEST_CONTEXT a session would run in a real scope of this host
  }
  const repo = mkdtempSync(join(root, 'repo-'))
  const git = (...args: string[]): string => {
    const r = spawnSync('git', ['-C', repo, ...args], { encoding: 'utf8' })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (subject: string, trailer = `Author-model: ${MODEL}`): string => {
    git('commit', '-q', '--allow-empty', '-m', subject, '-m', trailer)
    return git('rev-parse', 'HEAD')
  }
  git('init', '-q', '-b', 'main')
  git('config', 'user.email', 'qa@example.invalid')
  git('config', 'user.name', 'qa')
  git('config', 'commit.gpgsign', 'false')
  commit('base')
  git('checkout', '-q', '-b', BRANCH)
  const head = commit('feat')
  const ran: { argv: readonly string[]; prompt: string }[] = []
  const spawn = ((cmd: string, args: string[], opts: object) => {
    if (cmd === 'git' || args.includes('--update-baseline')) return spawnSync(cmd, args, opts)
    assert.ok(args[0]?.endsWith('dispatch-worker.mjs'), `unexpected spawn: ${args.join(' ')}`)
    const session = sessions[ran.length]
    assert.ok(session, 'an unplanned session started')
    ran.push({
      argv: args,
      prompt: readFileSync(args[args.indexOf('--prompt-file') + 1]!, 'utf8'),
    })
    session.act?.()
    return { status: session.status ?? 0, stdout: session.stdout ?? '', stderr: '' }
  }) as unknown as typeof spawnSync
  const lines: string[] = []
  const reviewer: KernelReviewer = REVIEWER
  const deps = {
    repoRoot: repo,
    env,
    say: (line: string) => void lines.push(line),
    spawnSync: spawn,
    opts: { cwd: repo, env, encoding: 'utf8', maxBuffer: 64 << 20 } as const,
    reviewer,
    attestedHead: head,
    reviewedSession: null,
    memoPass: { pass: 'full' } as const,
    settleChecks: () => null,
  }
  const job = { stream: 'feat', branch: BRANCH, localWorktree: repo }
  return { repo, env, git, commit, head, ran, lines, deps, job }
}

test('session: the prompt reaches the pinned worker and its scratch dir is removed', t => {
  const c = chain(t, [{ status: 7, stdout: 'out' }])
  const r = runPlacedSession(c.job, 'the brief', 'kovo-x-', c.deps, AUTHOR_SESSION_PIN)
  assert.equal(r.status, 7)
  assert.equal(r.stdout, 'out')
  const { argv, prompt } = c.ran[0]!
  assert.equal(prompt, 'the brief')
  assert.equal(argv[argv.indexOf('--expected-model') + 1], AUTHOR_SESSION_PIN.expectedModel)
  assert.equal(argv[argv.indexOf('--worktree') + 1], c.repo)
  assert.deepEqual(readdirSync(c.env.KOVO_TMPDIR!), [])
})

test('author revision: only a clean session that adds a descendant commit yields a head', t => {
  const steps: Session[] = [
    { act: () => void c.commit('fix') },
    {},
    { status: 3 },
    {
      act: () => {
        c.git('reset', '-q', '--hard', 'HEAD~1')
        c.commit('rewritten')
      },
    },
    { act: () => writeFileSync(join(c.repo, 'stray.txt'), 'x') },
  ]
  const c = chain(t, steps)
  const revise = (scope: { lease: string[]; changed: string[] } | null, expected = '') =>
    runAuthorRevision(c.job, 'p', c.deps, scope, expected)
  assert.deepEqual(revise(null, c.head), { head: c.git('rev-parse', 'HEAD') })
  assert.deepEqual(revise(null, c.head), {
    problem: 'branch moved since the counterexample review',
  })
  assert.deepEqual(revise(null), {
    problem: 'author revision made no new commit',
    noCommit: true,
  })
  const failed = revise(null)
  assert.match('problem' in failed ? failed.problem : '', /^author revision exit=3/)
  const rewrote = revise(null)
  assert.match('problem' in rewrote ? rewrote.problem : '', /^author revision rewrote /)
  assert.deepEqual(revise({ lease: ['src/**'], changed: [] }), {
    problem: 'repair worktree has uncommitted changes',
  })
  assert.equal(c.ran.length, steps.length)
})

test('guards: a foreign commit, an unpinned verdict and an empty memo all fail closed', t => {
  const c = chain(t)
  const own = c.commit('review')
  const problem = (to: string) =>
    reviewerHeadMoveProblem(c.repo, c.head, to, spawnSync, MODEL, null)
  assert.equal(problem(c.head), null)
  assert.equal(problem(own), null)
  const foreign = c.commit('late', 'Author-model: another-model')
  assert.equal(
    problem(foreign),
    `commit(s) without the reviewer's Author-model trailer: ${foreign.slice(0, 12)}`,
  )
  const memoCtx = {
    repoRoot: c.repo,
    branch: BRANCH,
    base: 'main',
    env: c.env,
    spawnSync,
    kernel: new Set(['src/server/kernel/a.ts']),
  }
  assert.equal(kernelReviewMemoHit(c.job, memoCtx, c.deps), false)
  assert.match(c.lines.at(-1) ?? '', /KERNEL_REVIEW_MEMO_MISS job=feat \(.+; .+\); running a fresh/)
  const verdict = { verdict: 'pass', bypassCaseId: 'no-such-case', summary: 'ok' } as const
  const git = {
    ...c.deps,
    spawnSync: ((cmd: string, args: string[], opts: object) =>
      cmd === 'git'
        ? spawnSync(cmd, args, opts)
        : { status: 1, stdout: '', stderr: '' }) as unknown as typeof spawnSync,
  }
  const failure = hostReviewCommit(c.job, verdict, [], git, () => null)
  assert.match(failure ?? '', /^host review commit \(no-such-case\): .*corpus pin/)
  assert.equal(c.git('rev-parse', 'HEAD'), foreign)
})

test('pass: a failed session, a moved branch and a rejection never pass or record a session', t => {
  const REJECT = `KERNEL_REVIEW_VERDICT ${JSON.stringify({
    verdict: 'reject',
    bypassCaseId: 'fp-case',
    summary: 'confirms a clean twin',
  })}`
  const c = chain(t, [{ status: 1, stdout: 'boom' }, {}, { stdout: REJECT }])
  const pass = (moved: string | null, freshHead: string | null = null) =>
    runReviewPass(
      c.job,
      m => `brief for ${m}`,
      c.deps,
      () => moved,
      [],
      freshHead,
      {
        pass: 'full',
      },
    )
  assert.deepEqual(pass(null, 'f'.repeat(40)), {
    detail: 'branch moved before the fresh re-review',
    rejection: null,
  })
  assert.equal(c.ran.length, 0)
  assert.deepEqual(pass(null), { detail: 'reviewer exit=1: boom', rejection: null })
  assert.deepEqual(pass('foreign'), {
    detail: 'branch moved during the review: foreign',
    rejection: null,
  })
  const rejected = pass(null)
  assert.match(rejected?.rejection ?? '', /^KERNEL_REVIEW_REJECT\nsummary: confirms a clean twin/)
  const path = / reject_path=(\S+)$/.exec(rejected?.detail ?? '')?.[1]
  assert.ok(path && existsSync(path), 'the rejection is persisted where its detail says')
  assert.deepEqual([...new Set(c.ran.map(r => r.prompt))], [`brief for ${MODEL}`])
  assert.equal(c.deps.reviewedSession, null)
  assert.ok(!existsSync(join(c.env.KOVO_STATE_DIR!, 'kernel-reviewer-sessions.jsonl')))
})

test('pass: the host baseline commit never stands in for the review commit a fresh re-review owes', t => {
  const c = chain(t, [{}])
  const baseline = 'scripts/tp-invariance-baseline.json'
  mkdirSync(join(c.repo, 'scripts'))
  mkdirSync(join(c.repo, 'tests/parity/corpus'), { recursive: true })
  writeFileSync(join(c.repo, baseline), '[]')
  writeFileSync(
    join(c.repo, 'scripts/kernel-tp-invariance-fuzzer.mts'),
    `import { writeFileSync } from 'node:fs'\nwriteFileSync('${baseline}', '["tp"]')\n`,
  )
  writeFileSync(join(c.repo, 'tests/parity/corpus/tp.json'), '{"id":"tp","side":"tp"}')
  c.git('add', '-A')
  const before = c.commit('a TP case from an earlier session')
  const attest = () => {
    c.deps.attestedHead = c.git('rev-parse', 'HEAD')
    return null
  }
  const failure = runReviewPass(c.job, () => 'brief', c.deps, attest, [], before, { pass: 'full' })
  assert.equal(failure?.detail, 'fresh reviewer made no new review commit')
  assert.equal(c.git('rev-parse', 'HEAD~1'), before)
  assert.equal(c.git('show', '--format=', '--name-only', 'HEAD'), baseline)
})

const NEON = { ...REVIEWER, kind: 'neon', model: 'gemini-4-neon-high', node: 'w1' } as const
/** `chain` on a pool whose AgY nodes are `agy`: `picks` answers each scheduler pick, `remote` the Neon session. */
function neonChain(
  t: TestContext,
  agy: readonly object[],
  picks: readonly object[],
  remote: { status: number; stdout: string } = { status: 0, stdout: '' },
  sessions: Session[] = [],
) {
  const c = chain(t, sessions)
  delete c.env.KOVO_POOL_OFF
  const state = c.env.KOVO_STATE_DIR!
  mkdirSync(state, { recursive: true })
  const events = join(state, 'pool-events.jsonl')
  c.env.KOVO_POOL_EVENTS_PATH = events
  const pool = { nodes: [{ name: 'local', disabled: true }, 'w1', 'w2'] }
  writeFileSync(join(state, 'compute-pool.json'), JSON.stringify(pool))
  const up = { online: true, agyVersion: '1', signedIn: true, geminiRemainingPct: 50 }
  const nodes = agy.map(n => ({ ...up, updatedAt: '2026-01-01T00:00:00Z', ...n }))
  writeFileSync(join(state, 'agy-nodes.json'), JSON.stringify({ nodes }))
  // The pool serves only clones of this repo: lend the fixture repo its objects.
  const objects = spawnSync('git', ['rev-parse', '--git-path', 'objects'], { encoding: 'utf8' })
  const lent = resolve(objects.stdout.trim())
  writeFileSync(join(c.repo, '.git/objects/info/alternates'), `${lent}\n`)
  const asked: string[][] = []
  const workers = c.deps.spawnSync
  c.deps.spawnSync = ((cmd: string, args: string[], opts: object) => {
    if (!args[0]?.endsWith('pool-scheduler.mjs')) return workers(cmd, args, opts as never)
    const named = args.filter((_, i) => args[i - 1] === '--node-name')
    if (args[1] === 'pick' && named.length) {
      const d = picks[asked.length]
      assert.ok(d, 'an unplanned pick')
      asked.push(named)
      appendFileSync(events, `${JSON.stringify({ type: 'release' })}\n`) // room may be free: wakes the wait
      return { status: 0, stdout: JSON.stringify(d), stderr: '' }
    }
    if (args[1] === 'pick')
      return { status: 0, stdout: '{"action":"place","node":"w9","leaseId":"L9"}', stderr: '' }
    if (args[1] !== 'remote-exec') return { status: 0, stdout: '{}', stderr: '' }
    const neon = readFileSync(args[args.indexOf('--cmd-file') + 1]!, 'utf8').includes(
      'dispatch-agy.mts',
    )
    c.ran.push({ argv: args, prompt: neon ? 'neon' : 'opus' })
    const out = neon ? remote : { status: 1, stdout: 'opus says no' }
    const frame = `KOVO_POST_JOB_STDOUT_B64 ${Buffer.from(out.stdout).toString('base64')}\n`
    return { status: out.status, stdout: '{}', stderr: frame }
  }) as unknown as typeof spawnSync
  c.deps.reviewer = NEON
  const pass = () =>
    runReviewPass(
      c.job,
      m => `brief for ${m}`,
      c.deps,
      () => null,
      [],
      null,
      { pass: 'full' },
    )
  return { ...c, asked, pass, log: () => c.lines.join('\n') }
}
const FULL = { action: 'wait', reason: 'pool_saturated' }
const W1 = { action: 'place', node: 'w1', leaseId: 'L1' }

test('pass: a full pool delays the Neon review, which then runs on the node that has room', t => {
  const reject = `KERNEL_REVIEW_VERDICT ${JSON.stringify({ verdict: 'reject', bypassCaseId: 'fp-case', summary: 'no' })}`
  const agy = [
    { node: 'w1' },
    { node: 'w2', geminiRemainingPct: 90 },
    { node: 'w3', signedIn: false },
  ]
  const c = neonChain(t, agy, [FULL, FULL, W1], { status: 0, stdout: reject })
  assert.match(c.pass()?.rejection ?? '', /^KERNEL_REVIEW_REJECT/)
  assert.deepEqual(c.asked, [
    ['w2', 'w1'],
    ['w2', 'w1'],
    ['w2', 'w1'],
  ])
  assert.deepEqual(
    c.ran.map(r => r.prompt),
    ['neon'],
  )
  assert.equal(c.deps.reviewer.model, NEON.model)
  assert.doesNotMatch(c.log(), /KERNEL_REVIEW_SPILLOVER_FALLBACK/)
})

test('pass: Opus stands in for Neon only for a named reason, and is named as the reviewer', t => {
  const agy = [{ node: 'w1' }]
  const cases = [
    {
      reason: 'no_qualified_node',
      agy: [{ node: 'w1', signedIn: false }],
      picks: [],
      ran: ['opus'],
    },
    { reason: 'wait_spent', agy, picks: [FULL], ran: ['opus'], wait: '0' },
    { reason: 'session_exit_1', agy, picks: [W1], ran: ['neon', 'opus'] },
  ]
  for (const { reason, agy: nodes, picks, ran, wait } of cases) {
    const c = neonChain(t, nodes, picks, { status: 1, stdout: 'signed out' })
    if (wait) c.env.KOVO_POST_JOB_REMOTE_WAIT_MAX_MS = wait
    assert.match(c.pass()?.detail ?? '', /^reviewer exit=1: opus says no/)
    assert.deepEqual(
      c.ran.map(r => r.prompt),
      ran,
    )
    assert.equal(c.deps.reviewer.model, MODEL)
    assert.match(c.log(), new RegExp(`KERNEL_REVIEW_SPILLOVER_FALLBACK .*reason=${reason} `))
    assert.match(c.log(), new RegExp(`MODEL_SELECTED model=${MODEL} reason=${reason} `))
  }
})

test('session: a Neon fix-up without a node fails as unavailable, never as another model', t => {
  const c = neonChain(t, [], [])
  const at = { reviewer: NEON }
  const got = runReviewerSession(c.job, 'fix', 'kovo-x-', c.deps, at)
  assert.equal(got.kind === 'unavailable' && got.cause, 'no_qualified_node')
  assert.equal(c.ran.length, 0)
})

test('author revision: the repair waits for a node as the coding job it is', t => {
  const c = neonChain(t, [], [])
  const picked: string[] = []
  const pool = c.deps.spawnSync
  c.deps.spawnSync = ((cmd: string, args: string[], opts: object) => {
    if (args[1] === 'pick') picked.push(args[args.indexOf('--job') + 1]!)
    return pool(cmd, args, opts as never)
  }) as unknown as typeof spawnSync
  runAuthorRevision(c.job, 'fix it', c.deps, null, c.head)
  assert.deepEqual(picked, ['coding-worker'])
  const { argv } = c.ran[0]!
  assert.equal(argv[argv.indexOf('--job-kind') + 1], 'coding-worker')
  assert.match(c.log(), /POST_JOB_PLACEMENT job=feat kind=coding-worker host=w9/)
  assert.match(c.log(), /KERNEL_REVIEW_STEP job=feat step=repair ms=/)
})
