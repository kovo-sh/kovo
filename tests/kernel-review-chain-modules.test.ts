/**
 * The R3-05 review chain's session, guard and pass modules (`scripts/lib/kovo-dispatch-kernel-review-{session,guards,
 * pass}.mts`), called directly over a real `git` repo and state dir. Only the dispatch-worker session is a spawn shim.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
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
} from '../scripts/lib/kovo-dispatch-kernel-review-session.mts'

const BRANCH = 'agents/feat'
const MODEL = 'claude-opus-5-6'
const REVIEWER: KernelReviewer = { model: MODEL, reason: 'default_opus' }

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
  const deps = {
    repoRoot: repo,
    env,
    say: (line: string) => void lines.push(line),
    spawnSync: spawn,
    opts: { cwd: repo, env, encoding: 'utf8', maxBuffer: 64 << 20 } as const,
    reviewer: REVIEWER,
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

test('author revision: the repair waits for a node as the coding job it is', t => {
  const c = chain(t)
  delete c.env.KOVO_POOL_OFF
  const state = c.env.KOVO_STATE_DIR!
  mkdirSync(state, { recursive: true })
  const pool = { nodes: [{ name: 'local', disabled: true }, 'w9'] }
  writeFileSync(join(state, 'compute-pool.json'), JSON.stringify(pool))
  // The pool serves only clones of this repo: lend the fixture repo its objects.
  const objects = spawnSync('git', ['rev-parse', '--git-path', 'objects'], { encoding: 'utf8' })
  const lent = resolve(objects.stdout.trim())
  writeFileSync(join(c.repo, '.git/objects/info/alternates'), `${lent}\n`)
  const asked: (readonly string[])[] = []
  c.deps.spawnSync = ((cmd: string, args: string[], opts: object) => {
    if (!args[0]?.endsWith('pool-scheduler.mjs')) return spawnSync(cmd, args, opts)
    asked.push(args.slice(1))
    const placed = { action: 'place', node: 'w9', leaseId: 'L9' }
    const ran = args[1] === 'remote-exec'
    const stdout = JSON.stringify(args[1] === 'pick' ? placed : {})
    return { status: ran ? 1 : 0, stdout, stderr: '' }
  }) as unknown as typeof spawnSync
  runAuthorRevision(c.job, 'fix it', c.deps, null, c.head)
  const kindOf = (sub: string, flag: string) =>
    asked.filter(a => a[0] === sub).map(a => a[a.indexOf(flag) + 1])
  assert.deepEqual(kindOf('pick', '--job'), ['coding-worker'])
  assert.deepEqual(kindOf('remote-exec', '--job-kind'), ['coding-worker'])
  const log = c.lines.join('\n')
  assert.match(log, /POST_JOB_PLACEMENT job=feat kind=coding-worker host=w9/)
  assert.match(log, /KERNEL_REVIEW_STEP job=feat step=repair ms=/)
})
