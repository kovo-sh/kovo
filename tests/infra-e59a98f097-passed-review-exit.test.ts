/**
 * A finished kernel review is never recorded as `reviewer exit=1` (infra-e59a98f097). The review pass runs over a real
 * git repo and linked worktree. The scheduler is a shim that runs the real remote command with bash in a checkout of
 * its own and "fetches" the commits into the `--branch` ref, as remote-exec does. Only the launcher is a stand-in.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { type TestContext, test } from 'node:test'
import type { KernelReviewer } from '../scripts/lib/kernel-review-spillover-fallback.mts'
import { tail } from '../scripts/lib/kovo-dispatch-kernel-review-gates.mts'
import { runReviewPass } from '../scripts/lib/kovo-dispatch-kernel-review-pass.mts'
import {
  runAuthorRevision,
  runPlacedSession,
} from '../scripts/lib/kovo-dispatch-kernel-review-session.mts'
import { reviewVerdictFromStdout } from '../scripts/lib/kovo-dispatch-review-commit.mts'

const BRANCH = 'agents/feat'
const MODEL = 'claude-opus-5-6'
const REVIEWER: KernelReviewer = { model: MODEL, reason: 'default_opus' }
const MECH_FIX = '[dispatch-worker] PRE_EXIT_MECH_FIX action=none base=aaaa head=bbbb dur=12ms'
const verdictLine = (verdict: 'pass' | 'reject') =>
  `KERNEL_REVIEW_VERDICT ${JSON.stringify({ verdict, bypassCaseId: 'fp-case', summary: 'read it all' })}`
/** More than one pipe buffer and more than one ssh chunk. */
const LONG_ANSWER = 'a long review line\n'.repeat(150_000)

interface Review {
  readonly stdout: string
  readonly status?: number
  /** The session commits its pin. */
  readonly commits?: boolean
}

function setup(t: TestContext, review: Review) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-e59-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const state = join(root, 'state')
  const { NODE_TEST_CONTEXT: _ctx, KOVO_POOL_OFF: _off, ...rest } = process.env
  const env: NodeJS.ProcessEnv = {
    ...rest,
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: join(root, 'gate'),
    KOVO_TMPDIR: mkdtempSync(join(root, 'tmp-')),
    KOVO_ALLOW_LOCAL_HEAVY: '1',
    KOVO_WORKER_MEM_CAP: '0', // without NODE_TEST_CONTEXT a session would run in a real scope of this host
  }
  mkdirSync(state)
  writeFileSync(join(state, 'compute-pool.json'), JSON.stringify({ nodes: ['local', 'w9'] }))
  const [repo, wt, node] = [join(root, 'repo'), join(root, 'wt'), join(root, 'node')]
  const git = (cwd: string, ...args: string[]): string => {
    const r = spawnSync('git', ['-C', cwd, ...args], { encoding: 'utf8' })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  git(root, 'init', '-q', '-b', 'main', repo)
  git(repo, 'config', 'user.email', 'qa@example.invalid')
  git(repo, 'config', 'user.name', 'qa')
  git(repo, 'config', 'commit.gpgsign', 'false')
  // The pool serves only clones of this repo: lend the fixture repo its objects.
  const objects = spawnSync('git', ['rev-parse', '--git-path', 'objects'], { encoding: 'utf8' })
  writeFileSync(join(repo, '.git/objects/info/alternates'), `${resolve(objects.stdout.trim())}\n`)

  const answer = join(root, 'answer.txt')
  writeFileSync(answer, review.stdout)
  mkdirSync(join(repo, 'scripts'))
  const commit = ['add', 'pin.json']
  const message = ['commit', '-q', '-m', 'pin', '-m', `Author-model: ${MODEL}`]
  writeFileSync(
    join(repo, 'scripts/dispatch-worker.mjs'),
    `import { execFileSync } from 'node:child_process'
import { readFileSync, writeFileSync } from 'node:fs'
if (${review.commits === true}) {
  writeFileSync('pin.json', '{}')
  execFileSync('git', ${JSON.stringify(commit)})
  execFileSync('git', ${JSON.stringify(message)})
}
process.stderr.write(${JSON.stringify(`${MECH_FIX}\n`)})
process.stdout.write(readFileSync(${JSON.stringify(answer)}, 'utf8'))
process.exitCode = ${review.status ?? 0}
`,
  )
  // The range gate of the fixture branch: already reviewed.
  writeFileSync(join(repo, 'scripts/check-kernel-review.ts'), 'process.exitCode = 0\n')
  // The case the verdict names, committed by an earlier session.
  const pins = {
    corpus: { id: 'fp-case', side: 'fp', expected: { confirmed: false } },
    'pin-signatures': { id: 'fp-case', signature: 'sig' },
  }
  for (const [dir, pin] of Object.entries(pins)) {
    mkdirSync(join(repo, 'tests/parity', dir), { recursive: true })
    writeFileSync(join(repo, 'tests/parity', dir, 'fp-case.json'), JSON.stringify(pin))
  }
  git(repo, 'add', '-A')
  git(repo, 'commit', '-q', '-m', 'base')
  git(repo, 'worktree', 'add', '-q', '-b', BRANCH, wt)
  git(wt, 'commit', '-q', '--allow-empty', '-m', 'feat')
  const head = git(wt, 'rev-parse', 'HEAD')

  const scheduler = (args: readonly string[]) => {
    const flag = (name: string) => args[args.indexOf(name) + 1]!
    if (args[0] === 'pick')
      return { status: 0, stdout: '{"action":"place","node":"w9","leaseId":"L9"}', stderr: '' }
    if (args[0] !== 'remote-exec') return { status: 0, stdout: '{}', stderr: '' }
    const base = flag('--base-ref')
    git(repo, 'worktree', 'add', '-q', '--detach', node, base)
    const run = ['-c', 'exec bash "$0"', flag('--cmd-file')]
    const r = spawnSync('bash', run, { cwd: node, env, encoding: 'utf8', maxBuffer: 64 << 20 })
    const sha = git(node, 'rev-parse', 'HEAD')
    git(repo, 'worktree', 'remove', '--force', node)
    const moved = sha !== base
    if (moved) git(repo, 'update-ref', `refs/heads/${flag('--branch')}`, sha)
    const result = { exitCode: r.status, ...(moved ? { resultSha: sha } : {}) }
    return { status: r.status, stdout: `${JSON.stringify(result)}\n`, stderr: r.stderr }
  }
  const spawn = ((cmd: string, args: string[], opts: object) =>
    args[0]?.endsWith('pool-scheduler.mjs')
      ? scheduler(args.slice(1))
      : spawnSync(cmd, args, opts)) as unknown as typeof spawnSync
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
  const job = { stream: 'feat', branch: BRANCH, localWorktree: wt }
  const tip = () => git(repo, 'rev-parse', BRANCH)
  const attest = () => {
    deps.attestedHead = tip()
    return null
  }
  return {
    wt,
    head,
    lines,
    tip,
    git: (...args: string[]) => git(wt, ...args),
    session: () => runPlacedSession(job, 'brief', 'kovo-x-', deps),
    pass: () => runReviewPass(job, () => 'brief', deps, attest, [], null, { pass: 'full' }),
    revise: () => runAuthorRevision(job, 'fix it', deps, null, head),
    kept: () => git(repo, 'for-each-ref', '--format=%(objectname)', 'refs/heads/kovo-post-job/'),
  }
}

test('tail keeps the end of the output, where the reason is', () => {
  const long = Array.from({ length: 11 }, (_, i) => `${i} ${'x'.repeat(100)}`).join('\n')
  const said = tail({ stdout: long, stderr: `${MECH_FIX}\npull-back: the reason` })
  assert.ok(said.endsWith(`${MECH_FIX} | pull-back: the reason`), said)
  assert.equal(tail({ stdout: 'a', stderr: 'b' }), 'a | b')
})

for (const stdout of [verdictLine('pass'), `${LONG_ANSWER}${verdictLine('pass')}\n`])
  test(`a remote pass without a commit passes (answer of ${stdout.length} bytes)`, t => {
    const s = setup(t, { stdout })
    assert.equal(s.pass(), null, s.lines.join('\n'))
    assert.match(s.lines.join('\n'), /POST_JOB_PLACEMENT job=feat kind=kernel-review host=w9/)
    assert.equal(s.tip(), s.head)
  })

test('a remote pass without a commit is a clean session on a detached worktree too', t => {
  const s = setup(t, { stdout: verdictLine('pass') })
  s.git('checkout', '-q', '--detach')
  const r = s.session()
  assert.equal(r.status, 0, String(r.stderr))
  assert.equal(reviewVerdictFromStdout(r.stdout).kind, 'verdict')
})

for (const at of ['HEAD', 'HEAD~1'])
  test(`a pass with a commit lands on a clean worktree detached at ${at}`, t => {
    const s = setup(t, { stdout: verdictLine('pass'), commits: true })
    s.git('checkout', '-q', '--detach', at)
    const r = s.session()
    assert.equal(r.status, 0, String(r.stderr))
    assert.equal(s.git('symbolic-ref', 'HEAD'), `refs/heads/${BRANCH}`)
    assert.equal(s.git('rev-parse', 'HEAD~1'), s.head)
    assert.equal(s.tip(), s.git('rev-parse', 'HEAD'))
    assert.equal(s.git('status', '--porcelain'), '')
    assert.equal(s.kept(), '')
  })

/** Ways the local worktree cannot take the commits, and what the failure must name. */
const BLOCKED: Record<string, readonly [(s: ReturnType<typeof setup>) => void, RegExp]> = {
  'edits in a detached worktree': [
    s => {
      s.git('checkout', '-q', '--detach')
      writeFileSync(join(s.wt, 'stray.txt'), 'mine')
    },
    /detached with uncommitted edits/,
  ],
  'a detached commit of its own': [
    s => {
      s.git('checkout', '-q', '--detach')
      s.git('commit', '-q', '--allow-empty', '-m', 'mine')
    },
    /detached at a commit the branch does not hold/,
  ],
  'another branch': [s => s.git('checkout', '-q', '-b', 'other'), /is not on agents\/feat/],
  'a file in the way': [
    s => writeFileSync(join(s.wt, 'pin.json'), 'mine'),
    /git merge --ff-only .*untracked working tree files would be overwritten.*pin\.json/,
  ],
}
for (const [what, [block, why]] of Object.entries(BLOCKED))
  for (const verdict of ['pass', 'reject'] as const)
    test(`${verdict} blocked by ${what}: fails closed, names the pull-back and keeps the commit`, t => {
      const s = setup(t, { stdout: verdictLine(verdict), commits: true })
      block(s)
      const before = s.git('rev-parse', 'HEAD')
      const failure = s.pass()
      assert.ok(failure && failure.rejection === null)
      assert.match(failure.detail, /^reviewer session finished, but its commits are not on the/)
      assert.match(failure.detail, why)
      assert.ok(failure.detail.endsWith(`(verdict ${verdict})`), failure.detail)
      assert.doesNotMatch(failure.detail, /reviewer exit=/)
      assert.equal(s.tip(), s.head)
      assert.equal(s.git('rev-parse', 'HEAD'), before)
      assert.match(s.kept(), /^[0-9a-f]{40}$/)
    })

test('a reviewer that failed is a failed reviewer, whatever it printed or committed', t => {
  const s = setup(t, { stdout: verdictLine('pass'), status: 1, commits: true })
  s.git('checkout', '-q', '-b', 'other')
  const detail = s.pass()?.detail ?? ''
  assert.match(detail, /^reviewer exit=1: .*PRE_EXIT_MECH_FIX action=none .*pull-back: worktree /)
  assert.equal(s.tip(), s.head)
})

test('a clean session without a verdict is no pass', t => {
  const s = setup(t, { stdout: 'looks good to me' })
  assert.match(s.pass()?.detail ?? '', /verdict/i)
})

test('an author revision names a failed pull-back too', t => {
  const s = setup(t, { stdout: 'done', commits: true })
  s.git('checkout', '-q', '-b', 'other')
  const r = s.revise()
  assert.match(
    'problem' in r ? r.problem : '',
    /^author revision session finished, but its commits/,
  )
})
