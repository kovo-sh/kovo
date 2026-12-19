/**
 * Host-owned R3-05 review commit (scripts/lib/kovo-dispatch-review-commit.mts wired into
 * scripts/lib/kovo-dispatch-kernel-review.mjs `runKernelReviewChain`): the reviewer COMMITS its rejecting FP pin +
 * pin signature and ends its stdout with a `KERNEL_REVIEW_VERDICT {...}` line (the only channels a pool-node
 * session returns; the remote placement itself: kernel-review-auto-revise-real-transport.test.ts); on `pass` the
 * host validates the committed pin, adds the exact `Reviewed-by:` trailer commit and the real range checker must
 * pass; a missing pin, an uncommitted path or a `reject` verdict never commits; a reviewer that already committed
 * its own valid trailer is left untouched. Real git temp repo; the chain tests
 * script the reviewer session and stand in a trailer-presence checker for the ~1s check-kernel-review process,
 * while one test runs the host commit against the REAL `scripts/check-kernel-review.ts` range gate.
 */
import assert from 'node:assert/strict'
import { spawnSync, type SpawnSyncOptions } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const krv = await import(
  pathToFileURL(join(REPO_ROOT, 'scripts/lib/kovo-dispatch-kernel-review.mjs')).href
)
const rc = await import(
  pathToFileURL(join(REPO_ROOT, 'scripts/lib/kovo-dispatch-review-commit.mts')).href
)
const CHECKER = join(REPO_ROOT, 'scripts/check-kernel-review.ts')

const MANIFEST = 'scripts/kernel-manifest.json'
const IMPL = 'src/server/kernel/oracles/alpha-oracle.ts'
const CASE_ID = 'fp-host-review-commit-case'
const CORPUS = `tests/parity/corpus/${CASE_ID}.json`
const PIN_SIG = `tests/parity/pin-signatures/${CASE_ID}.json`
const fn = (op: string) => `export function alpha(n: number): boolean {\n  return n ${op} 0\n}\n`

type Res = { status: number | null; stdout?: string; stderr?: string }

function tmp(t: TestContext, prefix: string) {
  const d = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(d, { recursive: true, force: true }))
  return d
}

/** main (manifest {IMPL}) + agents/feat: one behavioral kernel commit carrying a Fixes trailer. */
function setup(t: TestContext) {
  const repo = tmp(t, 'kovo-host-review-')
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    GIT_AUTHOR_NAME: 'host-review-test',
    GIT_AUTHOR_EMAIL: 'host-review@test.local',
    GIT_COMMITTER_NAME: 'host-review-test',
    GIT_COMMITTER_EMAIL: 'host-review@test.local',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    KOVO_GATE_STATE_DIR: tmp(t, 'kovo-host-review-state-'),
  }
  for (const k of ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE']) delete env[k]
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const write = (file: string, body: string) => {
    mkdirSync(dirname(join(repo, file)), { recursive: true })
    writeFileSync(join(repo, file), body)
  }
  git('init', '-q', '-b', 'main')
  write('tsconfig.json', readFileSync(join(REPO_ROOT, 'tsconfig.json'), 'utf8'))
  write(MANIFEST, JSON.stringify({ version: 1, files: [IMPL] }))
  write(IMPL, fn('>'))
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  git('checkout', '-q', '-b', 'agents/feat')
  write(IMPL, fn('>='))
  git('commit', '-q', '-am', 'feat: kernel change\n\nFixes: HOST-REVIEW-COMMIT')
  const job = {
    stream: 'feat',
    mode: 'implement',
    branch: 'agents/feat',
    localWorktree: repo,
    autoMerge: true,
    kernelLane: true,
  }
  return { repo, env, git, write, job }
}
type Repo = ReturnType<typeof setup>

/** The reviewer's pin + pin signature (either may be omitted to model a broken pin), uncommitted. */
function writePin(s: Repo, { corpus = true, signature = true } = {}) {
  if (corpus)
    s.write(CORPUS, JSON.stringify({ id: CASE_ID, side: 'fp', expected: { confirmed: false } }))
  if (signature) s.write(PIN_SIG, JSON.stringify({ id: CASE_ID, signature: 'alpha/boundary' }))
}
/** The reviewer's own pin commit: only its Author-model trailer (the host adds Reviewed-by). */
function commitPin(s: Repo, which: { corpus?: boolean; signature?: boolean } = {}) {
  writePin(s, which)
  s.git('add', '-A')
  s.git('commit', '-q', '-m', `test: pin ${CASE_ID}\n\nAuthor-model: ${krv.KERNEL_REVIEW_MODEL}`)
}
/** The reviewer's final-message verdict line. */
const verdictLine = (v: Record<string, unknown>) =>
  `${rc.REVIEW_VERDICT_MARKER} ${JSON.stringify({ bypassCaseId: CASE_ID, summary: 'zero boundary', ...v })}`

/** Stand-in range / backlog gate: passes once a `Reviewed-by:` trailer is on main..HEAD (the real one: test (e)). */
function trailerGate(s: Repo): Res {
  const reviewed = s.git('log', '--format=%B', 'main..HEAD').includes('Reviewed-by:')
  return { status: reviewed ? 0 : 1, stdout: '', stderr: reviewed ? '' : 'no Reviewed-by' }
}

/** Runs the real chain on real git; `reviewer` scripts the session (returns its final message), gates stand in. */
function runChain(s: Repo, reviewer: () => string, extra: Record<string, unknown> = {}) {
  const order: string[] = []
  const lines: string[] = []
  const spawn = (cmd: string, args: string[], opts: SpawnSyncOptions): Res => {
    const line = [cmd, ...args].join(' ')
    const real = (c: string, a: string[]) =>
      spawnSync(c, a, { ...opts, env: s.env, encoding: 'utf8' })
    if (cmd === 'git') return real(cmd, args)
    if (line.includes('kernel-format-equivalence.ts')) return { status: 1, stdout: '', stderr: '' }
    if (line.includes('scripts/dispatch-worker.mjs')) {
      order.push('reviewer')
      const final = reviewer()
      return {
        status: 0,
        stdout: `[dispatch-worker] DONE status=clean exit=0\n${final}\n`,
        stderr: '',
      }
    }
    if (args[0] === 'scripts/check-kernel-review.ts') {
      order.push(`gate ${args.slice(1).join(' ')}`)
      return trailerGate(s)
    }
    if (args.includes('train-parity')) {
      order.push('parity')
      return { status: 0, stdout: '{"ok":true,"note":"covered"}\n', stderr: '' }
    }
    return { status: 0, stdout: '', stderr: '' }
  }
  const r = krv.runKernelReviewChain(s.job, {
    repoRoot: s.repo,
    env: s.env,
    say: (l: string) => lines.push(l),
    spawnSync: spawn,
    exists: () => true,
    ...extra,
  })
  return { r, order, log: lines.join('\n') }
}

describe('host-owned R3-05 review commit from the reviewer verdict line', () => {
  test('(a) committed pin + pass verdict line: host adds the exact Reviewed-by trailer commit', t => {
    const s = setup(t)
    let pinned = ''
    const res = runChain(s, () => {
      commitPin(s)
      pinned = s.git('rev-parse', 'HEAD')
      return verdictLine({ verdict: 'pass' })
    })
    assert.equal(res.r.ok, true, res.log)
    const head = s.git('rev-parse', 'HEAD')
    assert.equal(s.git('rev-parse', 'HEAD^'), pinned, 'exactly one host commit on the reviewer pin')
    assert.equal(res.r.head, head, 'overlap attestation binds the host commit head')
    const trailers = s.git('log', '-1', '--format=%(trailers:only,unfold)')
    assert.equal(
      trailers,
      `Reviewed-by: ${krv.KERNEL_REVIEW_MODEL} ${CASE_ID}\nAuthor-model: ${krv.KERNEL_REVIEW_MODEL}\nFixes: HOST-REVIEW-COMMIT`,
    )
    assert.equal(s.git('show', '--name-only', '--format=', 'HEAD'), '', 'trailer-only commit')
    assert.equal(s.git('status', '--porcelain', '--untracked-files=all'), '', 'clean tree')
    assert.match(res.log, new RegExp(`KERNEL_REVIEW_HOST_COMMIT job=feat case=${CASE_ID} sha=`))
    assert.match(res.log, /KERNEL_REVIEW_PASS job=feat/)
    // Pre-commit probe (fails), post-commit verification (passes), then the two chain gates and parity.
    assert.deepEqual(res.order, [
      'reviewer',
      'gate --base main',
      'gate --base main',
      'gate --base main',
      'gate --fail-on-pending --base main --range-only',
      'parity',
    ])
  })

  test('(b) missing corpus pin fails closed with no host commit', t => {
    const s = setup(t)
    const before = s.git('rev-parse', 'HEAD')
    const res = runChain(s, () => {
      commitPin(s, { corpus: false })
      return verdictLine({ verdict: 'pass' })
    })
    assert.equal(res.r.ok, false, res.log)
    assert.equal(res.r.detail, krv.KERNEL_REVIEW_FAILED)
    assert.match(res.r.reason ?? '', new RegExp(`missing or unparseable corpus pin ${CORPUS}`))
    assert.equal(s.git('rev-parse', 'HEAD^'), before, 'no host commit on the reviewer pin')
    assert.deepEqual(res.order, ['reviewer', 'gate --base main'])
    assert.doesNotMatch(res.log, /KERNEL_REVIEW_HOST_COMMIT|KERNEL_REVIEW_PASS/)
  })

  test('(c) reject verdict never commits and enters the bounded auto-revise flow', t => {
    const s = setup(t)
    const before = s.git('rev-parse', 'HEAD')
    const res = runChain(
      s,
      () => verdictLine({ verdict: 'reject', counterexample: 'anonymous control accepted' }),
      { maxKernelReviewRevisions: 0 },
    )
    assert.equal(res.r.ok, false, res.log)
    assert.match(
      res.r.reason ?? '',
      /^reviewer rejected: KERNEL_REVIEW_REJECT(?: reject_path=\S+\.md)? \(auto-revise spent 0\/0\)$/,
    )
    assert.equal(s.git('rev-parse', 'HEAD'), before, 'no commit on reject')
    assert.deepEqual(res.order, ['reviewer'], 'no gate, no host commit')
    assert.equal(s.git('log', '--format=%B', 'main..HEAD').includes('Reviewed-by:'), false)
    const text = rc.reviewVerdictRejectionText(krv.KERNEL_REVIEW_REJECT, {
      verdict: 'reject',
      bypassCaseId: CASE_ID,
      summary: 'zero boundary',
      counterexample: 'anonymous control accepted',
    })
    assert.equal(
      text,
      `KERNEL_REVIEW_REJECT\nsummary: zero boundary\nbypass case: ${CASE_ID}\ncounterexample: anonymous control accepted`,
    )
  })

  test('(d) reviewer already committed a valid Reviewed-by trailer: host leaves the branch untouched', t => {
    const s = setup(t)
    let reviewed = ''
    const res = runChain(s, () => {
      writePin(s)
      s.git('add', '-A')
      const msg = `review: pin\n\nReviewed-by: ${krv.KERNEL_REVIEW_MODEL} ${CASE_ID}\nAuthor-model: ${krv.KERNEL_REVIEW_MODEL}`
      s.git('commit', '-q', '-m', msg)
      reviewed = s.git('rev-parse', 'HEAD')
      return verdictLine({ verdict: 'pass' })
    })
    assert.equal(res.r.ok, true, res.log)
    assert.equal(s.git('rev-parse', 'HEAD'), reviewed, 'no extra host commit')
    assert.match(res.log, /KERNEL_REVIEW_HOST_COMMIT_SKIPPED job=feat .*already reviewed/)
    assert.equal(s.git('status', '--porcelain', '--untracked-files=all'), '')
  })

  for (const signature of [false, true]) {
    test(`(d2) self-closed branch ${signature ? 'with a valid pin is already-reviewed' : 'without a pin signature fails closed'}`, t => {
      const s = setup(t)
      writePin(s, { signature })
      s.git('add', '-A')
      const msg = `review: pin\n\nReviewed-by: ${krv.KERNEL_REVIEW_MODEL} ${CASE_ID}\nAuthor-model: ${krv.KERNEL_REVIEW_MODEL}`
      s.git('commit', '-q', '-m', msg)
      const head = s.git('rev-parse', 'HEAD')
      const res = rc.commitReviewVerdict({
        worktree: s.repo,
        verdict: { verdict: 'pass', bypassCaseId: CASE_ID, summary: 'zero boundary' },
        reviewerModel: krv.KERNEL_REVIEW_MODEL,
        fixesTrailers: ['HOST-REVIEW-COMMIT'],
        baseGate: [process.execPath, CHECKER, '--base', 'main'],
        parentPostReviews: [],
        spawnSync: (cmd: string, args: readonly string[], opts: SpawnSyncOptions) =>
          cmd === 'git' ? spawnSync(cmd, args, opts) : trailerGate(s),
        env: s.env,
      })
      if (signature) assert.deepEqual(res, { kind: 'already-reviewed' })
      else {
        assert.equal(res.kind, 'failed', JSON.stringify(res))
        assert.match(
          res.detail,
          /missing or unparseable pin signature tests\/parity\/pin-signatures\//,
        )
      }
      assert.equal(s.git('rev-parse', 'HEAD'), head, 'no host commit')
    })
  }

  test('(e) the REAL check-kernel-review range gate accepts the trailer-only host commit', t => {
    const s = setup(t)
    commitPin(s)
    const res = rc.commitReviewVerdict({
      worktree: s.repo,
      verdict: { verdict: 'pass', bypassCaseId: CASE_ID, summary: 'zero boundary' },
      reviewerModel: krv.KERNEL_REVIEW_MODEL,
      fixesTrailers: ['HOST-REVIEW-COMMIT'],
      baseGate: [process.execPath, CHECKER, '--base', 'main', '--root', s.repo],
      parentPostReviews: [],
      spawnSync: (c: string, a: readonly string[], o: SpawnSyncOptions) => spawnSync(c, a, o),
      env: s.env,
    })
    assert.equal(res.kind, 'committed', JSON.stringify(res))
    assert.equal(s.git('status', '--porcelain', '--untracked-files=all'), '')
  })

  for (const [fault, code] of [
    ['setup', 'process.exit(75)'],
    ['timeout', 'setInterval(() => {}, 100)'],
    ['crash', "process.kill(process.pid, 'SIGKILL')"],
    ['spawn', null],
    ['recovered', 'process.exit(75)'],
    ['failed', 'process.exit(1)'],
  ] as const) {
    test(`range gate after the host commit classifies ${fault}`, t => {
      const s = setup(t)
      commitPin(s)
      const before = s.git('rev-parse', 'HEAD')
      let recovered = false
      let postCommitChecks = 0
      const input = {
        worktree: s.repo,
        verdict: { verdict: 'pass' as const, bypassCaseId: CASE_ID, summary: 'zero boundary' },
        reviewerModel: krv.KERNEL_REVIEW_MODEL,
        fixesTrailers: ['HOST-REVIEW-COMMIT'],
        baseGate: [process.execPath, CHECKER, '--base', 'main'],
        parentPostReviews: [],
        spawnSync: (cmd: string, args: readonly string[], opts: SpawnSyncOptions) => {
          if (cmd === 'git') return spawnSync(cmd, args, opts)
          if (s.git('rev-parse', 'HEAD') === before) return trailerGate(s)
          if (recovered) return trailerGate(s)
          postCommitChecks++
          if (fault === 'recovered' && postCommitChecks > 1) return trailerGate(s)
          if (code === null) return spawnSync(join(s.repo, 'missing-range-gate'), [], opts)
          return spawnSync(cmd, ['-e', code], { ...opts, timeout: 1000, killSignal: 'SIGKILL' })
        },
        env: s.env,
      }
      if (fault === 'failed') {
        const result = rc.commitReviewVerdict(input)
        assert.equal(result.kind, 'failed', JSON.stringify(result))
        assert.match(result.detail, /exit=1 after host commit/)
        assert.equal(postCommitChecks, 1)
      } else if (fault === 'recovered') {
        assert.equal(rc.commitReviewVerdict(input).kind, 'committed')
        assert.equal(postCommitChecks, 2)
      } else {
        assert.throws(
          () => rc.commitReviewVerdict(input),
          error => {
            assert.ok(error instanceof Error)
            assert.match(error.message, /host review commit inconclusive .* after host commit/)
            const cause = error.cause as { kind: string; fault: string }
            assert.deepEqual([cause.kind, cause.fault], ['inconclusive', fault])
            return true
          },
        )
        assert.equal(postCommitChecks, 2, 'retry the read-only range gate')
        const committed = s.git('rev-parse', 'HEAD')
        recovered = true
        assert.equal(rc.commitReviewVerdict(input).kind, 'already-reviewed')
        assert.equal(s.git('rev-parse', 'HEAD'), committed, 'retry keeps the existing host commit')
      }
      assert.equal(s.git('rev-parse', 'HEAD^'), before)
    })
  }

  test('malformed verdict line or ANY uncommitted path (lost on a pool node) fails closed', t => {
    const s = setup(t)
    const bad = runChain(s, () => `${rc.REVIEW_VERDICT_MARKER} {"verdict":"maybe"}`)
    assert.equal(bad.r.ok, false)
    assert.match(bad.r.reason ?? '', /KERNEL_REVIEW_VERDICT line: verdict must be/)
    const before = s.git('rev-parse', 'HEAD')
    const uncommitted = runChain(s, () => {
      writePin(s)
      return verdictLine({ verdict: 'pass' })
    })
    assert.equal(uncommitted.r.ok, false)
    assert.match(
      uncommitted.r.reason ?? '',
      new RegExp(`uncommitted path\\(s\\) ${CORPUS},${PIN_SIG}: commit the pin yourself`),
    )
    assert.equal(s.git('rev-parse', 'HEAD'), before)
    assert.equal(
      rc
        .parseReviewVerdict('{"verdict":"pass","bypassCaseId":"../x","summary":"s"}')
        .includes('bypassCaseId'),
      true,
    )
  })

  test('verdict line parse: last marker line wins, the marker needs whitespace, none is absent', () => {
    const pass = verdictLine({ verdict: 'pass' })
    const reject = verdictLine({ verdict: 'reject', counterexample: 'c' })
    assert.deepEqual(rc.reviewVerdictFromStdout(`noise\n  ${reject}\n${pass}\n`), {
      kind: 'verdict',
      verdict: { verdict: 'pass', bypassCaseId: CASE_ID, summary: 'zero boundary' },
    })
    assert.deepEqual(rc.reviewVerdictFromStdout(`${rc.REVIEW_VERDICT_MARKER}X {}`), {
      kind: 'absent',
    })
    assert.deepEqual(rc.reviewVerdictFromStdout(null), { kind: 'absent' })
    assert.equal(rc.reviewVerdictFromStdout(`${rc.REVIEW_VERDICT_MARKER} {`).kind, 'invalid')
  })
})
