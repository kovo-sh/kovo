/**
 * Host-owned R3-05 review commit (scripts/lib/kovo-dispatch-review-commit.mts wired into
 * scripts/lib/kovo-dispatch-kernel-review.mjs `runKernelReviewChain`): the reviewer writes its rejecting FP pin +
 * pin signature + `.kovo-review-verdict.json`; on `pass` the host validates the pin, commits the exact
 * `Reviewed-by:` trailer and the real range checker must pass; a missing pin or a `reject` verdict never commits;
 * a reviewer that already committed its own valid trailer is left untouched. Real git temp repo; the chain tests
 * script the reviewer session and stand in a trailer-presence checker for the ~1s check-kernel-review process,
 * while one test runs the host commit against the REAL `scripts/check-kernel-review.ts` range gate.
 */
import assert from 'node:assert/strict'
import { spawnSync, type SpawnSyncOptions } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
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
const VERDICT = rc.REVIEW_VERDICT_FILE as string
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

/** The reviewer's uncommitted pin + pin signature (either may be omitted to model a broken pin). */
function writePin(s: Repo, { corpus = true, signature = true } = {}) {
  if (corpus)
    s.write(CORPUS, JSON.stringify({ id: CASE_ID, side: 'fp', expected: { confirmed: false } }))
  if (signature) s.write(PIN_SIG, JSON.stringify({ id: CASE_ID, signature: 'alpha/boundary' }))
}
const writeVerdict = (s: Repo, v: Record<string, unknown>) =>
  s.write(VERDICT, JSON.stringify({ bypassCaseId: CASE_ID, summary: 'zero boundary', ...v }))

/** Stand-in range / backlog gate: passes once a `Reviewed-by:` trailer is on main..HEAD (the real one: test (e)). */
function trailerGate(s: Repo): Res {
  const reviewed = s.git('log', '--format=%B', 'main..HEAD').includes('Reviewed-by:')
  return { status: reviewed ? 0 : 1, stdout: '', stderr: reviewed ? '' : 'no Reviewed-by' }
}

/** Runs the real chain on real git; `reviewer` scripts the session, gates + parity are stand-ins. */
function runChain(s: Repo, reviewer: () => void, extra: Record<string, unknown> = {}) {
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
      reviewer()
      return { status: 0, stdout: '[dispatch-worker] DONE status=clean exit=0\n', stderr: '' }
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

describe('host-owned R3-05 review commit from the reviewer verdict file', () => {
  test('(a) pin + pass verdict, no reviewer commit: host commits the exact Reviewed-by trailer', t => {
    const s = setup(t)
    const before = s.git('rev-parse', 'HEAD')
    const res = runChain(s, () => {
      writePin(s)
      writeVerdict(s, { verdict: 'pass' })
    })
    assert.equal(res.r.ok, true, res.log)
    const head = s.git('rev-parse', 'HEAD')
    assert.equal(s.git('rev-parse', 'HEAD^'), before, 'exactly one host commit on top')
    assert.equal(res.r.head, head, 'overlap attestation binds the host commit head')
    const trailers = s.git('log', '-1', '--format=%(trailers:only,unfold)')
    assert.equal(
      trailers,
      `Reviewed-by: ${krv.KERNEL_REVIEW_MODEL} ${CASE_ID}\nAuthor-model: ${krv.KERNEL_REVIEW_MODEL}\nFixes: HOST-REVIEW-COMMIT`,
    )
    assert.deepEqual(s.git('show', '--name-only', '--format=', 'HEAD').split('\n').sort(), [
      CORPUS,
      PIN_SIG,
    ])
    assert.equal(existsSync(join(s.repo, VERDICT)), false, 'verdict consumed')
    assert.equal(s.git('status', '--porcelain', '--untracked-files=all'), '', 'clean tree')
    assert.match(res.log, new RegExp(`KERNEL_REVIEW_HOST_COMMIT job=feat case=${CASE_ID} sha=`))
    assert.match(res.log, /KERNEL_REVIEW_PASS job=feat/)
    // Pre-commit probe (fails), post-commit verification (passes), then the two chain gates and parity.
    assert.deepEqual(res.order, [
      'reviewer',
      'gate --base main',
      'gate --base main',
      'gate --base main',
      'gate --fail-on-pending',
      'parity',
    ])
  })

  test('(b) missing corpus pin fails closed with no host commit', t => {
    const s = setup(t)
    const before = s.git('rev-parse', 'HEAD')
    const res = runChain(s, () => {
      writePin(s, { corpus: false })
      writeVerdict(s, { verdict: 'pass' })
    })
    assert.equal(res.r.ok, false, res.log)
    assert.equal(res.r.detail, krv.KERNEL_REVIEW_FAILED)
    assert.match(res.r.reason ?? '', new RegExp(`missing or unparseable corpus pin ${CORPUS}`))
    assert.equal(s.git('rev-parse', 'HEAD'), before)
    assert.deepEqual(res.order, ['reviewer', 'gate --base main'])
    assert.doesNotMatch(res.log, /KERNEL_REVIEW_HOST_COMMIT|KERNEL_REVIEW_PASS/)
  })

  test('(c) reject verdict never commits and enters the bounded auto-revise flow', t => {
    const s = setup(t)
    const before = s.git('rev-parse', 'HEAD')
    const res = runChain(
      s,
      () => {
        writePin(s)
        writeVerdict(s, { verdict: 'reject', counterexample: 'anonymous control accepted' })
      },
      { maxKernelReviewRevisions: 0 },
    )
    assert.equal(res.r.ok, false, res.log)
    assert.match(
      res.r.reason ?? '',
      /^reviewer rejected: KERNEL_REVIEW_REJECT \(auto-revise spent 0\/0\)$/,
    )
    assert.equal(s.git('rev-parse', 'HEAD'), before, 'no commit on reject')
    assert.deepEqual(res.order, ['reviewer'], 'no gate, no host commit')
    assert.equal(existsSync(join(s.repo, VERDICT)), false, 'verdict consumed')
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
      writeVerdict(s, { verdict: 'pass' })
    })
    assert.equal(res.r.ok, true, res.log)
    assert.equal(s.git('rev-parse', 'HEAD'), reviewed, 'no extra host commit')
    assert.match(res.log, /KERNEL_REVIEW_HOST_COMMIT_SKIPPED job=feat .*already reviewed/)
    assert.equal(s.git('status', '--porcelain', '--untracked-files=all'), '')
  })

  test('(e) the REAL check-kernel-review range gate accepts the host commit', t => {
    const s = setup(t)
    writePin(s)
    const res = rc.commitReviewVerdict({
      worktree: s.repo,
      verdict: { verdict: 'pass', bypassCaseId: CASE_ID, summary: 'zero boundary' },
      reviewerModel: krv.KERNEL_REVIEW_MODEL,
      fixesTrailers: ['HOST-REVIEW-COMMIT'],
      baseGate: [process.execPath, CHECKER, '--base', 'main', '--root', s.repo],
      spawnSync: (c: string, a: readonly string[], o: SpawnSyncOptions) => spawnSync(c, a, o),
      env: s.env,
    })
    assert.equal(res.kind, 'committed', JSON.stringify(res))
    assert.equal(s.git('status', '--porcelain', '--untracked-files=all'), '')
  })

  test('malformed verdict or a non-pin uncommitted edit fails closed', t => {
    const s = setup(t)
    const bad = runChain(s, () => s.write(VERDICT, '{"verdict":"maybe"}'))
    assert.equal(bad.r.ok, false)
    assert.match(bad.r.reason ?? '', /\.kovo-review-verdict\.json: verdict must be/)
    const before = s.git('rev-parse', 'HEAD')
    const foreign = runChain(s, () => {
      writePin(s)
      s.write(IMPL, fn('>'))
      writeVerdict(s, { verdict: 'pass' })
    })
    assert.equal(foreign.r.ok, false)
    assert.match(
      foreign.r.reason ?? '',
      new RegExp(`non-pin path\\(s\\) the host never stages: ${IMPL}`),
    )
    assert.equal(s.git('rev-parse', 'HEAD'), before)
    assert.equal(
      rc
        .parseReviewVerdict('{"verdict":"pass","bypassCaseId":"../x","summary":"s"}')
        .includes('bypassCaseId'),
      true,
    )
  })
})
