/**
 * Branch-local `Post-review: pending <id>` closure on an independent kernel review `pass`
 * (scripts/lib/kovo-dispatch-review-commit.mts `branchLocalOpenPostReviews` + `commitReviewVerdict`, wired into
 * scripts/lib/kovo-dispatch-kernel-review.mjs). The deadlock this guards: an AUTO_REPAIR commit carrying
 * `Post-review: pending <id>`, then a full-range review that passes with `Reviewed-by:` but no
 * `Closes-post-review: <id>`, leaves the REAL `check-kernel-review.ts --fail-on-pending` failing forever.
 * Real git temp repos; the `--fail-on-pending` verdicts come from the real checker process.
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
const CASE_ID = 'fp-post-review-close-case'
const BRANCH_ID = 'auto-repair-close-01'
const BASE_ID = 'base-open-unrelated-01'
const MODEL = krv.KERNEL_REVIEW_MODEL as string
const fn = (op: string) => `export function alpha(n: number): boolean {\n  return n ${op} 0\n}\n`

type Res = { status: number | null; stdout?: string; stderr?: string }

function tmp(t: TestContext, prefix: string) {
  const d = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(d, { recursive: true, force: true }))
  return d
}

/**
 * main (manifest {IMPL}; with `baseOpen`, an unrelated open `Post-review: pending` on main) + agents/feat: one
 * AUTO_REPAIR kernel commit carrying `Fixes:` and the branch-local `Post-review: pending <BRANCH_ID>`.
 */
function setup(t: TestContext, { baseOpen = false } = {}) {
  const repo = tmp(t, 'kovo-post-review-close-')
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    GIT_AUTHOR_NAME: 'post-review-close-test',
    GIT_AUTHOR_EMAIL: 'post-review-close@test.local',
    GIT_COMMITTER_NAME: 'post-review-close-test',
    GIT_COMMITTER_EMAIL: 'post-review-close@test.local',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    KOVO_GATE_STATE_DIR: tmp(t, 'kovo-post-review-close-state-'),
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
  write(MANIFEST, JSON.stringify({ version: 1, files: [IMPL] }))
  write(IMPL, fn('>'))
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  if (baseOpen)
    git(
      'commit',
      '-q',
      '--allow-empty',
      '-m',
      `base: optimistic\n\nPost-review: pending ${BASE_ID}`,
    )
  git('checkout', '-q', '-b', 'agents/feat')
  write(IMPL, fn('>='))
  const msg = `fix: AUTO_REPAIR kernel change\n\nFixes: POST-REVIEW-CLOSE\nPost-review: pending ${BRANCH_ID}`
  git('commit', '-q', '-am', msg)
  const job = {
    stream: 'feat',
    mode: 'implement',
    branch: 'agents/feat',
    localWorktree: repo,
    autoMerge: true,
    kernelLane: true,
  }
  return { repo, env, git, write, job, pendingSha: git('rev-parse', 'HEAD') }
}
type Repo = ReturnType<typeof setup>

/** The reviewer's committed pin (+ its own `Reviewed-by:` when `reviewedBy`), Author-model attested. */
function commitPin(s: Repo, { reviewedBy = false } = {}) {
  s.write(
    `tests/parity/corpus/${CASE_ID}.json`,
    JSON.stringify({ id: CASE_ID, side: 'fp', expected: { confirmed: false } }),
  )
  s.write(
    `tests/parity/pin-signatures/${CASE_ID}.json`,
    JSON.stringify({ id: CASE_ID, signature: 'alpha/boundary' }),
  )
  s.git('add', '-A')
  const review = reviewedBy ? `Reviewed-by: ${MODEL} ${CASE_ID}\n` : ''
  s.git('commit', '-q', '-m', `test: pin ${CASE_ID}\n\n${review}Author-model: ${MODEL}`)
}

const verdictLine = (v: Record<string, unknown>) =>
  `${rc.REVIEW_VERDICT_MARKER} ${JSON.stringify({ bypassCaseId: CASE_ID, summary: 'zero boundary', ...v })}`

/** The REAL `check-kernel-review.ts --fail-on-pending` backlog gate on the temp repo. */
function failOnPending(s: Repo): Res & { json: { open: Array<{ reviewId: string }> } } {
  const args = [CHECKER, '--fail-on-pending', '--json', '--root', s.repo]
  const r = spawnSync(process.execPath, args, { cwd: s.repo, env: s.env, encoding: 'utf8' })
  return { ...r, json: JSON.parse(r.stdout) }
}

const closesOf = (s: Repo, range: string) =>
  s
    .git('log', '--format=%(trailers:key=Closes-post-review,valueonly)', range)
    .split('\n')
    .filter(Boolean)

/** Real git + the stand-in range gate (optimistic `Post-review:` pass, as the real checker) for direct calls. */
function commitDirect(s: Repo, parentPostReviews: readonly string[] = []) {
  return rc.commitReviewVerdict({
    worktree: s.repo,
    verdict: { verdict: 'pass', bypassCaseId: CASE_ID, summary: 'zero boundary' },
    reviewerModel: MODEL,
    fixesTrailers: ['POST-REVIEW-CLOSE'],
    baseGate: ['range-gate', '--base', 'main'],
    parentPostReviews,
    spawnSync: (c: string, a: readonly string[], o: SpawnSyncOptions) =>
      c === 'range-gate' ? { status: 0, stdout: '', stderr: '' } : spawnSync(c, a, o),
    env: s.env,
  })
}

/** The real chain; the reviewer session is scripted, `--base` stands in, `--fail-on-pending` is the REAL checker. */
function runChain(s: Repo, reviewer: () => string, extra: Record<string, unknown> = {}) {
  const prompts: string[] = []
  const lines: string[] = []
  const spawn = (cmd: string, args: string[], opts: SpawnSyncOptions): Res => {
    const line = [cmd, ...args].join(' ')
    if (cmd === 'git') return spawnSync(cmd, args, { ...opts, env: s.env, encoding: 'utf8' })
    if (line.includes('kernel-format-equivalence.ts')) return { status: 1, stdout: '', stderr: '' }
    if (line.includes('scripts/dispatch-worker.mjs')) {
      prompts.push(readFileSync(args[args.indexOf('--prompt-file') + 1]!, 'utf8'))
      return {
        status: 0,
        stdout: `[dispatch-worker] DONE status=clean exit=0\n${reviewer()}\n`,
        stderr: '',
      }
    }
    if (args[0] === 'scripts/check-kernel-review.ts')
      return args[1] === '--fail-on-pending'
        ? failOnPending(s)
        : { status: 0, stdout: '', stderr: '' }
    if (args.includes('train-parity'))
      return { status: 0, stdout: '{"ok":true,"note":"covered"}\n', stderr: '' }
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
  return { r, prompts, log: lines.join('\n') }
}

describe('branch-local Post-review: pending closes on an independent kernel review pass', () => {
  test('(a)+(d) ID injected into the reviewer brief; pass host commit closes it; real --fail-on-pending exits 0', t => {
    const s = setup(t)
    assert.equal(failOnPending(s).status, 1, 'deadlock precondition: the branch-local ID is open')
    const res = runChain(s, () => {
      commitPin(s)
      return verdictLine({ verdict: 'pass' })
    })
    assert.equal(res.r.ok, true, res.log)
    assert.equal(res.prompts.length, 1)
    assert.match(res.prompts[0]!, /## Branch-local open post-reviews/)
    assert.match(
      res.prompts[0]!,
      new RegExp(`\`${BRANCH_ID}\` \\(pending commit \`${s.pendingSha.slice(0, 12)}\`\\)`),
    )
    assert.ok(res.prompts[0]!.includes(`\`Closes-post-review: ${BRANCH_ID}\``))
    assert.equal(
      s.git('log', '-1', '--format=%(trailers:only,unfold)'),
      [
        `Reviewed-by: ${MODEL} ${CASE_ID}`,
        `Author-model: ${MODEL}`,
        'Fixes: POST-REVIEW-CLOSE',
        `Closes-post-review: ${BRANCH_ID}`,
      ].join('\n'),
    )
    assert.match(
      res.log,
      new RegExp(`KERNEL_REVIEW_HOST_COMMIT job=feat case=${CASE_ID} sha=\\w+ closes=${BRANCH_ID}`),
    )
    assert.equal(failOnPending(s).status, 0)
  })

  test('(b) an unrelated open ID at the base is never auto-closed (and never named in the brief)', t => {
    const s = setup(t, { baseOpen: true })
    const open = rc.branchLocalOpenPostReviews({ worktree: s.repo, spawnSync, env: s.env }, 'main')
    assert.deepEqual(open, [{ id: BRANCH_ID, pendingSha: s.pendingSha }])
    assert.doesNotMatch(rc.postReviewClosePromptSection(open, 'main', []), new RegExp(BASE_ID))
    commitPin(s)
    const res = commitDirect(s)
    assert.equal(res.kind, 'committed', JSON.stringify(res))
    assert.deepEqual(res.closedPostReviews, [BRANCH_ID])
    assert.deepEqual(closesOf(s, 'main..HEAD'), [BRANCH_ID])
    const backlog = failOnPending(s)
    assert.equal(backlog.status, 1, 'the base obligation stays open')
    assert.deepEqual(
      backlog.json.open.map(o => o.reviewId),
      [BASE_ID],
    )
  })

  test('(b2) a kernel P0 fix-forward closes its parent post-review (DAG closesPostReviews) on main', t => {
    const s = setup(t, { baseOpen: true })
    const prompt = rc.postReviewClosePromptSection([], 'main', [BASE_ID])
    assert.match(prompt, new RegExp(`Closes-post-review: ${BASE_ID}`))
    commitPin(s, { reviewedBy: true }) // a reviewer self-commit closes no parent: the host still commits
    const res = commitDirect(s, [BASE_ID])
    assert.equal(res.kind, 'committed', JSON.stringify(res))
    assert.deepEqual([...res.closedPostReviews].sort(), [BASE_ID, BRANCH_ID].sort())
    assert.equal(failOnPending(s).status, 0, 'branch-local and parent obligations both close')
    // Idempotent: once closed in range, a re-run of the host step is already-reviewed.
    assert.equal(commitDirect(s, [BASE_ID]).kind, 'already-reviewed')
    assert.equal(rc.parentPostReviewsProblem([BASE_ID]), null)
    assert.match(rc.parentPostReviewsProblem([]) ?? '', /non-empty/)
    assert.match(rc.parentPostReviewsProblem(['<id>']) ?? '', /non-concrete/)
  })

  test('(c) a reject verdict emits ZERO Closes-post-review trailers', t => {
    const s = setup(t)
    const before = s.git('rev-parse', 'HEAD')
    const res = runChain(
      s,
      () => verdictLine({ verdict: 'reject', counterexample: 'control accepted' }),
      {
        maxKernelReviewRevisions: 0,
      },
    )
    assert.equal(res.r.ok, false, res.log)
    assert.match(res.prompts[0]!, new RegExp(`Closes-post-review: ${BRANCH_ID}`))
    assert.equal(s.git('rev-parse', 'HEAD'), before, 'no commit on reject')
    assert.deepEqual(closesOf(s, 'main..HEAD'), [])
  })

  test('reviewer committed its own Reviewed-by after the pending commit: host mirrors it + closes the ID', t => {
    const s = setup(t)
    commitPin(s, { reviewedBy: true })
    const reviewerSha = s.git('rev-parse', 'HEAD')
    assert.equal(failOnPending(s).status, 1, 'the reviewer trailer alone leaves the ID open')
    const res = commitDirect(s)
    assert.equal(res.kind, 'committed', JSON.stringify(res))
    assert.equal(s.git('rev-parse', 'HEAD^'), reviewerSha)
    assert.equal(s.git('show', '--name-only', '--format=', 'HEAD'), '', 'trailer-only commit')
    const trailers = s.git('log', '-1', '--format=%(trailers:only,unfold)').split('\n')
    assert.ok(trailers.includes(`Reviewed-by: ${MODEL} ${CASE_ID}`))
    assert.ok(trailers.includes(`Closes-post-review: ${BRANCH_ID}`))
    assert.equal(failOnPending(s).status, 0)
    assert.deepEqual(commitDirect(s), { kind: 'already-reviewed' }, 'closed: idempotent re-run')
  })

  test('reviewer Reviewed-by that predates the pending commit is never mirrored (fails closed)', t => {
    const s = setup(t)
    s.git('reset', '-q', '--hard', 'main')
    commitPin(s, { reviewedBy: true })
    s.write(IMPL, fn('>='))
    s.git(
      'commit',
      '-q',
      '-am',
      `fix: AUTO_REPAIR\n\nFixes: POST-REVIEW-CLOSE\nPost-review: pending ${BRANCH_ID}`,
    )
    const before = s.git('rev-parse', 'HEAD')
    const res = commitDirect(s)
    assert.equal(res.kind, 'failed')
    assert.match(res.detail, /do not strictly descend from every open pending commit/)
    assert.equal(s.git('rev-parse', 'HEAD'), before)
  })

  test('a range closer (Closes-post-review + Reviewed-by after the pending commit) leaves nothing open', t => {
    const s = setup(t)
    commitPin(s)
    const msg = `review\n\nReviewed-by: ${MODEL} ${CASE_ID}\nCloses-post-review: ${BRANCH_ID}`
    s.git('commit', '-q', '--allow-empty', '-m', msg)
    const g = { worktree: s.repo, spawnSync, env: s.env }
    assert.deepEqual(rc.branchLocalOpenPostReviews(g, 'main'), [])
    assert.equal(rc.postReviewClosePromptSection([], 'main', []), '')
    assert.deepEqual(commitDirect(s), { kind: 'already-reviewed' })
  })
})
