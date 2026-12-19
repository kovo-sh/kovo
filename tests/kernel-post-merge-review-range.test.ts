/**
 * Async R3-05 kernel post-review: the landing range and the pre-round fuzz verdict.
 *   - a pending commit landed through a merge commit M (with a later landing on top) reviews `M^1..M`;
 *   - a fast-forward landing reviews the branch's own commits, bounded by the previous stamped main tip;
 *   - a pool fuzz red only on the suite's typed budget overrun is an infra fault (`review_error`); a failing fuzz
 *     case is still `R305_REJECTED`;
 *   - a rejection settles its range (`findings_filed`, same write as its content-addressed P0 rows): closing its P0s
 *     never re-dispatches it, a child started for it anyway skips (`range_settled`), a re-find of the same finding
 *     files no second id, a legacy (unsettled) rejection re-runs once, and a review that died before persisting stays
 *     retryable.
 * Real git, the real check-kernel-review.ts and real `post-land-orchestrator.mts` -> kernel-post-merge-review child ->
 * redblue loop processes; only the fuzz suite and the pool scheduler (tests/helpers/fake-pool-scheduler.mts) are
 * stand-ins.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { type spawn, spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { EventEmitter } from 'node:events'
import { runPostMergeKernelLane } from '../scripts/lib/kernel-async-post-review.mts'
import { dispatchKernelPostReviews } from '../scripts/lib/kernel-post-merge-review.mts'
import {
  type LedgerRecord,
  appendLedger,
  closeFinding,
  foldLedger,
  ledgerPath,
  readLedger,
} from '../scripts/lib/post-merge-review-ledger.mts'
import type { ScopeProbe } from '../scripts/lib/post-merge-review-spawn.mts'
import { foldReviewStates } from '../scripts/lib/post-merge-review-state.mts'
import { withKernelReviewerHost } from './helpers/review-host-unit.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CHECKER = join(REPO_ROOT, 'scripts/check-kernel-review.ts')
const ORCHESTRATOR = join(REPO_ROOT, 'scripts/post-land-orchestrator.mts')
const VERDICT_LIB = pathToFileURL(join(REPO_ROOT, 'scripts/lib/fuzz-failure-verdict.mts')).href
const IMPL = 'src/server/kernel/oracles/alpha-oracle.ts'
const FUZZ_TEST = 'tests/kernel-property-fn-fp-fuzzer.test.ts'
/** Per real-process child; a hang guard, not a latency budget. */
const CHILD_HANG_GUARD_MS = 30_000
const CHECK_WRAPPER = `import { type spawn, spawnSync } from 'node:child_process'
const argv = [${JSON.stringify(CHECKER)}, ...process.argv.slice(2), '--root', process.cwd()]
process.exitCode = spawnSync(process.execPath, argv, { stdio: 'inherit' }).status ?? 1
`
const GREEN_FUZZ = "import { test } from 'node:test'\ntest('fp fuzz stand-in', () => {})\n"
const BUDGET_FUZZ = `import { test } from 'node:test'
import { TestBudgetOverrunError } from ${JSON.stringify(VERDICT_LIB)}
test('fp cases', () => {})
test('suite budget', () => { throw new TestBudgetOverrunError('cpu', 3834, 3500, 'fuzz stand-in') })
`
const CASE_FUZZ = `import { test } from 'node:test'
import assert from 'node:assert/strict'
test('oracle=alpha seed=0x1 clean twin', () => { assert.deepEqual(['UNEXPECTED FALSE POSITIVE'], []) })
`

function sandbox(t: TestContext, fuzz = GREEN_FUZZ) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-kpmr-range-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const [repo, state, home] = ['repo', 'state', 'home'].map(d => join(root, d))
  for (const d of [state, home]) mkdirSync(d, { recursive: true })
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    GIT_AUTHOR_NAME: 'r305',
    GIT_AUTHOR_EMAIL: 'r305@test.local',
    GIT_COMMITTER_NAME: 'r305',
    GIT_COMMITTER_EMAIL: 'r305@test.local',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    HOME: home,
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    KOVO_R305_POOL_SCHEDULER_BIN: join(REPO_ROOT, 'tests/helpers/fake-pool-scheduler.mts'),
    KOVO_VERIFY_QUEUE_PATH: join(state, 'verify-queue.jsonl'),
    // The review child runs unscoped here: no real transient systemd scope from a test (post-merge-review-spawn.mts).
    KOVO_WORKER_MEM_CAP: '0',
  }
  for (const k of ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE', 'NODE_TEST_CONTEXT', 'CI'])
    delete env[k]
  delete env.KOVO_COMPUTE_POOL
  Object.assign(env, withKernelReviewerHost(t, env)) // consumer unit PATH + a resolvable reviewer CLI
  const git = (cwd: string, ...args: string[]) => {
    const r = spawnSync('git', args, { cwd, encoding: 'utf8', env })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const write = (cwd: string, file: string, body: string) => {
    mkdirSync(dirname(join(cwd, file)), { recursive: true })
    writeFileSync(join(cwd, file), body)
  }
  const fn = (op: string) => `export function alpha(n: number): boolean {\n  return n ${op} 0\n}\n`
  const stampMainTip = (sha: string) =>
    git(
      repo,
      'notes',
      '--ref=refs/notes/merge-gate',
      'add',
      '-f',
      '-m',
      'merge-gate: PASS t t',
      sha,
    )
  mkdirSync(repo)
  git(repo, 'init', '-q', '-b', 'main')
  write(repo, 'scripts/kernel-manifest.json', JSON.stringify({ version: 1, files: [IMPL] }))
  write(repo, 'scripts/check-kernel-review.ts', CHECK_WRAPPER)
  write(repo, FUZZ_TEST, fuzz)
  write(repo, IMPL, fn('>'))
  git(repo, 'add', '-A')
  git(repo, 'commit', '-q', '-m', 'base')
  const base = git(repo, 'rev-parse', 'HEAD')
  stampMainTip(base)
  const branch = 'agents/feat-a'
  const wt = join(root, 'wt', 'feat-a')
  git(repo, 'worktree', 'add', '-q', '-b', branch, wt, 'main')
  write(wt, IMPL, fn('>='))
  git(wt, 'add', '-A')
  git(wt, 'commit', '-q', '-m', 'feat: kernel boundary >=')
  const job = { stream: 'feat-a', branch, localWorktree: wt, baseSha: base }
  const lines: string[] = []
  const lane = runPostMergeKernelLane(job, { repoRoot: repo, env, say: l => void lines.push(l) })
  assert.ok(lane.ok && lane.postReviewId, lines.join('\n'))
  const pending = git(repo, 'rev-parse', branch)
  const commitOnBranch = () => {
    write(
      wt,
      'scripts/kernel-manifest.json',
      JSON.stringify({ version: 1, files: [IMPL], regen: 1 }),
    )
    git(wt, 'add', '-A')
    git(wt, 'commit', '-q', '-m', 'chore(kernel-manifest): regen after the stamp')
  }
  /** Land an unrelated branch through its own merge commit (a later landing on top). */
  const landOther = (name: string) => {
    git(repo, 'checkout', '-q', '-b', `agents/${name}`, 'main')
    write(repo, `docs/${name}.md`, `${name}\n`)
    git(repo, 'add', '-A')
    git(repo, 'commit', '-q', '-m', name)
    git(repo, 'checkout', '-q', 'main')
    git(
      repo,
      'merge',
      '-q',
      '--no-ff',
      '-m',
      `Merge agents/${name} (merge batch)`,
      `agents/${name}`,
    )
    const tip = git(repo, 'rev-parse', 'HEAD')
    stampMainTip(tip)
    return tip
  }
  const orchestrate = (dryRun: boolean) => {
    const landing = git(repo, 'rev-parse', 'HEAD')
    const args = [
      ORCHESTRATOR,
      '--json',
      '--repo-dir',
      repo,
      '--state-dir',
      state,
      '--sha',
      landing,
    ]
    const p = spawnSync(process.execPath, dryRun ? [...args, '--dry-run'] : args, {
      cwd: repo,
      env,
      encoding: 'utf8',
      timeout: CHILD_HANG_GUARD_MS,
    })
    return {
      status: p.status,
      stderr: p.stderr,
      report: JSON.parse(p.stdout) as Record<string, unknown>,
    }
  }
  return {
    ...{
      root,
      repo,
      state,
      env,
      git,
      base,
      branch,
      pending,
      landOther,
      commitOnBranch,
      orchestrate,
    },
    rid: lane.postReviewId,
  }
}

test('a pending commit landed inside a merged branch reviews M^1..M, even under later landings', t => {
  const s = sandbox(t)
  s.landOther('pre') // main moved after the branch forked: M^1 is not the branch's fork point
  s.commitOnBranch() // the real shape (2092cd4d7f7): a manifest regen on top of the pending stamp
  s.git(s.repo, 'merge', '-q', '--no-ff', '-m', `Merge ${s.branch} (merge batch)`, s.branch)
  const m = s.git(s.repo, 'rev-parse', 'HEAD')
  s.landOther('post')
  const run = s.orchestrate(true)
  assert.equal(run.status, 0, run.stderr)
  assert.deepEqual(run.report.kernelReviews, [
    { kind: 'dispatched', id: s.rid, base: s.git(s.repo, 'rev-parse', `${m}^1`), head: m },
  ])
})

test('a fast-forward landing reviews the branch commits from the previous stamped main tip', t => {
  const s = sandbox(t)
  s.git(s.repo, 'merge', '-q', '--ff-only', s.branch)
  const run = s.orchestrate(true)
  assert.equal(run.status, 0, run.stderr)
  assert.deepEqual(run.report.kernelReviews, [
    { kind: 'dispatched', id: s.rid, base: s.base, head: s.pending },
  ])
})

test('a fast-forward landing with no stamped main tip below it fails closed', t => {
  const s = sandbox(t)
  s.git(s.repo, 'notes', '--ref=refs/notes/merge-gate', 'remove', s.base)
  s.git(s.repo, 'merge', '-q', '--ff-only', s.branch)
  const run = s.orchestrate(true)
  assert.equal(run.status, 1)
  const [k] = run.report.kernelReviews as Array<{ kind: string; detail: string }>
  assert.equal(k?.kind, 'error')
  assert.match(k.detail, /no earlier stamped main tip/)
})

type Row = {
  kind: string
  reviewId: string
  verdict?: string
  reason?: string
  id?: string
  ids?: string[]
  base?: string
  head?: string
}
async function settledReview(s: ReturnType<typeof sandbox>): Promise<Row[]> {
  const ledger = join(s.state, 'post-merge-reviews.jsonl')
  const rows = () =>
    existsSync(ledger)
      ? readFileSync(ledger, 'utf8')
          .split('\n')
          .filter(Boolean)
          .map(l => JSON.parse(l) as Row)
          .filter(r => r.reviewId === `kernel-${s.rid}`)
      : []
  const deadline = Date.now() + 2 * CHILD_HANG_GUARD_MS
  while (!rows().some(r => r.kind === 'review_done' || r.kind === 'review_error')) {
    assert.ok(Date.now() < deadline, `review never settled: ${JSON.stringify(rows())}`)
    await new Promise(r => setTimeout(r, 100))
  }
  return rows()
}

test('a pool fuzz red only on its budget overrun is review_error, never a rejection', async t => {
  const s = sandbox(t, BUDGET_FUZZ)
  s.git(s.repo, 'merge', '-q', '--no-ff', '-m', `Merge ${s.branch} (merge batch)`, s.branch)
  const run = s.orchestrate(false)
  assert.equal(run.status, 0, run.stderr)
  const rows = await settledReview(s)
  assert.ok(!rows.some(r => r.kind === 'review_done'), JSON.stringify(rows))
  const err = rows.find(r => r.kind === 'review_error')
  assert.match(err?.reason ?? '', /^pool fuzz infra fault on fake-node-1 \(timeout: /)
  assert.ok(!rows.some(r => r.kind === 'finding'), 'no P0 for a budget overrun')
})

/** Re-run the review child itself over the range its first run reviewed (a re-roll of the same review). */
function rerunChild(s: ReturnType<typeof sandbox>, started: Row) {
  const args = ['run', '--review-id', s.rid, '--pending-sha', s.pending, '--base', started.base!]
  args.push('--head', started.head!, '--repo-dir', s.repo, '--state-dir', s.state)
  const child = join(REPO_ROOT, 'scripts/lib/kernel-post-merge-review.mts')
  return spawnSync(process.execPath, [child, ...args], {
    cwd: s.repo,
    env: s.env,
    encoding: 'utf8',
    timeout: CHILD_HANG_GUARD_MS,
  })
}

test('a failing fuzz case is R305_REJECTED with a content-id P0, settled: closing it never re-dispatches', async t => {
  const s = sandbox(t, CASE_FUZZ)
  s.git(s.repo, 'merge', '-q', '--no-ff', '-m', `Merge ${s.branch} (merge batch)`, s.branch)
  const run = s.orchestrate(false)
  assert.equal(run.status, 0, run.stderr)
  const rows = await settledReview(s)
  assert.equal(
    rows.find(r => r.kind === 'review_done')?.verdict,
    'R305_REJECTED',
    JSON.stringify(rows),
  )
  const [finding, ...extra] = rows.filter(r => r.kind === 'finding')
  assert.equal(extra.length, 0, JSON.stringify(rows))
  assert.match(finding!.id!, new RegExp(`^kernel-${s.rid}-p0-[0-9a-f]{10}$`))
  // Settled in the same write, after the rows and the outcome.
  assert.deepEqual(
    rows.slice(-3).map(r => r.kind),
    ['finding', 'review_done', 'findings_filed'],
  )
  assert.deepEqual(rows.at(-1)?.ids, [finding!.id])
  assert.deepEqual([rows.at(-1)?.base, rows.at(-1)?.head], [rows.at(-2)?.base, rows.at(-2)?.head])
  const pending = s.orchestrate(true)
  assert.deepEqual(pending.report.kernelReviews, [{ kind: 'awaiting_fix', id: s.rid }])
  // A fix-forward closes every P0: the settled review stays terminal (its Post-review id stays open for release).
  closeFinding(ledgerPath(s.state), finding!.id!, 'fixforward0001', { kind: 'fix' })
  const after = s.orchestrate(true)
  assert.equal(after.status, 0, after.stderr)
  assert.deepEqual(after.report.kernelReviews, [{ kind: 'findings_filed', id: s.rid }])
  // A child started for the settled range anyway (stale / racing launcher) never reaches the reviewer.
  const started = rows.find(r => r.kind === 'review_started')!
  const stale = rerunChild(s, started)
  assert.equal(stale.status, 0, stale.stderr)
  assert.match(
    stale.stderr,
    /R305_POST_MERGE_SETTLED id=\S+ prior=findings_filed \(no review run\)/,
  )
  assert.doesNotMatch(stale.stderr, /R305_POST_MERGE_REJECTED/)
  // A new range of the same id is a fresh review; the same finding re-found maps to the same (closed) id.
  const again = rerunChild(s, { ...started, base: s.pending })
  assert.equal(again.status, 1, again.stderr)
  assert.match(again.stderr, /R305_POST_MERGE_REJECTED id=\S+ p0=0 refound=1 backlog=none/)
  const { records } = readLedger(ledgerPath(s.state))
  assert.deepEqual(
    records.flatMap(r => (r.kind === 'review_skipped' ? [[r.reason, r.base, r.head]] : [])),
    [['range_settled', started.base, started.head]],
  )
  assert.equal(records.filter(r => r.kind === 'finding').length, 1)
  const folded = foldLedger(records).findings
  assert.deepEqual(
    folded.map(f => [f.id, f.status]),
    [[finding!.id, 'closed']],
  )
})

/** A fixture ledger for the sandbox's review: a fast-forward landing reviews `base..pending`. */
function seedLedger(s: ReturnType<typeof sandbox>, tail: (range: SeedRange) => LedgerRecord[]) {
  const range = { reviewId: `kernel-${s.rid}`, base: s.base, head: s.pending, landed: [s.pending] }
  const ts = '2026-12-17T00:00:00.000Z'
  const started = { kind: 'review_started' as const, ...range, ts, backstopSec: 1 }
  appendLedger(ledgerPath(s.state), [started, ...tail(range)])
  return range
}
type SeedRange = { reviewId: string; base: string; head: string; landed: string[] }

test('backfill: a legacy rejected review (no findings_filed) with all P0s closed re-runs once, then settles', async t => {
  const s = sandbox(t, CASE_FUZZ)
  s.git(s.repo, 'merge', '-q', '--ff-only', s.branch)
  const legacy = `kernel-${s.rid}-p0-1`
  const ts = '2026-12-17T00:00:01.000Z'
  const range = seedLedger(s, () => [])
  appendLedger(ledgerPath(s.state), [
    {
      kind: 'finding',
      id: legacy,
      ...range,
      severity: 'P0',
      ruleId: 'R3-05',
      file: 'src/server/kernel/object-binding-graph.ts',
      line: 171,
      edge: null,
      proof: 'legacy ordinal finding',
      branch: null,
      blame: 'legacy',
      status: 'open',
      ts,
    },
    { kind: 'review_done', ...range, ts, verdict: 'R305_REJECTED', findings: 1, openP0: 1 },
    { kind: 'close', id: legacy, by: 'fixforward0001', verdict: { kind: 'fix' }, ts },
  ])
  const dry = s.orchestrate(true)
  assert.deepEqual(dry.report.kernelReviews, [
    { kind: 'dispatched', id: s.rid, base: s.base, head: s.pending },
  ])
  const run = s.orchestrate(false)
  assert.equal(run.status, 0, run.stderr)
  const deadline = Date.now() + 2 * CHILD_HANG_GUARD_MS
  const settled = () =>
    foldReviewStates(readLedger(ledgerPath(s.state)).records).get(`kernel-${s.rid}`)
  while (!settled()?.filedRanges.size) {
    assert.ok(Date.now() < deadline, 'the re-run never settled')
    await new Promise(r => setTimeout(r, 100))
  }
  // Its findings file under the new content id, open, beside the closed legacy one.
  const findings = foldLedger(readLedger(ledgerPath(s.state)).records).findings
  const fresh = findings.filter(f => f.id !== legacy)
  assert.deepEqual(findings.find(f => f.id === legacy)?.status, 'closed')
  assert.equal(fresh.length, 1)
  assert.equal(fresh[0]!.status, 'open')
  assert.match(fresh[0]!.id, /-p0-[0-9a-f]{10}$/)
  closeFinding(ledgerPath(s.state), fresh[0]!.id, 'fixforward0002', { kind: 'fix' })
  assert.deepEqual(s.orchestrate(true).report.kernelReviews, [
    { kind: 'findings_filed', id: s.rid },
  ])
})

test('a review that died before persisting its findings stays retryable', t => {
  const s = sandbox(t)
  s.git(s.repo, 'merge', '-q', '--ff-only', s.branch)
  seedLedger(s, range => [
    {
      kind: 'review_error',
      gateFailures: [],
      ...range,
      ts: '2026-12-17T00:00:02.000Z',
      reason: 'orphaned: no outcome within 1s',
      errorClass: 'review_orphaned',
    },
  ])
  assert.deepEqual(s.orchestrate(true).report.kernelReviews, [
    { kind: 'dispatched', id: s.rid, base: s.base, head: s.pending },
  ])
})

/** User systemd answers the memcap probe (`systemd-run --version`, `systemctl --user show <slice>`). */
const systemdUp: ScopeProbe = {
  env: { KOVO_POOL_OFF: '1' },
  run: cmd => ({
    status: 0,
    stdout: cmd === 'systemctl' ? 'MemoryMax=infinity\n' : 'systemd 257\n',
  }),
  platform: 'linux',
}

test('a kernel review spawn failure is a replayable transport_failed row, never a throw (QA 6f19eae57)', async t => {
  const s = sandbox(t)
  s.git(s.repo, 'merge', '-q', '--ff-only', s.branch)
  const landingSha = s.git(s.repo, 'rev-parse', 'HEAD')
  const spawned: Array<[string, string[]]> = []
  // The child's async `error` event (spawn failed after spawn() returned): it used to crash the orchestrator.
  const asyncError = ((cmd: string, argv: string[]) => {
    spawned.push([cmd, argv])
    const child = Object.assign(new EventEmitter(), { pid: undefined, unref: () => {} })
    const err = Object.assign(new Error(`spawn ${cmd} EACCES`), { code: 'EACCES' })
    setImmediate(() => child.emit('error', err))
    return child
  }) as unknown as typeof spawn
  const lines: string[] = []
  const dispatch = (spawnChild: typeof spawn) =>
    dispatchKernelPostReviews({
      ...{ repoDir: s.repo, stateDir: s.state, landingSha, dryRun: false, env: s.env },
      ...{ say: (l: string) => void lines.push(l), spawnChild, scopeProbe: systemdUp },
    })
  const review = () =>
    foldLedger(readLedger(ledgerPath(s.state)).records).reviews.find(
      r => r.reviewId === `kernel-${s.rid}`,
    )
  assert.deepEqual(await dispatch(asyncError), [
    { kind: 'dispatched', id: s.rid, base: s.base, head: s.pending },
  ])
  await new Promise(setImmediate)
  assert.deepEqual(
    [review()?.state, review()?.errorClass],
    ['error', 'transport_failed'],
    lines.join('\n'),
  )
  const [[cmd, argv]] = spawned as [[string, string[]]]
  assert.equal(cmd, 'systemd-run', 'the kernel review child starts in its own scope')
  const unit = argv.find(a => a.startsWith('--unit='))!
  assert.ok(unit.startsWith(`--unit=kovo-pmr-kernel-${s.rid}-`), unit)
  // Replayable: the errored review is dispatched again; a synchronous spawn throw is an `error` outcome, still ledgered.
  const syncThrow = (() => {
    throw new Error('spawn EAGAIN')
  }) as unknown as typeof spawn
  const [again] = await dispatch(syncThrow)
  assert.equal(again?.kind, 'error', JSON.stringify(again))
  assert.deepEqual([review()?.state, review()?.errorClass], ['error', 'transport_failed'])
  assert.match(String(review()?.reason), /spawn EAGAIN/)
})
