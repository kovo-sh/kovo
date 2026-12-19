/**
 * Async R3-05 kernel post-review: the pre-round FP fuzz runs on a pool node under the trusted harness.
 *   - it is placed through the gate's `pick --job worker-gate --exclude-node local`, never on this host; no eligible
 *     node is a typed `review_error` (the next landing re-dispatches), never a rejection;
 *   - an old-style PLAIN budget assertion (a landed suite older than TestBudgetOverrunError) is an infra fault via
 *     the trusted harness's frozen-clock phase; a failing case is still `R305_REJECTED`;
 *   - a 64+ character review id files a valid, bounded coord-backlog id, stable across runs.
 * Real git and the real `kernel-post-merge-review.mts run` child; only the pool scheduler is a stand-in
 * (tests/helpers/fake-pool-scheduler.mts: same CLI, `bash -c` in a `git archive` checkout instead of ssh).
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const REVIEW = join(REPO_ROOT, 'scripts/lib/kernel-post-merge-review.mts')
const FAKE_POOL = join(REPO_ROOT, 'tests/helpers/fake-pool-scheduler.mts')
const FUZZ_TEST = 'tests/kernel-property-fn-fp-fuzzer.test.ts'
/** Per real-process child; a hang guard, not a latency budget. */
const CHILD_HANG_GUARD_MS = 30_000
/** The pre-5846c2b17 suite shape: the budget is a plain assert on the suite's own thread-CPU / wall clocks. */
const PLAIN_BUDGET = (caseBody: string) => `import { test } from 'node:test'
import assert from 'node:assert/strict'
const CPU0 = process.threadCpuUsage()
const WALL0 = performance.now()
test('oracle=alpha seed=0x1 clean twin', () => { ${caseBody} })
test('covers all oracles and the suite stays under its budget', () => {
  const { user, system } = process.threadCpuUsage(CPU0)
  assert.ok((user + system) / 1000 < 0.001, 'suite exceeded its 3.5s CPU budget')
  assert.ok(performance.now() - WALL0 < 0.001, 'suite exceeded its 3.5s budget')
})
`
const RED_CASE = "assert.deepEqual(['UNEXPECTED FALSE POSITIVE'], [])"

type Row = { kind: string; reviewId: string; verdict?: string; reason?: string; summary?: string }

function review(
  t: TestContext,
  fuzz: string,
  o: { id?: string; pick?: 'local'; orchestratorStateFile?: boolean } = {},
) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-kpmr-pool-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const [repo, state, home] = ['repo', 'state', 'home'].map(d => join(root, d))
  for (const d of [repo, state, home]) mkdirSync(d, { recursive: true })
  const poolLog = join(root, 'pool.jsonl')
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
    KOVO_R305_POOL_SCHEDULER_BIN: FAKE_POOL,
    KOVO_FAKE_POOL_LOG: poolLog,
    ...(o.pick ? { KOVO_FAKE_POOL_PICK: o.pick } : {}),
  }
  for (const k of ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE', 'NODE_TEST_CONTEXT', 'CI'])
    delete env[k]
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  mkdirSync(join(repo, 'tests'))
  writeFileSync(join(repo, 'README.md'), 'base\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  const base = git('rev-parse', 'HEAD')
  writeFileSync(join(repo, FUZZ_TEST), fuzz)
  git('add', '-A')
  git('commit', '-q', '-m', 'landing')
  const head = git('rev-parse', 'HEAD')
  const id = o.id ?? 'k1-alpha-boundary'
  // A regular file as the orchestrator state root: filing the coord-backlog row throws (an infra fault).
  const orchestratorState = o.orchestratorStateFile ? join(root, 'not-a-dir') : state
  if (o.orchestratorStateFile) writeFileSync(orchestratorState, '')
  const args = ['run', '--review-id', id, '--pending-sha', head, '--base', base, '--head', head]
  const p = spawnSync(
    process.execPath,
    [REVIEW, ...args, '--repo-dir', repo, '--state-dir', orchestratorState],
    {
      cwd: repo,
      env,
      encoding: 'utf8',
      timeout: CHILD_HANG_GUARD_MS,
    },
  )
  const jsonl = <T>(file: string): T[] =>
    existsSync(file)
      ? readFileSync(file, 'utf8')
          .split('\n')
          .filter(Boolean)
          .map(l => JSON.parse(l) as T)
      : []
  return {
    status: p.status,
    stderr: p.stderr,
    rows: jsonl<Row>(join(state, 'post-merge-reviews.jsonl')),
    backlog: jsonl<{ id: string; ref?: string }>(join(state, 'coord-backlog.jsonl')),
    pool: jsonl<string[]>(poolLog),
  }
}

test('the pre-round fuzz is placed on a pool node, never this host; a failing case is R305_REJECTED', t => {
  const r = review(t, PLAIN_BUDGET(RED_CASE))
  assert.equal(r.status, 1, r.stderr)
  const pick = r.pool.find(a => a[0] === 'pick')
  assert.deepEqual(pick?.slice(0, 5), ['pick', '--job', 'worker-gate', '--exclude-node', 'local'])
  const exec = r.pool.find(a => a[0] === 'remote-exec') ?? []
  assert.equal(exec[exec.indexOf('--node-name') + 1], 'fake-node-1')
  const done = r.rows.find(x => x.kind === 'review_done')
  assert.equal(done?.verdict, 'R305_REJECTED', JSON.stringify(r.rows))
  const finding = r.rows.find(x => x.kind === 'finding') as { proof?: string } | undefined
  assert.match(finding?.proof ?? '', /on fake-node-1: oracle=alpha seed=0x1 clean twin$/)
})

test('no remote pool placement is a typed review_error (re-dispatched later), never a rejection', t => {
  const r = review(t, PLAIN_BUDGET(RED_CASE), { pick: 'local' })
  assert.equal(r.status, 1, r.stderr)
  assert.ok(!r.pool.some(a => a[0] === 'remote-exec'), 'nothing ran')
  const err = r.rows.find(x => x.kind === 'review_error')
  assert.match(
    err?.reason ?? '',
    /^pool fuzz infra fault on no node \(remote: pick returned no remote placement/,
  )
  assert.ok(
    !r.rows.some(x => x.kind === 'review_done' || x.kind === 'finding'),
    JSON.stringify(r.rows),
  )
  assert.deepEqual(r.backlog, [])
})

test('an old-style plain budget assertion is an infra fault through the trusted harness, not a rejection', t => {
  const r = review(t, PLAIN_BUDGET(''))
  assert.equal(r.status, 1, r.stderr)
  const err = r.rows.find(x => x.kind === 'review_error')
  assert.match(
    err?.reason ?? '',
    /timeout: fuzz red only with live clocks \(budget overrun\): covers all/,
  )
  assert.ok(
    !r.rows.some(x => x.kind === 'review_done' || x.kind === 'finding'),
    JSON.stringify(r.rows),
  )
})

test('a 64+ character review id files a bounded coord-backlog id, stable across runs', t => {
  const id = 'c95-int-cutover-tenancy-canary-anchor-binding-host-order-window-followup-r2'
  assert.ok(id.length > 64)
  const [a, b] = [
    review(t, PLAIN_BUDGET(RED_CASE), { id }),
    review(t, PLAIN_BUDGET(RED_CASE), { id }),
  ]
  for (const r of [a, b])
    assert.equal(r.rows.find(x => x.kind === 'review_done')?.verdict, 'R305_REJECTED', r.stderr)
  const [rowA, rowB] = [a.backlog[0], b.backlog[0]]
  assert.match(rowA?.id ?? '', /^r305-pm-[0-9a-f]{16}$/)
  assert.equal(rowA?.id, rowB?.id)
  assert.ok((rowA?.ref ?? '').startsWith(`post-merge-reviews:kernel-${id}@`), JSON.stringify(rowA))
})

test('an infra throw while settling prints KERNEL_POST_REVIEW_INFRA and ledgers the attempt errored', t => {
  const r = review(t, PLAIN_BUDGET(RED_CASE), { orchestratorStateFile: true })
  assert.equal(r.status, 1, r.stderr)
  assert.match(r.stderr, /KERNEL_POST_REVIEW_INFRA id=k1-alpha-boundary child threw: /)
  assert.deepEqual(
    r.rows.map(x => x.kind),
    ['review_error'],
    'never a half-settled range: no P0 rows, no review_done, no findings_filed',
  )
  assert.match(r.rows[0]?.reason ?? '', /^child threw: /)
})
