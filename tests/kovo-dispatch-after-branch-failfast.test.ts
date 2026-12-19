/**
 * `--after-branch` fail-fast on a dead producer (kovo-dispatch-resume.mts producer verdict): a dispatch parked on a
 * branch whose ledgered producer dispatch already exited without landing fails at once (AFTER_BRANCH_PRODUCER_FAILED,
 * exit 75) instead of polling for hours, dispatch-wide and per DAG node (also when the producer dies mid-wait); a
 * live producer, a branch still queued in the merge train, or a branch that landed since the producer started keeps
 * the normal wait (an older landed tip of a reused stream name does not). Real `kovo-dispatch.mjs`
 * processes, temp repo + KOVO_STATE_DIR.
 */
import { after, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { queuePath } from '../scripts/lib/merge-train-queue.mjs'
import { checkPerfBudget } from './helpers/perf-budget.ts'

// merge-train-queue.d.mts does not declare QUEUE_SCHEMA; the on-disk schema tag is a stable wire constant.
const QUEUE_SCHEMA = 'kovo.merge-train-queue/v1'

const SCRIPT = join(
  resolve(dirname(fileURLToPath(import.meta.url)), '..'),
  'scripts',
  'kovo-dispatch.mjs',
)
const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})

function fixture() {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-after-failfast-')))
  roots.push(root)
  const repo = join(root, 'repo')
  mkdirSync(repo)
  const git = (...a: string[]) =>
    execFileSync('git', ['-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@t', ...a], {
      encoding: 'utf8',
    })
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'README.md'), 'x\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'init')
  git('switch', '-q', '-c', 'agents/prod')
  writeFileSync(join(repo, 'wip.txt'), 'wip\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'producer wip (never landed)')
  git('switch', '-q', 'main')
  const state = join(root, 'state')
  const env = {
    ...process.env,
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    HOME: root,
    KOVO_POOL_OFF: '1',
    CI: '',
  }
  return { root, repo, state, env, git }
}
type Fx = ReturnType<typeof fixture>

const deadPid = () => spawnSync(process.execPath, ['-e', '']).pid as number

function ledgerProducer(
  fx: Fx,
  pid: number,
  state: Record<string, string>,
  startedAt = '2000-01-01T00:00:00.000Z',
) {
  const dir = join(fx.state, 'dispatch-jobs')
  mkdirSync(dir, { recursive: true })
  const rec = {
    schema: 'kovo.dispatch-job/v1',
    stream: 'prod',
    branch: 'agents/prod',
    pid,
    worktreePath: join(fx.root, 'wt'),
    session: null,
    node: 'local',
    state,
    startedAt,
    updatedAt: new Date().toISOString(),
  }
  writeFileSync(join(dir, 'prod.json'), JSON.stringify(rec))
}

function argv(fx: Fx, perNode: boolean, maxWaitSec: number, siblings: readonly object[] = []) {
  const dag = join(fx.root, 'dag.json')
  const node = {
    id: 'n',
    cmd: 'touch n-ran',
    ...(perNode ? { afterBranches: ['agents/prod'] } : {}),
  }
  writeFileSync(dag, JSON.stringify([node, ...siblings]))
  const wide = perNode ? [] : ['--after-branch', 'agents/prod']
  return [
    SCRIPT,
    '--dag',
    dag,
    ...wide,
    '--queue-max-wait-sec',
    String(maxWaitSec),
    '--queue-poll-ms',
    '50',
  ]
}

const run = (fx: Fx, perNode: boolean, maxWaitSec: number) =>
  spawnSync(process.execPath, argv(fx, perNode, maxWaitSec), {
    cwd: fx.repo,
    env: fx.env,
    encoding: 'utf8',
  })

it('dispatch-wide: a producer that already failed terminally fails fast with AFTER_BRANCH_PRODUCER_FAILED', () => {
  const fx = fixture()
  ledgerProducer(fx, deadPid(), { kind: 'failed', reason: 'merge-failed' })
  const started = Date.now()
  const r = run(fx, false, 60)
  assert.equal(r.status, 75, r.stderr)
  checkPerfBudget({
    file: import.meta.filename,
    name: 'terminal-producer-fail-fast',
    ms: Date.now() - started,
    budgetMs: 4000,
  })
  assert.match(
    r.stderr,
    /AFTER_BRANCH_PRODUCER_FAILED branch=agents\/prod stream=prod state=failed .*reason="merge-failed"/,
  )
  assert.doesNotMatch(r.stderr, /QUEUE_WAIT/)
  assert.ok(!existsSync(join(fx.repo, 'n-ran')), 'nothing dispatched')
})

it('a dispatcher killed before settling (ledger still `running`, pid dead) is a failed producer too', () => {
  const fx = fixture()
  ledgerProducer(fx, deadPid(), { kind: 'running' })
  const r = run(fx, false, 60)
  assert.equal(r.status, 75, r.stderr)
  assert.match(
    r.stderr,
    /AFTER_BRANCH_PRODUCER_FAILED .*state=running .*dispatcher exited before settling/,
  )
})

it('per-node afterBranches: a producer that dies mid-wait aborts the park at once', t => {
  const fx = fixture()
  // A live producer (detached sleeper); a sibling DAG node kills it once node `n` has parked on it.
  const sleeper = spawnSync('bash', ['-c', 'sleep 30 >/dev/null 2>&1 & echo $!'], {
    encoding: 'utf8',
  })
  const pid = Number(sleeper.stdout.trim())
  t.after(() => {
    try {
      process.kill(pid, 'SIGKILL')
    } catch {
      // already reaped by the killer node
    }
  })
  ledgerProducer(fx, pid, { kind: 'running' })
  const killer = { id: 'killer', cmd: `sleep 0.3; kill -9 ${pid}` }
  const started = Date.now()
  const r = spawnSync(process.execPath, argv(fx, true, 30, [killer]), {
    cwd: fx.repo,
    env: fx.env,
    encoding: 'utf8',
  })
  checkPerfBudget({
    file: import.meta.filename,
    name: 'dead-producer-aborts-park',
    ms: Date.now() - started,
    budgetMs: 10_000,
  })
  assert.doesNotMatch(
    r.stderr,
    /QUEUE_WAIT_TIMEOUT/,
    'aborted by the producer poll, not the 30s budget',
  )
  assert.match(r.stderr, /QUEUE_WAIT id=n /, 'it parked while the producer lived')
  assert.match(
    r.stderr,
    /AFTER_BRANCH_PRODUCER_FAILED id=n branch=agents\/prod stream=prod state=running/,
  )
  assert.notEqual(r.status, 0)
  assert.ok(!existsSync(join(fx.repo, 'n-ran')), 'the node never ran')
})

it('a live producer keeps the normal wait (times out, never fails fast)', () => {
  const fx = fixture()
  ledgerProducer(fx, process.pid, { kind: 'running' })
  const r = run(fx, false, 1)
  assert.equal(r.status, 75, r.stderr)
  assert.match(r.stderr, /QUEUE_WAIT_TIMEOUT waited_s=1 /)
  assert.doesNotMatch(r.stderr, /AFTER_BRANCH_PRODUCER_FAILED/)
})

it('a dead producer whose branch is queued in the merge train keeps the normal wait', () => {
  const fx = fixture()
  ledgerProducer(fx, deadPid(), { kind: 'failed', reason: 'still-queued' })
  const q = queuePath(fx.env)
  mkdirSync(dirname(q), { recursive: true })
  const entry = { branch: 'agents/prod', stream: 'prod', state: 'queued' }
  writeFileSync(q, JSON.stringify({ schema: QUEUE_SCHEMA, updatedAt: null, entries: [entry] }))
  const r = run(fx, true, 1)
  assert.match(r.stderr, /QUEUE_WAIT_TIMEOUT id=n waited_s=1 /, r.stderr)
  assert.doesNotMatch(r.stderr, /AFTER_BRANCH_PRODUCER_FAILED/)
})

it('a dead producer whose branch landed since it started keeps the normal wait (landed-on-main primitive)', () => {
  const fx = fixture()
  // A tip committed after the dispatcher registers its wait, so the wait's own freshness anchor accepts it too.
  const fresh = new Date(Date.now() + 3_600_000).toISOString()
  fx.git('switch', '-q', 'agents/prod')
  execFileSync(
    'git',
    [
      '-C',
      fx.repo,
      '-c',
      'user.name=t',
      '-c',
      'user.email=t@t',
      'commit',
      '-q',
      '--allow-empty',
      '-m',
      'late',
    ],
    { env: { ...process.env, GIT_COMMITTER_DATE: fresh, GIT_AUTHOR_DATE: fresh } },
  )
  fx.git('switch', '-q', 'main')
  fx.git('merge', '-q', '--no-ff', '-m', 'Merge agents/prod', 'agents/prod')
  ledgerProducer(fx, deadPid(), { kind: 'failed', reason: 'settled-late' })
  const r = run(fx, false, 1)
  assert.equal(r.status, 0, r.stderr)
  assert.doesNotMatch(r.stderr, /AFTER_BRANCH_PRODUCER_FAILED/)
  assert.ok(existsSync(join(fx.repo, 'n-ran')), 'the landed producer released the wait')
})

it('an older landed tip of a reused stream name does not mask a dead producer (stale landing fails fast)', () => {
  const fx = fixture()
  fx.git('merge', '-q', '--no-ff', '-m', 'Merge agents/prod', 'agents/prod')
  const startedAfterLanding = new Date(Date.now() + 60_000).toISOString()
  ledgerProducer(fx, deadPid(), { kind: 'failed', reason: 'merge-failed' }, startedAfterLanding)
  const r = run(fx, false, 60)
  assert.equal(r.status, 75, r.stderr)
  assert.match(
    r.stderr,
    /AFTER_BRANCH_PRODUCER_FAILED branch=agents\/prod stream=prod state=failed/,
  )
})
