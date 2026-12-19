/**
 * QA bug hunt d0fc1d6d8 (P2): a single-job `--after-branch` dispatch judged its producer ONCE, then parked for the
 * whole wait budget without re-polling, so a producer that died mid-wait held the consumer until QUEUE_WAIT_TIMEOUT.
 * The dispatch-wide park now runs under the same producer fail-fast watch as the DAG per-node waits
 * (kovo-dispatch-resume.mts `failFastDispatchQueue`): it parks while the producer lives and aborts with
 * AFTER_BRANCH_PRODUCER_FAILED (exit 75) the moment it dies unlanded. Real `kovo-dispatch.mjs` process, temp repo +
 * KOVO_STATE_DIR.
 */
import { after, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const SCRIPT = join(
  resolve(dirname(fileURLToPath(import.meta.url)), '..'),
  'scripts',
  'kovo-dispatch.mjs',
)
const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})

it('single job: a producer that dies mid-wait aborts the park (no wait-budget timeout)', t => {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-after-single-repoll-')))
  roots.push(root)
  const repo = join(root, 'repo')
  mkdirSync(repo)
  const git = (...a: string[]) =>
    execFileSync('git', ['-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@t', ...a])
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'README.md'), 'x\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'init')
  const state = join(root, 'state')
  const env = {
    ...process.env,
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    HOME: root,
    KOVO_POOL_OFF: '1',
    CI: '',
  }
  // The producer of `agents/prod`: a live dispatcher (a detached sleeper), killed once the consumer has parked on it.
  const sleeper = spawnSync('bash', ['-c', 'sleep 30 >/dev/null 2>&1 & echo $!'], {
    encoding: 'utf8',
  })
  const pid = Number(sleeper.stdout.trim())
  t.after(() => {
    try {
      process.kill(pid, 'SIGKILL')
    } catch {
      // already killed mid-wait
    }
  })
  mkdirSync(join(state, 'dispatch-jobs'), { recursive: true })
  writeFileSync(
    join(state, 'dispatch-jobs', 'prod.json'),
    JSON.stringify({
      schema: 'kovo.dispatch-job/v1',
      stream: 'prod',
      branch: 'agents/prod',
      pid,
      worktreePath: join(root, 'wt'),
      session: null,
      node: 'local',
      state: { kind: 'running' },
      startedAt: '2000-01-01T00:00:00.000Z',
      updatedAt: '2000-01-01T00:00:00.000Z',
    }),
  )
  const brief = join(root, 'brief.md')
  writeFileSync(brief, 'summarize the repo\n')
  const argv = ['--stream', 'cons', '--prompt-file', brief, '--mode', 'research']
  const queue = [
    '--after-branch',
    'agents/prod',
    '--queue-max-wait-sec',
    '4',
    '--queue-poll-ms',
    '50',
  ]
  // A detached watcher kills the producer the moment the consumer logs its park (sync spawns only: no live handle).
  const errLog = join(root, 'consumer.err')
  const q = (a: string) => `'${a.replace(/'/g, `'\\''`)}'`
  const watcher = `until grep -q 'QUEUE_WAIT reason=' ${q(errLog)} 2>/dev/null; do sleep 0.02; done; kill -9 ${pid}`
  const spawned = spawnSync('bash', ['-c', `(${watcher}) >/dev/null 2>&1 & echo $!`], {
    encoding: 'utf8',
    timeout: 30_000,
  })
  const watcherPid = Number(spawned.stdout.trim())
  t.after(() => {
    try {
      process.kill(watcherPid, 'SIGKILL') // the consumer never parked: never leave the watcher polling
    } catch {
      // it already killed the producer and exited
    }
  })
  const consumer = [process.execPath, SCRIPT, ...argv, ...queue].map(q).join(' ')
  const run = spawnSync('bash', ['-c', `${consumer} >/dev/null 2>${q(errLog)}`], {
    cwd: repo,
    env,
    encoding: 'utf8',
  })
  const r = { status: run.status, stderr: readFileSync(errLog, 'utf8') }
  assert.match(r.stderr, /QUEUE_WAIT reason=/, `it parked while the producer lived\n${r.stderr}`)
  assert.doesNotMatch(
    r.stderr,
    /QUEUE_WAIT_TIMEOUT/,
    'aborted by the producer poll, not the budget',
  )
  assert.match(
    r.stderr,
    /AFTER_BRANCH_PRODUCER_FAILED branch=agents\/prod stream=prod state=running /,
    r.stderr,
  )
  assert.equal(r.status, 75, r.stderr)
})
