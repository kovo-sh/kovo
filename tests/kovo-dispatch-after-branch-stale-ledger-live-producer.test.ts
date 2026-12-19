/**
 * QA proof (P1 candidate 3, kovo-dispatch-resume.mts producerVerdict): the `--after-branch` producer fail-fast must
 * not trust a stale dispatch-job ledger record from an EARLIER failed run of the same stream while a NEW producer
 * dispatcher for that stream is alive. The re-dispatched producer parks in its own `--after-branch` wait
 * (awaitDispatchQueue) before `sessions.arm` ever rewrites `<state>/dispatch-jobs/<stream>.json`, so the record still
 * names the old dead pid in state `failed`. The consumer must keep the normal wait (fail closed), not exit with
 * AFTER_BRANCH_PRODUCER_FAILED. Control: with no live re-dispatch the same stale record still fails fast.
 * Real `kovo-dispatch.mjs` processes, temp repo + KOVO_STATE_DIR.
 */
import { after, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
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

function fixture() {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-after-stale-ledger-')))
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
  const state = join(root, 'state')
  const env = {
    ...process.env,
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    HOME: root,
    KOVO_POOL_OFF: '1',
    CI: '',
  }
  // The earlier run of stream `prod`: settled `failed` under a dispatcher pid that is now dead.
  const deadPid = spawnSync(process.execPath, ['-e', '']).pid as number
  mkdirSync(join(state, 'dispatch-jobs'), { recursive: true })
  writeFileSync(
    join(state, 'dispatch-jobs', 'prod.json'),
    JSON.stringify({
      schema: 'kovo.dispatch-job/v1',
      stream: 'prod',
      branch: 'agents/prod',
      pid: deadPid,
      worktreePath: join(root, 'wt-old'),
      session: null,
      node: 'local',
      state: { kind: 'failed', reason: 'merge-failed' },
      startedAt: '2000-01-01T00:00:00.000Z',
      updatedAt: '2000-01-01T00:00:00.000Z',
    }),
  )
  return { root, repo, env }
}
type Fx = ReturnType<typeof fixture>

/** Consumer Y: a DAG parked on `agents/prod` with a 1s budget (a timeout = the normal wait was kept). */
function consumer(fx: Fx) {
  const dag = join(fx.root, 'dag.json')
  writeFileSync(dag, JSON.stringify([{ id: 'n', cmd: 'touch n-ran' }]))
  const argv = ['--dag', dag, '--after-branch', 'agents/prod', '--queue-max-wait-sec', '1']
  return spawnSync(process.execPath, [SCRIPT, ...argv, '--queue-poll-ms', '50'], {
    cwd: fx.repo,
    env: fx.env,
    encoding: 'utf8',
  })
}

/** Re-dispatched producer X (`--stream prod`), alive but parked in its own `--after-branch` wait (pre-`arm`). */
function parkedProducer(fx: Fx): number {
  const brief = join(fx.root, 'brief.md')
  const errLog = join(fx.root, 'producer.err')
  writeFileSync(brief, 'implement prod\n')
  const q = (a: string) => `'${a.replace(/'/g, `'\\''`)}'`
  const argv = [process.execPath, SCRIPT, '--stream', 'prod', '--prompt-file', brief]
  const tail = ['--after-branch', 'agents/blocker', '--queue-max-wait-sec', '20']
  const cmd = `${[...argv, ...tail].map(q).join(' ')} >/dev/null 2>${q(errLog)} & echo $!`
  const pid = Number(
    spawnSync('bash', ['-c', cmd], { cwd: fx.repo, env: fx.env, encoding: 'utf8' }).stdout.trim(),
  )
  const deadline = Date.now() + 4000
  while (Date.now() < deadline) {
    const err = existsSync(errLog) ? readFileSync(errLog, 'utf8') : ''
    if (/QUEUE_WAIT reason=/.test(err)) return pid
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 25)
  }
  throw new Error(
    `producer never parked: ${existsSync(errLog) ? readFileSync(errLog, 'utf8') : ''}`,
  )
}

it('control: a stale failed record with no live re-dispatch still fails fast', () => {
  const r = consumer(fixture())
  assert.equal(r.status, 75, r.stderr)
  assert.match(
    r.stderr,
    /AFTER_BRANCH_PRODUCER_FAILED branch=agents\/prod stream=prod state=failed/,
  )
})

it('a live re-dispatched producer parked before arm keeps the consumer waiting (no fail-fast on the stale record)', t => {
  const fx = fixture()
  const pid = parkedProducer(fx)
  t.after(() => {
    try {
      process.kill(pid, 'SIGKILL')
    } catch {
      // already gone (its own 20s budget)
    }
  })
  process.kill(pid, 0) // producer X is alive and parked (throws ESRCH otherwise)
  const r = consumer(fx)
  assert.doesNotMatch(
    r.stderr,
    /AFTER_BRANCH_PRODUCER_FAILED/,
    'consumer failed fast on a stale ledger record while producer X was alive',
  )
  assert.match(r.stderr, /QUEUE_WAIT_TIMEOUT waited_s=1 /, r.stderr)
})
