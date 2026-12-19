/**
 * createDagMergeTrain (merge-train-queue.mjs) resolves ONE queue state dir (`queueStateDir`: KOVO_STATE_DIR, else
 * KOVO_GATE_STATE_DIR, else ~/.config/kovo) and reads the standing-consumer liveness record from that same dir.
 * With KOVO_STATE_DIR / KOVO_GATE_STATE_DIR split, a live consumer registered only under the gate dir drains a
 * different queue: the waiter must report "no live standing consumer" (and kick its own sweeps) instead of silently
 * waiting on a queue nothing drains. Twin: the same record under the queue dir is honored as the sweep driver.
 * Real git repo + a live process whose argv is `... merge-queue-daemon.mjs --daemon`; no sweep is spawned (<5s).
 * Writer twin: the REAL `merge-queue-daemon.mjs --daemon` under split dirs registers at the waiter's path
 * (queueStandingConsumerPath), never the gate dir, and its `--status` agrees with the waiter.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { once } from 'node:events'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'
import { spawnDisposable } from './helpers/disposable.ts'
import {
  liveStandingConsumer,
  registerStandingConsumer,
  standingConsumerPath,
} from '../scripts/lib/merge-train-standing-consumer.mts'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

type Rec = Record<string, any>
const q = (await import(
  new URL('../scripts/lib/merge-train-queue.mjs', import.meta.url).href
)) as Rec
const BRANCH = 'agents/split-dir-target'
const NO_CONSUMER = 'no live standing consumer'

class NoConsumerReported extends Error {}

function splitDirs(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-dag-waiter-dir-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const queueDir = join(root, 'state')
  const gateDir = join(root, 'gate')
  for (const d of [repo, queueDir, gateDir]) mkdirSync(d)
  return { root, repo, queueDir, gateDir }
}

async function fixture(t: TestContext, recordIn: 'gate' | 'queue') {
  const { root, repo, queueDir, gateDir } = splitDirs(t)
  const env = {
    ...process.env,
    GIT_AUTHOR_NAME: 't',
    GIT_AUTHOR_EMAIL: 't@example.invalid',
    GIT_COMMITTER_NAME: 't',
    GIT_COMMITTER_EMAIL: 't@example.invalid',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    KOVO_STATE_DIR: seedThisHostTrainRecord(queueDir),
    KOVO_GATE_STATE_DIR: gateDir,
    KOVO_TMPDIR: join(root, 'tmp'),
    KOVO_MERGE_COALESCE_MS: '0',
  }
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, env, encoding: 'utf8' })
    assert.equal(r.status, 0, r.stderr)
  }
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'a.txt'), 'a\n')
  git('add', '-A')
  git('commit', '-qm', 'base')
  git('checkout', '-qb', BRANCH)
  writeFileSync(join(repo, 'b.txt'), 'b\n')
  git('add', '-A')
  git('commit', '-qm', 'work')
  git('checkout', '-q', 'main')
  // A live process that liveStandingConsumer accepts as `merge-queue-daemon.mjs --daemon` (pid + /proc argv).
  const fakeDaemon = [join(root, 'merge-queue-daemon.mjs'), '--daemon']
  const { child } = spawnDisposable(
    t,
    process.execPath,
    ['-e', 'setInterval(() => {}, 1 << 30)', ...fakeDaemon],
    { stdio: 'ignore' },
  )
  await once(child, 'spawn')
  const record = standingConsumerPath(recordIn === 'gate' ? gateDir : queueDir)
  t.after(registerStandingConsumer(record, child.pid))
  assert.equal(liveStandingConsumer(record)?.pid, child.pid, 'fake consumer must read as live')
  assert.equal(q.queuePath(env), join(queueDir, 'merge-train-queue.json'))
  const lines: string[] = []
  const train = q.createDagMergeTrain({
    repo,
    env,
    say: (l: string) => {
      lines.push(l)
      // Stop at the no-consumer decision: the waiter would kick a real one-shot sweep next.
      if (l.includes(NO_CONSUMER)) throw new NoConsumerReported(l)
    },
    lockTimeoutMs: recordIn === 'gate' ? 4000 : 300,
    lockPollMs: 20,
  })
  return { train, lines, pid: child.pid }
}

test('split state dirs: a consumer live only under the gate dir is no driver for the queue dir', async t => {
  const f = await fixture(t, 'gate')
  const started = performance.now()
  await assert.rejects(
    f.train.enqueue(BRANCH, { stream: 'split-dir', preflightVerified: true }),
    NoConsumerReported,
    `waiter treated the gate-dir consumer as its driver: ${f.lines.join('\n')}`,
  )
  checkPerfBudget({
    file: import.meta.filename,
    name: 'no-consumer-report',
    ms: performance.now() - started,
    budgetMs: 4000,
  })
  assert.ok(!f.lines.some(l => l.includes('sweeps driven by')), f.lines.join('\n'))
})

test('twin: the same consumer record under the queue dir drives sweeps (no kick, waits to deadline)', async t => {
  const f = await fixture(t, 'queue')
  const r = await f.train.enqueue(BRANCH, { stream: 'split-dir', preflightVerified: true })
  assert.equal(r.status, 'STILL_QUEUED')
  assert.ok(!f.lines.some(l => l.includes(NO_CONSUMER)), f.lines.join('\n'))
  assert.ok(
    f.lines.some(l => l.includes(`sweeps driven by standing consumer pid=${f.pid}`)),
    f.lines.join('\n'),
  )
})

test(
  'writer: the real --daemon registers at the waiter path under split dirs (--status agrees)',
  { timeout: 4500 },
  async t => {
    const { root, repo, queueDir, gateDir } = splitDirs(t)
    const base = Object.fromEntries(
      Object.entries(process.env).filter(([key]) => !/^(?:_?KOVO_|GIT_)/.test(key)),
    )
    const env = {
      ...base,
      GIT_CONFIG_GLOBAL: '/dev/null',
      GIT_CONFIG_NOSYSTEM: '1',
      KOVO_STATE_DIR: seedThisHostTrainRecord(queueDir),
      KOVO_GATE_STATE_DIR: gateDir,
      KOVO_TMPDIR: join(root, 'tmp'),
      KOVO_POOL_LEASES_PATH: join(root, 'pool-leases.json'),
      KOVO_MERGE_COALESCE_MS: '0',
    }
    const git = (...a: string[]) =>
      execFileSync('git', ['-c', 'user.name=f', '-c', 'user.email=f@example.invalid', ...a], {
        cwd: repo,
        env,
      })
    git('init', '-q', '-b', 'main')
    git('commit', '-q', '--allow-empty', '-m', 'base')
    const waiterPath = q.queueStandingConsumerPath(env)
    assert.equal(waiterPath, standingConsumerPath(queueDir))
    const daemonScript = fileURLToPath(
      new URL('../scripts/merge-queue-daemon.mjs', import.meta.url),
    )
    const { child: daemon } = spawnDisposable(t, process.execPath, [daemonScript, '--daemon'], {
      cwd: repo,
      env,
      stdio: ['ignore', 'ignore', 'pipe'],
    })
    const closed = once(daemon, 'close')
    let stderr = ''
    daemon.stderr?.setEncoding('utf8').on('data', c => (stderr += c))
    const deadline = performance.now() + 3000
    while (liveStandingConsumer(waiterPath)?.pid !== daemon.pid) {
      assert.ok(
        performance.now() < deadline,
        `daemon never registered at the waiter path: ${stderr}`,
      )
      await delay(20)
    }
    assert.equal(
      existsSync(standingConsumerPath(gateDir)),
      false,
      'record must not split into the gate dir',
    )
    const status = JSON.parse(
      execFileSync(process.execPath, [daemonScript, '--status', '--json'], {
        cwd: repo,
        env,
        encoding: 'utf8',
      }),
    )
    assert.equal(
      status.standingConsumer?.pid,
      daemon.pid,
      '--status must read the same record as the waiter',
    )
    daemon.kill('SIGTERM')
    await closed
    assert.equal(existsSync(waiterPath), false, `record left behind: ${stderr}`)
  },
)
