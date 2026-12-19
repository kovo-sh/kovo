/**
 * QA bug hunt 804c16c7d (P1): two dispatchers of stream S, both parked in `awaitDispatchQueue` with `--after-branch S`,
 * each counted the other's parked entry (queue-parked-redispatch.mts) as live work for S, so neither ever started.
 * Between two such mutual parks only the one parked first holds: exactly one proceeds, the later one keeps waiting
 * behind it, and once the first is gone the second proceeds (no deadlock). Real git repo + temp KOVO_STATE_DIR; both
 * dispatchers are real child processes running the real `awaitDispatchQueue`.
 */
import { after, describe, it, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { type ChildProcess, execFileSync, spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { repairClaimPath } from '../scripts/lib/kovo-dispatch-repair-claim.mts'
import { dagRunsDir } from '../scripts/lib/kovo-dispatch-dag-inbox.mts'
import {
  parkedRedispatchPid,
  registerParkedRedispatch,
} from '../scripts/lib/queue-parked-redispatch.mts'
import { spawnDisposable } from './helpers/disposable.ts'

const LEASE_QUEUE = resolve(
  dirname(fileURLToPath(import.meta.url)),
  '../scripts/lib/kovo-dispatch-lease-queue.mts',
)
const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
const deadPid = () => spawnSync(process.execPath, ['-e', '0']).pid!

/** main + `agents/up` merged an hour ago (stale_tip for any wait registered now); `holderPid` last held its claim. */
function fixture(holderPid = deadPid()) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-mutual-park-')))
  roots.push(root)
  const repo = join(root, 'repo')
  mkdirSync(repo)
  const past = new Date(Date.now() - 3_600_000).toISOString()
  const git = (...a: string[]) =>
    execFileSync('git', ['-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@t', ...a], {
      encoding: 'utf8',
      env: { ...process.env, GIT_AUTHOR_DATE: past, GIT_COMMITTER_DATE: past },
    })
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'README.md'), 'x\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'init')
  git('switch', '-q', '-c', 'agents/up')
  writeFileSync(join(repo, 'up.txt'), 'up\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'work up')
  git('switch', '-q', 'main')
  git('merge', '-q', '--no-ff', '-m', 'Merge agents/up (merge batch)', 'agents/up')
  const state = join(root, 'state')
  const env = { KOVO_STATE_DIR: state, KOVO_GATE_STATE_DIR: state, HOME: root }
  const lock = repairClaimPath('up', env)
  mkdirSync(dirname(lock), { recursive: true })
  writeFileSync(`${lock}.holder`, `pid=${holderPid}\n`)
  return { repo, env, runs: dagRunsDir(env) }
}
type Fx = ReturnType<typeof fixture>

interface Dispatcher {
  child: ChildProcess
  log: () => string
  proceeded: () => boolean
}

/** A real dispatcher of `agents/up` waiting `--after-branch up`; on go it prints PROCEEDED and stays alive. */
async function dispatcher(t: TestContext, fx: Fx): Promise<Dispatcher> {
  const script = [
    `const { awaitDispatchQueue } = await import(${JSON.stringify(LEASE_QUEUE)})`,
    `const ctx = { repoDir: ${JSON.stringify(fx.repo)}, stateDir: ${JSON.stringify(fx.runs)}, say: l => console.error(l) }`,
    `const o = { jobs: [{ stream: 'agents/up' }], afterBranches: ['up'], queuePollMs: 20, queueMaxWaitSec: 30 }`,
    'const code = await awaitDispatchQueue(o, ctx)',
    "console.error(code === 0 ? 'PROCEEDED' : `QUEUE_EXIT ${code}`)",
    'if (code === 0) setInterval(() => {}, 1000)',
    'else process.exitCode = code',
  ].join('\n')
  const { child } = spawnDisposable(t, process.execPath, ['--input-type=module', '-e', script], {
    env: { ...process.env, ...fx.env },
    stdio: ['ignore', 'ignore', 'pipe'],
  })
  let stderr = ''
  child.stderr!.on('data', (c: Buffer) => (stderr += c))
  const d = { child, log: () => stderr, proceeded: () => /^PROCEEDED$/m.test(stderr) }
  const entry = join(fx.runs, '.queue-parked', `${child.pid}.json`)
  await until(() => existsSync(entry) || d.proceeded(), d, 'never parked')
  return d
}

async function until(cond: () => boolean, d: Dispatcher, what: string, ms = 4_000) {
  const end = Date.now() + ms
  while (!cond()) {
    if (d.child.exitCode !== null || Date.now() > end)
      assert.fail(`pid ${d.child.pid} ${what} (exit=${d.child.exitCode}): ${d.log()}`)
    await new Promise(r => setTimeout(r, 20))
  }
}

describe('two parked dispatchers of one stream, both waiting --after-branch on it', () => {
  it('exactly one (the first parked) proceeds, the other waits behind it, and neither deadlocks', async t => {
    // A live last claim holder keeps both parked on stale_tip until it exits: both are then mutually parked.
    const { child: holder } = spawnDisposable(
      t,
      process.execPath,
      ['-e', 'setInterval(() => {}, 1000)'],
      {
        stdio: 'ignore',
      },
    )
    const fx = fixture(holder.pid!)
    const first = await dispatcher(t, fx)
    const second = await dispatcher(t, fx)
    for (const d of [first, second])
      await until(() => /QUEUE_WAIT .*stale_tip/.test(d.log()), d, 'never parked on stale_tip')
    const holderGone = new Promise(r => holder.once('exit', r))
    holder.kill('SIGKILL')
    await holderGone
    await until(first.proceeded, first, 'never proceeded (mutual-park deadlock)')
    // The second keeps waiting while the first (its queued predecessor) is alive.
    await until(() => /QUEUE_WAIT /.test(second.log()), second, 'never reported its wait')
    await new Promise(r => setTimeout(r, 200))
    assert.equal(second.proceeded(), false, `only one proceeds:\n${second.log()}`)
    assert.match(second.log(), new RegExp(`queued-redispatch:pid=${first.child.pid}|claim`))

    const exited = new Promise(r => first.child.once('exit', r))
    first.child.kill('SIGKILL')
    await exited
    await until(second.proceeded, second, 'never proceeded after the first exited')
  })

  it('mutual-park order: the earlier park (then the lower pid) holds; a non-waiting entry always holds', () => {
    const fx = fixture()
    const alive = () => true
    const onUndecodable = (file: string, why: string) =>
      assert.fail(`unexpected undecodable ${file}: ${why}`)
    const mutual = (pid: number, parkedAt: number) =>
      registerParkedRedispatch(fx.runs, { pid, streams: ['agents/up'], waitsOn: ['up'], parkedAt })
    const self = mutual(100, 2_000)
    const later = mutual(101, 3_000)
    assert.equal(
      parkedRedispatchPid(fx.runs, 'up', { selfPid: 100, isPidAlive: alive, onUndecodable }),
      null,
    )
    assert.equal(
      parkedRedispatchPid(fx.runs, 'up', { selfPid: 101, isPidAlive: alive, onUndecodable }),
      100,
    )
    later.release()
    const tie = mutual(99, 2_000)
    assert.equal(
      parkedRedispatchPid(fx.runs, 'up', { selfPid: 100, isPidAlive: alive, onUndecodable }),
      99,
    )
    assert.equal(
      parkedRedispatchPid(fx.runs, 'up', { selfPid: 99, isPidAlive: alive, onUndecodable }),
      null,
    )
    tie.release()
    const plain = registerParkedRedispatch(fx.runs, {
      pid: 102,
      streams: ['agents/up'],
      waitsOn: [],
      parkedAt: 9_000,
    })
    assert.equal(
      parkedRedispatchPid(fx.runs, 'up', { selfPid: 100, isPidAlive: alive, onUndecodable }),
      102,
    )
    plain.release()
    self.release()
    // A waiter that is not itself a parked re-dispatch of the stream is held by any mutual park.
    const only = mutual(103, 9_999)
    assert.equal(
      parkedRedispatchPid(fx.runs, 'up', { selfPid: 1, isPidAlive: alive, onUndecodable }),
      103,
    )
    only.release()
  })
})
