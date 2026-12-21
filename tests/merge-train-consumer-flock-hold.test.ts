/**
 * pmr-ec49d59a7137: merge-stream.sh's consumer-flock holder (scripts/lib/merge-train-consumer-flock.mts `hold`) keeps
 * or drops the flock on `ownerAlive(owner, ownerId)`, the owner's boot identity captured once at start. Pins both
 * edges of that judgement:
 *   - real process (the CLI end to end): a live owner whose identity matches keeps the flock; its death releases it.
 *   - a recycled owner PID (live PID, start time no longer the captured one) never acquires, and releases a held
 *     flock as soon as the identity stops matching, even though the PID still answers signals.
 */
import assert from 'node:assert/strict'
import type { ChildProcess } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { setTimeout as sleep } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'
import { bootIdentity } from '../scripts/lib/boot-safe-lock.mts'
import {
  acquireConsumerFlockAsFastLane,
  consumerFlockPath,
  hold,
} from '../scripts/lib/merge-train-consumer-flock.mts'
import { spawnDisposable } from './helpers/disposable.ts'

const CLI = fileURLToPath(new URL('../scripts/lib/merge-train-consumer-flock.mts', import.meta.url))

function fixture(t: TestContext) {
  const state = mkdtempSync(join(tmpdir(), 'mq-consumer-flock-hold-'))
  t.after(() => rmSync(state, { recursive: true, force: true }))
  return { state, ready: join(state, 'ready'), lockPath: consumerFlockPath(state) }
}

/** A live owner process (stands in for the merge-stream run), torn down at test end. */
function liveOwner(t: TestContext): ChildProcess & { pid: number } {
  const { child } = spawnDisposable(t, process.execPath, ['-e', 'setInterval(() => {}, 1 << 30)'], {
    stdio: 'ignore',
  })
  assert.ok(child.pid)
  return child as ChildProcess & { pid: number }
}

const readyText = (f: string) => (existsSync(f) ? readFileSync(f, 'utf8') : '')
const flockFree = (lockPath: string) => {
  const probe = acquireConsumerFlockAsFastLane(lockPath)
  probe?.release()
  return probe !== null
}

/**
 * `run`'s exit code if it settles while `owner` is still alive; otherwise kills `owner` (so the hold drains) and
 * returns `still_held`: a regression fails the test instead of hanging it. 2s is ten HOLD_POLL_MS polls.
 */
async function settlesWhileOwnerAlive(run: Promise<number>, owner: ChildProcess) {
  const r = await Promise.race([run, sleep(2000).then(() => 'still_held' as const)])
  if (r === 'still_held') {
    owner.kill('SIGKILL')
    await run
  }
  return r
}

async function untilLocked(ready: string, done: () => boolean) {
  while (readyText(ready) !== 'locked\n' && !done()) await sleep(20)
  assert.equal(readyText(ready), 'locked\n')
}

test('real process: a live matching owner keeps the flock; its death releases it', async t => {
  const f = fixture(t)
  const owner = liveOwner(t)
  const { child: cli } = spawnDisposable(
    t,
    process.execPath,
    [CLI, 'hold', f.state, String(owner.pid), f.ready, '5'],
    { stdio: ['ignore', 'ignore', 'pipe'] },
  )
  let stderr = ''
  cli.stderr?.on('data', d => (stderr += d))
  const exited = new Promise<number | null>(res => cli.on('exit', code => res(code)))
  let settled = false
  void exited.then(() => (settled = true))
  await untilLocked(f.ready, () => settled)
  assert.match(readFileSync(`${f.lockPath}.owner`, 'utf8'), new RegExp(`^pid=${owner.pid}$`, 'm'))
  await sleep(500) // several HOLD_POLL_MS polls with the owner alive: the flock stays held
  assert.equal(settled, false, stderr)
  assert.equal(flockFree(f.lockPath), false, 'a live matching owner keeps the consumer flock')
  owner.kill('SIGKILL')
  assert.equal(await exited, 0, stderr)
  assert.equal(flockFree(f.lockPath), true, 'the owner died: the flock is released')
})

test('a recycled owner PID (live, start time changed since capture) never acquires the flock', async t => {
  const f = fixture(t)
  const owner = liveOwner(t)
  const captured = bootIdentity(owner.pid)
  if (captured.pidStart === null) return t.skip('no /proc start time on this host')
  const recycled = { ...captured, pidStart: `${captured.pidStart}-recycled` }
  assert.equal(
    await settlesWhileOwnerAlive(hold(f.state, owner.pid, recycled, f.ready, 5), owner),
    0,
  )
  assert.equal(existsSync(`${f.lockPath}.owner`), false, 'the flock was never taken')
  assert.equal(flockFree(f.lockPath), true)
})

test('a held flock is released once the owner PID stops matching its captured identity', async t => {
  const f = fixture(t)
  const owner = liveOwner(t)
  const captured = bootIdentity(owner.pid)
  if (captured.pidStart === null) return t.skip('no /proc start time on this host')
  const id: { host: string; bootId: string | null; pidStart: string | null } = { ...captured }
  let settled = false
  const run = hold(f.state, owner.pid, id, f.ready, 5).finally(() => (settled = true))
  await untilLocked(f.ready, () => settled)
  await sleep(500)
  assert.equal(settled, false, 'a live matching owner keeps the hold')
  assert.equal(flockFree(f.lockPath), false)
  id.pidStart = `${captured.pidStart}-recycled` // the PID now names another process (still signalable)
  assert.equal(await settlesWhileOwnerAlive(run, owner), 0)
  assert.equal(owner.exitCode, null, 'the PID itself is still alive')
  assert.equal(flockFree(f.lockPath), true, 'the recycled PID no longer pins the flock')
})
