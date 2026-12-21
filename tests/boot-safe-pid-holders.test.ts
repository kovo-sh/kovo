/**
 * The four pid holders that used to judge liveness with a bare `kill(pid, 0)` now record the holder's boot-safe owner
 * identity and judge it with `ownerAlive` / `sameOwner` (QA bug-hunt fdafcba4b): a record whose pid is alive but whose
 * recorded start time differs (the pid was reused after a reboot or on this boot) counts as dead, a matching identity
 * counts as live, and a record written before the identity (bare pid) keeps the pid probe. Real live child processes,
 * real `/proc` start times, real lock files.
 */
import assert from 'node:assert/strict'
import { type ChildProcess, spawn } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { type BootIdentity, bootIdentity } from '../scripts/lib/boot-safe-lock.mts'
import { tryQueueClaim } from '../scripts/lib/kovo-dispatch-queue-claim.mts'
import { type ParkRow, reconcile, replay } from '../scripts/lib/merge-train-pressure-ledger.mts'
import { acquirePidLock, pidAlive } from '../scripts/lib/pid-claim.mts'
import { acquireSweepLock, releaseSweepLock } from '../scripts/lib/post-merge-full-sweep-lock.mts'

const LINUX = existsSync('/proc/self/stat') && existsSync('/proc/sys/kernel/random/boot_id')
const onLinux = { skip: LINUX ? false : 'needs /proc boot_id + pid start times' }

function scratch(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'boot-safe-pid-holders-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** A real live process (not this one) to stand in for a recorded holder; killed by pid when the test ends. */
function liveHolder(t: TestContext): number {
  const child: ChildProcess = spawn(process.execPath, ['-e', 'setInterval(() => {}, 60_000)'], {
    stdio: 'ignore',
  })
  const pid = child.pid
  assert.ok(pid !== undefined && pidAlive(pid), 'holder child is running')
  t.after(() => child.kill('SIGKILL'))
  return pid
}

/** The live pid's identity with another start time: the same pid number reused by another process. */
const reused = (pid: number): BootIdentity => ({
  ...bootIdentity(pid),
  pidStart: `${Number(bootIdentity(pid).pidStart) + 1}`,
})

const ownerCases = [
  { name: 'reused pid (start time differs) counts as dead', owner: reused, dead: true },
  { name: 'matching identity counts as live', owner: bootIdentity, dead: false },
] as const

for (const c of ownerCases) {
  test(`post-merge-full-sweep-lock: ${c.name}`, onLinux, t => {
    const holder = liveHolder(t)
    const lock = join(scratch(t), 'post-merge-full-sweep.lock')
    writeFileSync(lock, JSON.stringify({ pid: holder, owner: c.owner(holder) }))
    assert.equal(acquireSweepLock(lock), c.dead)
    const rec = JSON.parse(readFileSync(lock, 'utf8')) as { pid: number; owner: BootIdentity }
    assert.equal(rec.pid, c.dead ? process.pid : holder)
    if (c.dead) {
      assert.deepEqual(rec.owner, bootIdentity(process.pid), 'the taker records its own identity')
      releaseSweepLock(lock)
      assert.equal(existsSync(lock), false)
    }
  })

  test(`pid-claim acquirePidLock: ${c.name}`, onLinux, t => {
    const holder = liveHolder(t)
    const stateDir = scratch(t)
    const pidFile = join(stateDir, 'claim.pid')
    writeFileSync(pidFile, `${JSON.stringify({ pid: holder, owner: c.owner(holder) })}\n`)
    assert.equal(acquirePidLock({ stateDir, pidFile }), c.dead)
    const rec = JSON.parse(readFileSync(pidFile, 'utf8')) as { pid: number }
    assert.equal(rec.pid, c.dead ? process.pid : holder)
  })

  test(`kovo-dispatch-queue-claim firstCollision: ${c.name}`, onLinux, t => {
    const holder = liveHolder(t)
    const stateDir = scratch(t)
    const dir = join(stateDir, '.queue-claims')
    mkdirSync(dir, { recursive: true })
    const theirs = join(dir, `${holder}.dispatch.json`)
    const reservation = { streams: ['stream-a'], files: [], exclusive: false, key: 'dispatch' }
    writeFileSync(theirs, JSON.stringify({ pid: holder, owner: c.owner(holder), ...reservation }))
    const deps = { pid: process.pid, isPidAlive: pidAlive, overlap: () => false }
    const claim = tryQueueClaim(stateDir, reservation, deps)
    if (c.dead) {
      assert.equal(claim.kind, 'claimed')
      assert.equal(existsSync(theirs), false, 'the reused-pid reservation is pruned')
      if (claim.kind === 'claimed') claim.release()
    } else {
      assert.deepEqual(claim, { kind: 'blocked', why: `claim:${holder}(stream:stream-a)` })
      assert.equal(existsSync(theirs), true)
    }
  })

  test(`merge-train-pressure-ledger reconcile: ${c.name}`, onLinux, t => {
    const holder = liveHolder(t)
    const at = new Date().toISOString()
    const park: ParkRow = {
      v: 1,
      at,
      kind: 'park',
      stream: 'stream-a',
      priority: 'normal',
      mode: 'implement',
      ownerPid: holder,
      owner: c.owner(holder),
      position: 1,
      prediction: { kind: 'waiting', queued: 3, oldestWaitMin: 40, inFlight: 1 },
    }
    const rows = reconcile(replay([park]), [], false, at)
    assert.deepEqual(
      rows,
      c.dead
        ? [{ v: 1, at, kind: 'drop', stream: 'stream-a', reason: 'owner_gone', ownerPid: holder }]
        : [],
    )
  })
}

test('records written before the owner identity keep the pid probe', onLinux, t => {
  const holder = liveHolder(t)
  const dir = scratch(t)
  const lock = join(dir, 'post-merge-full-sweep.lock')
  writeFileSync(lock, String(holder))
  assert.equal(acquireSweepLock(lock), false, 'a bare-pid sweep lock of a live pid stays held')
  const pidFile = join(dir, 'claim.pid')
  writeFileSync(pidFile, `${holder}\n`)
  assert.equal(acquirePidLock({ stateDir: dir, pidFile }), false, 'a bare-pid claim stays held')
  const legacyPark = {
    v: 1,
    at: new Date().toISOString(),
    kind: 'park',
    stream: 'stream-a',
    priority: 'normal',
    mode: 'implement',
    ownerPid: holder,
    position: 1,
    prediction: { kind: 'waiting', queued: 3, oldestWaitMin: 40, inFlight: 1 },
  } as unknown as ParkRow // a stored row of the pre-identity schema (no `owner`)
  assert.deepEqual(reconcile(replay([legacyPark]), [], false, legacyPark.at), [])
})
