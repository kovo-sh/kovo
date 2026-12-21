/**
 * QA P1 `bh-proof-39c382268-2`: `acquireSetupLock` never hands the setup lock to two `kovo setup` runs at once.
 * Each interleaving drives the real module and runs a second setup at the exact racy instant by patching the builtin
 * `fs` exports (`syncBuiltinESMExports`):
 *
 * 1. publication window: run A's whole record is written but not yet linked to `run/setup.lock`; run B runs.
 * 2. shared stale owner: A and B both judged the same dead owner stale; A wins the whole takeover before B takes the
 *    takeover guard, and B's compare-before-unlink must leave A's fresh lock alone.
 * 3. A runs while B holds the takeover guard, right before B unlinks the stale lock.
 * Plus: the lock is never observable empty, a legacy empty lock from this boot is not stale, and a takeover guard left
 * by a run that died mid-takeover does not wedge setup.
 */
import assert from 'node:assert/strict'
import fs from 'node:fs'
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  statSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { syncBuiltinESMExports } from 'node:module'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')

interface LockResult {
  kind: string
  owner?: { pid: number }
  release?: () => void
}
interface SetupLockModule {
  acquireSetupLock(home: string, nowMs: number, pid?: number): LockResult
}
const loadSetupLock = async (): Promise<SetupLockModule> =>
  (await import(
    pathToFileURL(join(ROOT, 'packages/cli/src/setup-lock.mjs')).href
  )) as SetupLockModule

const RUN_A = process.pid // alive
const RUN_B = process.ppid // alive
const DEAD_PID = 0x3fffffff // above any Linux pid_max: process.kill(pid, 0) -> ESRCH

function freshHome(t: TestContext): { home: string; lockFile: string } {
  const home = mkdtempSync(join(tmpdir(), 'kovo-setup-lock-race-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  mkdirSync(join(home, 'run'), { recursive: true, mode: 0o700 })
  return { home, lockFile: join(home, 'run', 'setup.lock') }
}

const deadRecord = () =>
  `${JSON.stringify({ pid: DEAD_PID, step: 'install', startedAt: new Date(0).toISOString() })}\n`

type FsKey = 'linkSync' | 'unlinkSync'
/** Replace one builtin `fs` export for the duration of the test (ESM named imports see it via sync). */
function patchFs<K extends FsKey>(t: TestContext, key: K, impl: (typeof fs)[K]): (typeof fs)[K] {
  const original = fs[key]
  fs[key] = impl
  syncBuiltinESMExports()
  t.after(() => {
    fs[key] = original
    syncBuiltinESMExports()
  })
  return original
}

function assertOneWinner(a: LockResult, b: LockResult) {
  const kinds = [a.kind, b.kind]
  a.release?.()
  b.release?.()
  assert.equal(
    kinds.filter(kind => kind === 'acquired').length,
    1,
    `exactly one concurrent setup acquires the lock (A=${kinds[0]}, B=${kinds[1]})`,
  )
}

const leftovers = (home: string) =>
  readdirSync(join(home, 'run')).filter(name => name !== 'setup.lock')

test('setup lock: a run publishing its lock is not taken over, and the lock is never empty', async t => {
  const { acquireSetupLock } = await loadSetupLock()
  const { home, lockFile } = freshHome(t)
  let lockB: LockResult | null = null
  let seenInWindow: string | null = null
  const realLink = patchFs(t, 'linkSync', ((from: fs.PathLike, to: fs.PathLike) => {
    if (
      to === lockFile &&
      lockB === null &&
      readFileSync(from, 'utf8').includes(`"pid":${RUN_A}`)
    ) {
      // Run A: record written, not yet linked -> run B runs in this window.
      lockB = acquireSetupLock(home, Date.now(), RUN_B)
      seenInWindow = readFileSync(lockFile, 'utf8')
    }
    return realLink(from, to)
  }) as typeof fs.linkSync)

  const lockA = acquireSetupLock(home, Date.now(), RUN_A)
  assert.ok(lockB, 'run B ran inside run A publication window')
  assert.equal(
    JSON.parse(seenInWindow ?? '').pid,
    RUN_B,
    'the published lock is always a whole record',
  )
  assert.equal(lockA.kind, 'busy')
  assert.equal(lockA.owner?.pid, RUN_B)
  assertOneWinner(lockA, lockB as LockResult)
  assert.deepEqual(leftovers(home), [], 'no tmp file is left behind')
})

test('setup lock: two runs taking over the same stale owner never both acquire', async t => {
  const { acquireSetupLock } = await loadSetupLock()
  const { home, lockFile } = freshHome(t)
  writeFileSync(lockFile, deadRecord(), { mode: 0o600 })
  let lockA: LockResult | null = null
  const realLink = patchFs(t, 'linkSync', ((from: fs.PathLike, to: fs.PathLike) => {
    if (String(to).startsWith(`${lockFile}.takeover-`) && lockA === null) {
      // Run B judged the dead owner stale; run A wins the whole takeover before B takes the guard.
      lockA = { kind: 'pending' }
      lockA = acquireSetupLock(home, Date.now(), RUN_A)
    }
    return realLink(from, to)
  }) as typeof fs.linkSync)

  const lockB = acquireSetupLock(home, Date.now(), RUN_B)
  assert.ok(lockA, 'run A ran between run B stale check and its takeover')
  assert.equal((lockA as LockResult).kind, 'acquired')
  assert.equal(lockB.owner?.pid, RUN_A, 'run B reports run A as the live owner')
  assertOneWinner(lockA as LockResult, lockB)
})

test('setup lock: a run arriving mid-takeover is busy, never a second owner', async t => {
  const { acquireSetupLock } = await loadSetupLock()
  const { home, lockFile } = freshHome(t)
  writeFileSync(lockFile, deadRecord(), { mode: 0o600 })
  let lockA: LockResult | null = null
  const realUnlink = patchFs(t, 'unlinkSync', ((path: fs.PathLike) => {
    if (path === lockFile && lockA === null) {
      // Run B holds the takeover guard and is about to unlink the stale lock.
      lockA = { kind: 'pending' }
      lockA = acquireSetupLock(home, Date.now(), RUN_A)
    }
    return realUnlink(path)
  }) as typeof fs.unlinkSync)

  const lockB = acquireSetupLock(home, Date.now(), RUN_B)
  assert.ok(lockA, 'run A ran inside run B takeover')
  assert.equal(lockB.kind, 'acquired')
  assert.equal(
    (lockA as LockResult).owner?.pid,
    RUN_B,
    'run A reports run B (taking over) as the owner',
  )
  assertOneWinner(lockA as LockResult, lockB)
  assert.deepEqual(leftovers(home), [], 'the takeover guard and tmp files are removed')
})

test('setup lock: an empty legacy lock from this boot is held; one older than this boot is stale', async t => {
  const { acquireSetupLock } = await loadSetupLock()
  const { home, lockFile } = freshHome(t)
  writeFileSync(lockFile, '', { mode: 0o600 })
  const busy = acquireSetupLock(home, Date.now(), RUN_A)
  assert.equal(busy.kind, 'busy', 'an empty lock written now may be another create in flight')
  assert.equal(readFileSync(lockFile, 'utf8'), '', 'the in-flight lock is left alone')

  utimesSync(lockFile, new Date(0), new Date(0))
  const lock = acquireSetupLock(home, Date.now(), RUN_A)
  assert.equal(lock.kind, 'acquired', 'an unreadable lock older than this boot is stale')
  lock.release?.()
})

test('setup lock: a takeover guard left by a run that died mid-takeover does not wedge setup', async t => {
  const { acquireSetupLock } = await loadSetupLock()
  const { home, lockFile } = freshHome(t)
  writeFileSync(lockFile, deadRecord(), { mode: 0o600 })
  const ino = statSync(lockFile, { bigint: true }).ino
  writeFileSync(`${lockFile}.takeover-${ino}`, deadRecord(), { mode: 0o600 })
  const lock = acquireSetupLock(home, Date.now(), RUN_A)
  assert.equal(lock.kind, 'acquired')
  assert.equal(JSON.parse(readFileSync(lockFile, 'utf8')).pid, RUN_A)
  lock.release?.()
  assert.deepEqual(
    readdirSync(join(home, 'run')),
    [],
    'stale lock, dead guard and tmp files are all removed',
  )
})
