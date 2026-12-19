/**
 * The pid claim (scripts/lib/pid-claim.mts), the recall queue lock (scripts/recall-feeder.mjs withQueueLock) and the
 * sync-remote host lock (scripts/sync-remote-main.mjs acquireHostLock) reclaim through file-lock.mts `removeLockIf`:
 * a contender that judged the lock dead must never remove (or move aside) a fresh lock taken meanwhile, so a third
 * contender can never share the lock. Real processes race each real primitive; the in-process contender is paused
 * at its stale read (< 5s each).
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import { acquirePidLock, releasePidLock } from '../scripts/lib/pid-claim.mts'
import { deadPid, runReclaimRace, type ReclaimRaceResult } from './helpers/lock-reclaim-race.ts'

const fileUrl = (...p: string[]) => pathToFileURL(join(import.meta.dirname, '..', ...p)).href
const url = (...p: string[]) => JSON.stringify(fileUrl(...p))

interface HostLock {
  readonly acquired: boolean
  readonly refresh: () => boolean
  readonly release: () => void
}
const { withQueueLock } = (await import(fileUrl('scripts', 'recall-feeder.mjs'))) as {
  withQueueLock: (path: string, fn: () => void, deps: { waitMs: number }) => void
}
const { acquireHostLock } = (await import(fileUrl('scripts', 'sync-remote-main.mjs'))) as {
  acquireHostLock: (host: string, opts: { dir: string; recordPending: boolean }) => HostLock
}

function scratch(t: TestContext): { dir: string; marks: string } {
  const dir = mkdtempSync(join(tmpdir(), 'lock-sibling-race-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const marks = join(dir, 'marks')
  mkdirSync(marks)
  return { dir, marks }
}

function assertExclusive(res: ReclaimRaceResult): void {
  assert.deepEqual(res.violations, [], `two holders at once: ${JSON.stringify(res.outcomes)}`)
  const held = Object.values(res.outcomes).filter(o => o === 'held').length
  assert.ok(held >= 1, `the dead lock was reclaimed: ${JSON.stringify(res.outcomes)}`)
  for (const o of Object.values(res.outcomes))
    assert.match(o, /^(held|busy)$/, JSON.stringify(res.outcomes))
}

test('pid-claim: a dead claim is reclaimed by one claimant; no third claimant shares it', async t => {
  const { dir, marks } = scratch(t)
  const paths = { stateDir: dir, pidFile: join(dir, 'heal.pid') }
  const staleText = `${deadPid()}\n`
  writeFileSync(paths.pidFile, staleText)
  const res = await runReclaimRace(t, {
    dir: marks,
    lock: paths.pidFile,
    staleText,
    childBody: `
      const { acquirePidLock, releasePidLock } = await import(${url('scripts', 'lib', 'pid-claim.mts')})
      const paths = ${JSON.stringify(paths)}
      if (!acquirePidLock(paths)) return 'busy'
      try { critical(dir, name) } finally { releasePidLock(paths) }
      return 'held'`,
    parentAcquire: critical => {
      if (!acquirePidLock(paths)) return 'busy'
      try {
        critical()
      } finally {
        releasePidLock(paths)
      }
      return 'held'
    },
  })
  assertExclusive(res)
})

// Each contender makes a best-effort attempt. B holds its lock until C finishes, so C must be able to report busy.
// Keep this function self-contained so the child processes can use the same attempt as the parent.
function tryQueueLock(
  lock: typeof withQueueLock,
  queue: string,
  critical: () => void,
): 'held' | 'busy' {
  try {
    lock(queue, critical, { waitMs: 0 })
    return 'held'
  } catch (err) {
    if (err instanceof Error && 'exitCode' in err && err.exitCode === 2) return 'busy'
    throw err
  }
}

test('recall-feeder: a dead queue lock is reclaimed by one writer; no third writer shares it', async t => {
  const { dir, marks } = scratch(t)
  const queue = join(dir, 'recall-queue.json')
  const staleText = `${JSON.stringify({ pid: deadPid(), token: 'stale-token', acquiredAt: 'x' })}\n`
  writeFileSync(`${queue}.lock`, staleText)
  const res = await runReclaimRace(t, {
    dir: marks,
    lock: `${queue}.lock`,
    staleText,
    childBody: `
      const { withQueueLock } = await import(${url('scripts', 'recall-feeder.mjs')})
      return (${tryQueueLock.toString()})(withQueueLock, ${JSON.stringify(queue)}, () => critical(dir, name))`,
    parentAcquire: critical => tryQueueLock(withQueueLock, queue, critical),
  })
  assert.ok(res.outcomes.B, 'the competing writer reported its outcome')
  if (res.emptied) assert.ok(res.outcomes.C, 'the third writer reported its outcome')
  assertExclusive(res)
})

test('sync-remote-main: a dead host lock is stolen by one syncer; no third syncer shares it', async t => {
  const { dir, marks } = scratch(t)
  const lock = join(dir, 'sync-remote-h.lock')
  const staleText = `${deadPid()} 1\n`
  writeFileSync(lock, staleText)
  const res = await runReclaimRace(t, {
    dir: marks,
    lock,
    staleText,
    childBody: `
      const { acquireHostLock } = await import(${url('scripts', 'sync-remote-main.mjs')})
      const l = acquireHostLock('h', { dir: ${JSON.stringify(dir)}, recordPending: false })
      if (!l.acquired) return 'busy'
      try { critical(dir, name) } finally { l.release() }
      return 'held'`,
    parentAcquire: critical => {
      const l = acquireHostLock('h', { dir, recordPending: false })
      if (!l.acquired) return 'busy'
      try {
        critical()
      } finally {
        l.release()
      }
      return 'held'
    },
  })
  assertExclusive(res)
})

test('sync-remote-main: refresh and release never touch a lock that is no longer ours', t => {
  const { dir } = scratch(t)
  const l = acquireHostLock('h', { dir, recordPending: false })
  assert.equal(l.acquired, true)
  const theirs = `${process.pid} ${Date.now()} someone-else\n`
  writeFileSync(join(dir, 'sync-remote-h.lock'), theirs)
  assert.equal(l.refresh(), false)
  l.release()
  assert.equal(readFileSync(join(dir, 'sync-remote-h.lock'), 'utf8'), theirs)
})
