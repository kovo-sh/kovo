/**
 * Fault injection for the bot locks: a throw halfway through taking several locks frees the ones already taken, and a
 * read-only backfill claim is never freed beside the run it started. Faults come from the filesystem only (a torn holder
 * file, an unreadable directory, a failing rename); the locks, the backfill and its detached children are real.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import fs, { existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { syncBuiltinESMExports } from 'node:module'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { setTimeout as sleep } from 'node:timers/promises'
import { lockWaveItems } from '../scripts/lib/coord-backlog-drainer-subsystem-lock.mts'
import type { BacklogItem } from '../scripts/lib/coord-backlog.mts'
import { createReadonlyBackfill } from '../scripts/lib/drainer-readonly-backfill.mts'
import { suiteStateEnv } from '../scripts/lib/kovo-state-dir.mts'
import { readPidLockHolder } from '../scripts/lib/pid-claim.mts'
import { acquireSubsystemLock, deriveSubsystemKeys } from '../scripts/lib/subsystem-bot-lock.mts'

const timeout = 25_000 // Hang guard, never a speed budget.

function scratch(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-lock-fault-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}
const keyDirs = (lockDir: string) => readdirSync(lockDir).filter(name => !name.startsWith('.'))
const take = (lockDir: string, files: string[], owner = 'bot') =>
  acquireSubsystemLock({
    ...{ owner, botKind: owner, files, ticketId: `${owner}-ticket` },
    ...{ pid: process.pid, ttlMs: null, lockDir },
  })

/** Leave `file`'s keys with a holder nobody can judge, so taking any of them throws. Returns the torn key dirs. */
function tear(lockDir: string, file: string): string[] {
  const before = new Set(keyDirs(lockDir))
  assert.ok(take(lockDir, [file], 'torn').ok)
  const torn = keyDirs(lockDir).filter(name => !before.has(name))
  for (const name of torn) {
    for (const entry of readdirSync(join(lockDir, name)))
      if (entry.startsWith('o-')) rmSync(join(lockDir, name, entry))
    writeFileSync(join(lockDir, name, 'holder.json'), '{')
  }
  return torn.sort()
}

test('acquireSubsystemLock: a throw on a later key frees the keys taken before it', t => {
  const lockDir = scratch(t)
  const [early, late] = ['aaa/one.md', 'zzz/two.md']
  const lateKeys = new Set(deriveSubsystemKeys([late]))
  assert.ok(!lateKeys.has(deriveSubsystemKeys([early, late])[0]!), 'a free key is taken first')
  const torn = tear(lockDir, late)
  assert.throws(() => take(lockDir, [early, late]), /unreadable subsystem lock holder/)
  assert.deepEqual(keyDirs(lockDir).sort(), torn, 'only the torn keys are left')
  assert.ok(take(lockDir, [early], 'other').ok)
})

test(
  'acquireSubsystemLock: a key published by the call that throws is freed too',
  { skip: process.getuid?.() === 0 ? 'root reads any directory' : false },
  t => {
    const lockDir = scratch(t)
    fs.chmodSync(lockDir, 0o300) // the rename into it works, the directory fsync after it does not
    assert.throws(() => take(lockDir, ['aaa/one.md']), { code: 'EACCES' })
    fs.chmodSync(lockDir, 0o700)
    assert.deepEqual(keyDirs(lockDir), [])
  },
)

test('lockWaveItems: a throw on a later item frees the items locked before it', t => {
  const lockDir = scratch(t)
  const item = (id: string, file: string): BacklogItem => ({
    ...{ id, source: 'defensive-qa', track: 'qa', priority: 'p1', urgency: 'pull' },
    ...{ summary: 'Check the fixture contracts.', files: [file], status: 'open' },
    ...{ createdAt: '2026-12-15T00:00:00.000Z', updatedAt: '2026-12-15T00:00:00.000Z' },
  })
  const torn = tear(lockDir, 'zzz/two.md')
  const wave = [item('item-a', 'aaa/one.md'), item('item-b', 'zzz/two.md')]
  const locks = { lockDir, queuePath: join(lockDir, 'q.json'), owner: 'drainer', pid: process.pid }
  assert.throws(() => lockWaveItems(wave, locks), /unreadable subsystem lock holder/)
  assert.deepEqual(keyDirs(lockDir).sort(), torn, 'only the torn keys are left')
  assert.ok(take(lockDir, ['aaa/one.md'], 'other').ok)
})

const VERDICTS = {
  spawned: {
    action: 'AUTO_BL_AUDIT',
    recommendedCluster: 'engine',
    blAuditCandidates: [],
  },
  'fn-hunt-spawned': {
    action: 'AUTO_FN_HUNT',
    fnHunt: {
      ...{ slug: 'council-a', sha: 'abc123', trigger: 'post_council' },
      shards: [{ subdir: 'engine', path: 'src/server/engine', nonTestRecallLoc: 2 }],
    },
  },
} as const
type Spawned = keyof typeof VERDICTS

/** A real backfill whose gate always answers `kind` and whose dispatcher hangs. */
function backfillWorld(t: TestContext, kind: Spawned) {
  const dir = scratch(t)
  const [stateDir, repoDir] = [join(dir, 'state'), join(dir, 'repo')]
  mkdirSync(stateDir)
  mkdirSync(join(repoDir, 'scripts'), { recursive: true })
  const script = (name: string, text: string) => writeFileSync(join(repoDir, 'scripts', name), text)
  script('next-council-gate.mjs', `console.log(${JSON.stringify(JSON.stringify(VERDICTS[kind]))})`)
  // Hangs until its parent goes, so a failing case leaves no process behind.
  const hang =
    'const p = process.ppid; setInterval(() => process.ppid === p || process.exit(), 100)'
  script('kovo-dispatch.mjs', hang)
  const env = { ...suiteStateEnv(dir), PATH: process.env.PATH, HOME: dir }
  const git = (...args: string[]) =>
    execFileSync('git', ['-c', 'user.email=qa@example.test', '-c', 'user.name=qa', ...args], {
      cwd: repoDir,
      env,
    })
  git('init', '-q', '-b', 'main')
  git('add', '.')
  git('commit', '-qm', 'base')
  writeFileSync(join(stateDir, 'priorities.md'), '')
  const open = () =>
    createReadonlyBackfill({ stateDir, repoDir, redLock: join(stateDir, 'red.lock') }, env)
  const memGb = { memTotalKb: 128 * 1024 ** 2, memAvailKb: 120 * 1024 ** 2 }
  const idle = { name: 'w1', online: true, nproc: 32, load1: 0, load5: 0, load15: 0, ...memGb }
  const check = (backfill = open()) =>
    backfill.check({ nodes: async () => [idle], leases: [], now: Date.now() })
  const pidFile = join(stateDir, 'drainer-readonly-backfill.pid')
  const recordPath = join(stateDir, 'drainer-readonly-backfill/record.json')
  return { open, check, pidFile, recordPath }
}

const alive = (pid: number) => {
  try {
    process.kill(pid, 0)
    return true
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ESRCH') return false
    throw err
  }
}
/** Stop a detached run and everything it started (it leads its own process group). */
async function stop(pid: number) {
  if (alive(pid)) process.kill(-pid, 'SIGKILL')
  while (alive(pid)) await sleep(10)
}

/** Every rename onto `target` fails with EIO until the returned undo runs. */
function failRenameTo(t: TestContext, target: string): () => void {
  const real = fs.renameSync
  const mock = t.mock.method(fs, 'renameSync', (from: string, to: string) => {
    if (to === target) throw Object.assign(new Error(`EIO: ${target}`), { code: 'EIO' })
    real(from, to)
  })
  syncBuiltinESMExports()
  return () => {
    mock.mock.restore()
    syncBuiltinESMExports()
  }
}

for (const kind of Object.keys(VERDICTS) as Spawned[]) {
  test(`backfill ${kind}: the live run keeps the claim`, { timeout }, async t => {
    const w = backfillWorld(t, kind)
    const first = await w.check()
    assert.equal(first.outcome, kind)
    assert.ok('pid' in first)
    try {
      assert.equal(readPidLockHolder(w.pidFile), first.pid)
      assert.deepEqual(await w.check(), { outcome: 'active', pid: first.pid, settled: null })
    } finally {
      await stop(first.pid)
    }
  })

  for (const fault of ['recordPath', 'pidFile'] as const)
    test(
      `backfill ${kind}: a failed ${fault} write after the spawn never frees the claim`,
      {
        timeout,
      },
      async t => {
        const w = backfillWorld(t, kind)
        const backfill = w.open()
        const undo = failRenameTo(t, w[fault])
        try {
          await assert.rejects(w.check(backfill), { code: 'EIO' })
        } finally {
          undo()
        }
        assert.ok(existsSync(w.pidFile), 'the claim is still held')
        const next = await w.check(backfill)
        assert.ok('pid' in next)
        try {
          assert.equal(next.outcome, 'active', 'no second run beside the live one')
          assert.notEqual(next.pid, process.pid)
          assert.ok(alive(next.pid))
          // A failed record still hands the claim over; a failed hand-over leaves it with this process.
          const holder = fault === 'recordPath' ? next.pid : process.pid
          assert.equal(readPidLockHolder(w.pidFile), holder)
        } finally {
          await stop(next.pid)
        }
      },
    )
}
