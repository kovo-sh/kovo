/**
 * Gate-slot stale-lock reclaim must not steal a lock a fresh holder re-created after the reclaimer read the dead
 * owner (scripts/lib/with-scratch-worktree.mts `reclaimIfStale`).
 *
 * Interleaving (deterministic, one process): the reclaimer (B) reads `gate-slot-0.lock/owner` (dead pid); before B
 * renames the lock, a concurrent gate (A) reclaims the stale lock itself and re-creates `gate-slot-0.lock` with a live
 * owner. B's rename must not move A's live lock. The read->rename window is opened by patching `fs.readFileSync`
 * and syncing it into the ESM named binding (`syncBuiltinESMExports`), so the real module code path runs unchanged.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import fs, { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { syncBuiltinESMExports } from 'node:module'
import { hostname } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { withScratchWorktree } from '../scripts/lib/with-scratch-worktree.mts'
import { resolveKovoTmpDir } from '../scripts/lib/kovo-tmpdir.mjs'

function fixture(t: TestContext) {
  const dir = mkdtempSync(join(resolveKovoTmpDir(), 'gate-slot-race-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const tmp = join(dir, 'tmp')
  const lock = join(tmp, 'gate-slot-0.lock')
  mkdirSync(lock, { recursive: true })
  const dead = spawnSync(process.execPath, ['-e', 'process.stdout.write(String(process.pid))'], {
    encoding: 'utf8',
  }).stdout
  writeFileSync(join(lock, 'owner'), `${hostname()}\t${dead}\n`)
  // Fake git: `worktree add` materialises the checkout dir, `worktree remove` drops it.
  const git = (_cwd: string, args: string[]) => {
    const wt = args.find(a => a.startsWith(tmp))
    if (wt && args[1] === 'add') mkdirSync(wt, { recursive: true })
    if (wt && args[1] === 'remove') rmSync(wt, { recursive: true, force: true })
    return { code: 0 }
  }
  const run = <T>(fn: (wt: string) => T) =>
    withScratchWorktree(
      {
        repoRoot: dir,
        sha: 'deadbeef',
        env: { ...process.env, KOVO_TMPDIR: tmp },
        git,
        prefix: 'race-',
      },
      wt => fn(wt),
    )
  return { tmp, lock, run }
}

/** After the next read of `<lock>/owner` returns, run `between` (the concurrent holder's moves) once. */
function onOwnerRead(t: TestContext, lock: string, between: () => void): () => boolean {
  const original = fs.readFileSync
  let fired = false
  const patched = ((...args: Parameters<typeof original>) => {
    const out = original(...args)
    if (!fired && String(args[0]) === join(lock, 'owner')) {
      fired = true
      between()
    }
    return out
  }) as typeof original
  fs.readFileSync = patched
  syncBuiltinESMExports()
  t.after(() => {
    fs.readFileSync = original
    syncBuiltinESMExports()
  })
  return () => fired
}

describe('gate-slot stale reclaim race', () => {
  test('a reclaimer holding a stale owner read never steals a lock a live holder re-created', t => {
    const { tmp, lock, run } = fixture(t)
    const liveOwner = `${hostname()}\t${process.ppid}\n`
    const interleaved = onOwnerRead(t, lock, () => {
      // Gate A wins the reclaim first: tombs the dead lock, then acquires slot 0 with its own (live) owner.
      rmSync(lock, { recursive: true, force: true })
      mkdirSync(lock)
      writeFileSync(join(lock, 'owner'), liveOwner)
    })
    const seen = run(wt => ({
      wt,
      lockOwner: (() => {
        try {
          return readFileSync(join(lock, 'owner'), 'utf8')
        } catch {
          return 'missing'
        }
      })(),
    }))
    assert.ok(interleaved(), 'the concurrent holder ran inside the read->rename window')
    assert.ok('wt' in seen, 'the run callback executed')
    assert.notEqual(
      seen.wt,
      join(tmp, 'gate-slot-0', 'wt'),
      'B must not hold slot 0 while A holds it',
    )
    assert.equal(seen.lockOwner, liveOwner, "A's live slot-0 lock must survive B's stale reclaim")
  })

  test('clean twin: a dead lock with no concurrent holder is reclaimed into slot 0', t => {
    const { tmp, lock, run } = fixture(t)
    const wt = run(w => ({ w }))
    assert.ok('w' in wt)
    assert.equal(wt.w, join(tmp, 'gate-slot-0', 'wt'))
    assert.equal(fs.existsSync(lock), false, 'the reclaimed slot lock is released after the run')
  })
})
