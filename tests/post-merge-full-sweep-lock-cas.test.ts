/**
 * post-merge-full-sweep runner lock custody (QA bug hunt 658c20706): a live holder is never displaced, a dead one is.
 *   - real runner process (`node scripts/lib/post-merge-full-sweep.mts run`, hermetic repo): a live holder's lock makes
 *     it coalesce with the lock untouched; a dead holder's lock is taken over, swept and released; an unparseable
 *     lock fails closed (coalesced, kept);
 *   - the takeover is a compare-and-swap on the lock contents (serialized on the `<lock>.takeover` flock mutex): a lock
 *     that changed since it was observed dead (another taker already holds it) is left untouched, and a still-dead one
 *     is atomically replaced by the taker's record, never removed (racing takers:
 *     post-merge-full-sweep-lock-takeover-race.test.ts).
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  acquireSweepLock,
  releaseSweepLock,
  takeOverDeadLock,
} from '../scripts/lib/post-merge-full-sweep-lock.mts'

const RUNNER = join(import.meta.dirname, '..', 'scripts', 'lib', 'post-merge-full-sweep.mts')

/** The pid of a process that has already exited (reaped: `kill -0` reports ESRCH). */
function deadPid(): number {
  const r = spawnSync(process.execPath, ['-e', 'process.stdout.write(String(process.pid))'], {
    encoding: 'utf8',
  })
  assert.equal(r.status, 0, r.stderr)
  return Number(r.stdout)
}

function fixture(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'post-merge-sweep-lock-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'repo')
  const stateDir = join(dir, 'state')
  mkdirSync(repo, { recursive: true })
  mkdirSync(stateDir, { recursive: true })
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8' })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  git('config', 'user.name', 't')
  git('config', 'user.email', 't@t')
  git('config', 'commit.gpgsign', 'false')
  writeFileSync(join(repo, 'README.md'), 'x\n')
  git('add', '-A')
  git('commit', '-qm', 'base')
  const tip = git('rev-parse', 'HEAD')
  const ledgerFile = join(stateDir, 'post-merge-full-sweep.jsonl')
  appendFileSync(
    ledgerFile,
    `${JSON.stringify({ at: 'x', sha: tip, event: 'scheduled', base: 'main' })}\n`,
  )
  const lock = join(stateDir, 'post-merge-full-sweep.lock')
  const events = () =>
    readFileSync(ledgerFile, 'utf8')
      .trim()
      .split('\n')
      .map(l => (JSON.parse(l) as { event: string; holder?: string }).event)
  const run = () =>
    spawnSync(
      process.execPath,
      [RUNNER, 'run', '--repo', repo, '--base', 'main', '--state-dir', stateDir],
      {
        encoding: 'utf8',
        timeout: 4_000,
        env: { ...process.env, KOVO_TMPDIR: join(dir, 'tmp'), KOVO_POST_MERGE_SWEEP_CMD: 'true' },
      },
    )
  return { dir, stateDir, lock, events, run }
}

test('runner: a live holder is never displaced (coalesced, lock untouched)', t => {
  const fx = fixture(t)
  writeFileSync(fx.lock, String(process.pid)) // this test process: alive for the whole run
  const r = fx.run()
  assert.equal(r.status, 0, r.stderr)
  assert.match(r.stderr, /POST_MERGE_FULL_SWEEP_DONE outcome=coalesced/)
  assert.deepEqual(fx.events(), ['scheduled', 'coalesced'])
  assert.equal(readFileSync(fx.lock, 'utf8'), String(process.pid), 'the live holder keeps its lock')
})

test('runner: a dead holder is taken over, the head swept, and the lock released', t => {
  const fx = fixture(t)
  writeFileSync(fx.lock, String(deadPid()))
  const r = fx.run()
  assert.equal(r.status, 0, r.stderr)
  assert.deepEqual(fx.events(), ['scheduled', 'started', 'passed'])
  assert.ok(!existsSync(fx.lock), 'released')
  assert.deepEqual(
    readdirSync(fx.stateDir).filter(f => f.includes('.lock.') && !f.endsWith('.lock.takeover')),
    [],
    'no temp files left (only the persistent takeover mutex)',
  )
})

test('runner: an unparseable lock (not a pid) fails closed: coalesced, never taken over', t => {
  const fx = fixture(t)
  writeFileSync(fx.lock, '')
  const r = fx.run()
  assert.equal(r.status, 0, r.stderr)
  assert.deepEqual(fx.events(), ['scheduled', 'coalesced'])
  assert.equal(readFileSync(fx.lock, 'utf8'), '')
})

test('CAS: a lock re-taken by a live holder after it was observed dead is left alone; a dead one is replaced', t => {
  const dir = mkdtempSync(join(tmpdir(), 'post-merge-sweep-lock-cas-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const lock = join(dir, 'sweep.lock')
  const observed = String(deadPid())
  // Another taker swapped the dead lock for its own (live) one between our read and our takeover.
  writeFileSync(lock, String(process.pid))
  assert.equal(takeOverDeadLock(lock, observed), false)
  assert.equal(readFileSync(lock, 'utf8'), String(process.pid), 'the live holder keeps its lock')
  assert.deepEqual(readdirSync(dir).sort(), ['sweep.lock', 'sweep.lock.takeover'])
  // The observed dead lock is atomically replaced by this pid's record; a live observation never is.
  writeFileSync(lock, observed)
  assert.equal(takeOverDeadLock(lock, String(process.pid)), false)
  assert.equal(readFileSync(lock, 'utf8'), observed)
  assert.equal(takeOverDeadLock(lock, observed), true)
  assert.equal(readFileSync(lock, 'utf8'), String(process.pid), 'held by the taker, never removed')
  releaseSweepLock(lock)
  assert.ok(!existsSync(lock))
  // acquire / release round trip: held by this pid, released only by it.
  assert.equal(acquireSweepLock(lock), true)
  assert.equal(readFileSync(lock, 'utf8'), String(process.pid))
  assert.equal(acquireSweepLock(lock), false, 'a live holder (this process) is not displaced')
  releaseSweepLock(lock)
  assert.ok(!existsSync(lock))
})
