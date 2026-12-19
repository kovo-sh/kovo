/**
 * A failed merge-log clock write never leaks a P0 claim or its subsystem lock (fix-p0-clock-lock-leak). In the
 * merge-queue daemon `dispatchOpenP0s` runs in-process: a throw between `takeP0Claim` and the spawn that skips the
 * `fail()` path leaves the pidfile and the subsystem lock naming the live daemon pid, so that P0 (and every P0 sharing
 * its subsystem keys) reads `owned` / `coalesced` until the daemon restarts. The clock write is best-effort (logged and
 * ignored) and every pre-spawn statement releases the claim and the lock on a throw.
 * Hermetic: temp git repo, temp state + lock dirs; the attempt log path is a directory (EISDIR on every append, even as
 * root), injected dispatcher spawn whose pid is a real idle process.
 */
import assert from 'node:assert/strict'
import { type spawn, spawnSync } from 'node:child_process'
import { EventEmitter } from 'node:events'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync, writeSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { spawnDisposable } from './helpers/disposable.ts'
import * as p0 from '../scripts/lib/post-merge-p0-dispatch.mts'
import * as ledger from '../scripts/lib/post-merge-review-ledger.mts'
import { acquireSubsystemLock } from '../scripts/lib/subsystem-bot-lock.mts'

const ID = 'pmr-0c10c4f00001'
const FILE = 'src/clock-target.ts'
const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'clock-test',
  GIT_AUTHOR_EMAIL: 'clock@test.local',
  GIT_COMMITTER_NAME: 'clock-test',
  GIT_COMMITTER_EMAIL: 'clock@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
const HERMETIC = Object.fromEntries(
  Object.entries(process.env).filter(
    ([k]) => !/^KOVO_(?:GATE_)?STATE_DIR$|^KOVO_SUBSYSTEM_LOCK_DIR$/.test(k),
  ),
)

function tmp(t: TestContext, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function setup(t: TestContext) {
  const repo = tmp(t, 'kovo-p0-clock-repo-')
  const stateDir = tmp(t, 'kovo-p0-clock-state-')
  const lockDir = tmp(t, 'kovo-p0-clock-locks-')
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  }
  git('init', '-q', '-b', 'main')
  mkdirSync(join(repo, 'scripts'))
  writeFileSync(join(repo, 'scripts', 'kernel-manifest.json'), JSON.stringify({ files: [] }))
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  const row: ledger.FindingRecord = {
    kind: 'finding',
    id: ID,
    reviewId: `rv-${ID}`,
    severity: 'P0',
    ruleId: 'R6',
    file: FILE,
    line: 1,
    edge: 'ClockCaller -> ClockCallee',
    proof: 'p',
    branch: null,
    blame: '',
    landed: [],
    base: 'a'.repeat(40),
    head: 'b'.repeat(40),
    status: 'open',
    ts: new Date().toISOString(),
  }
  ledger.appendLedger(ledger.ledgerPath(stateDir), [row])
  const env = { ...HERMETIC, KOVO_SUBSYSTEM_LOCK_DIR: lockDir, [p0.AUTODISPATCH_ENV]: '1' }
  return { repo, stateDir, lockDir, env, row }
}

/** Fake dispatcher spawn: writes the start marker and returns a real idle process's pid (killed after the test). */
function liveSpawn(t: TestContext) {
  const calls: string[][] = []
  const fn = ((_cmd: string, argv: string[], opts: { stdio: [unknown, number, number] }) => {
    calls.push(argv)
    writeSync(opts.stdio[2], `${p0.START_MARKER}jobs=1\n`)
    const idler = spawnDisposable(t, process.execPath, ['-e', 'setInterval(() => {}, 1000)'], {
      stdio: 'ignore',
    })
    return Object.assign(new EventEmitter(), { pid: idler.child.pid, unref() {} })
  }) as unknown as typeof spawn
  return { fn, calls }
}

test('a throwing clock append leaves no P0 claim or subsystem lock; the next pass dispatches', async t => {
  const env = setup(t)
  const sp = liveSpawn(t)
  const said: string[] = []
  const deps = {
    env: env.env,
    spawn: sp.fn,
    isAlive: () => true,
    pollMs: 5,
    say: (m: string) => said.push(m),
    holders: {
      registry: async () => ({ kind: 'read' as const, holds: new Map() }),
      queue: async () => ({ kind: 'read' as const, holds: new Map() }),
    },
  }
  const pass = () =>
    p0.dispatchOpenP0s({ repo: env.repo, stateDir: env.stateDir, findings: [env.row] }, deps)
  // Every append to the attempt log throws (EISDIR): the clock write first, then the spawn's own log open.
  const logFile = p0.p0DispatchLogPath(env.stateDir, ID)
  mkdirSync(logFile, { recursive: true })

  const first = await pass()
  assert.deepEqual(
    first.map(o => [o.id, o.status]),
    [[ID, 'error']],
  )
  assert.ok(
    said.some(m => m.startsWith('MERGE_LOG_CLOCK_WRITE_FAILED ') && m.includes(logFile)),
    `the failed clock write is logged: ${said.join(' | ')}`,
  )
  assert.equal(sp.calls.length, 0, 'no dispatcher spawned without its log')
  assert.equal(existsSync(p0.p0ClaimPaths(env.stateDir, ID).pidFile), false, 'claim released')
  // The subsystem lock is free: another bot takes the same file's keys at once.
  const probe = acquireSubsystemLock({
    owner: 'clock-probe',
    botKind: 'clock-probe',
    files: [FILE],
    ticketId: 'clock-probe',
    pid: process.pid,
    ttlMs: null,
    lockDir: env.lockDir,
  })
  assert.ok(probe.ok, `subsystem lock released: ${JSON.stringify(probe)}`)
  probe.release()

  // The disk recovers: the very next pass claims and dispatches (never `owned` by the daemon's own pid).
  rmSync(logFile, { recursive: true, force: true })
  const second = await pass()
  assert.deepEqual(
    second.map(o => [o.id, o.status]),
    [[ID, 'dispatched']],
  )
  assert.equal(sp.calls.length, 1)
})
