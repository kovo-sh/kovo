/**
 * QA bug-hunt 1fcb55c19 (merge-ops P2s):
 *   1. post-job-placement `runPostJobSession`: a session has no wall budget, so its pick's lease is held by the
 *      pool-lease-hold heartbeat (an `'unbounded'` blocking step, renewing from a worker thread while the session's
 *      spawnSync blocks the main thread). Under an injected ledger clock the lease outlives its kind TTL measured from
 *      the pick, a second pick for the node waits, and the lease is released after the session.
 *   2. with-scratch-worktree: a slot release that throws never replaces the work's own return value or error; the
 *      failure is logged (`SCRATCH_WORKTREE_CLEANUP_FAILED`).
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readdirSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import {
  readLeaseSnapshot,
  releasePlacementLease,
  transactPlacement,
} from '../scripts/lib/pool-leases.mjs'
import { leaseTtlMs } from '../scripts/lib/pool-profiles.mjs'
import { POST_JOB_KIND, runPostJobSession } from '../scripts/lib/post-job-placement.mts'
import { withScratchWorktree } from '../scripts/lib/with-scratch-worktree.mts'

type Env = Record<string, string | undefined>
const NODE = 'kovo-worker-1'
const MIN = 60_000
const SHA = 'a'.repeat(40)

function scratch(t: TestContext, prefix: string): string {
  const d = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(d, { recursive: true, force: true }))
  return d
}

/** Block the main thread (as the session's spawnSync does) until `done()` or `ms` elapse. */
function blockUntil(done: () => boolean, ms: number): boolean {
  const cell = new Int32Array(new SharedArrayBuffer(4))
  const until = Date.now() + ms
  while (!done()) {
    if (Date.now() > until) return false
    Atomics.wait(cell, 0, 0, 10)
  }
  return true
}

test('a post-job session holds its pick past the kind TTL (heartbeat while blocked), then releases it', t => {
  const env: Env = {
    ...process.env,
    KOVO_POOL_LEASES_PATH: join(scratch(t, 'kovo-qa-1fcb55c19-lease-'), 'pool-leases.json'),
    KOVO_POOL_OFF: '',
    CI: '',
  }
  const kind = POST_JOB_KIND.session
  const ttl = leaseTtlMs(kind)
  let now = Date.now() - ttl / 2 // the pick happens half a TTL before the session starts
  const clock = { now: () => now, sleep: (ms: number) => void (now += ms) }
  const pick = (): string | null =>
    transactPlacement({
      select: ({ leases }) =>
        leases.some(l => l.node === NODE)
          ? { action: 'wait' }
          : { action: 'place', node: NODE, local: false },
      lease: () => ({
        jobKind: kind,
        caller: 'qa-1fcb55c19-p2s.test',
        pid: process.pid,
        ttlMs: ttl,
        cores: 2,
        ramGb: 8,
        containers: 0,
      }),
      jobKind: kind,
      env,
      now: now,
    }).lease?.id ?? null
  const live = () => readLeaseSnapshot({ env, now }).leases.filter(l => l.node === NODE)
  let pickedAt = 0
  let leaseId: string | null = null
  const midRun: string[] = []
  const released: boolean[] = []
  const said: string[] = []
  const out = (status: number, body: object) => ({
    status,
    stdout: `${JSON.stringify(body)}\n`,
    stderr: '',
  })
  const spawnSync = (cmd: string, args: readonly string[]) => {
    if (cmd === 'git') return { status: 0, stdout: `${SHA}\n`, stderr: '' }
    const sub = args[0]?.endsWith('pool-scheduler.mjs') ? args[1] : null
    if (sub === 'pick') {
      pickedAt = now
      leaseId = pick()
      now = Date.now() // the placement wait ends: the session starts at wall time
      return out(0, { action: 'place', node: NODE, host: NODE, local: false, leaseId })
    }
    if (sub === 'release') {
      const ok = releasePlacementLease(args[3]!, { env, now })
      released.push(ok)
      return out(ok ? 0 : 1, {})
    }
    if (sub === 'remote-exec') {
      // The session blocks; the heartbeat must renew from its worker thread meanwhile.
      const renewed = blockUntil(
        () => live().some(l => Number(l.expiresAt) > pickedAt + ttl),
        3_000,
      )
      assert.ok(renewed, 'the lease was renewed while the session blocked')
      now = pickedAt + ttl + MIN // past the TTL counted from the pick
      midRun.push(pick() === null ? 'wait' : 'place')
      return out(0, { ok: true, exitCode: 0 })
    }
    return out(0, {})
  }
  const repoRoot = join(dirname(new URL(import.meta.url).pathname), '..')
  const job = { stream: 'feat', branch: 'agents/feat', localWorktree: repoRoot }
  runPostJobSession(
    job,
    {
      prompt: 'review',
      argv: at => [
        'scripts/dispatch-worker.mjs',
        '--worktree',
        at.worktree,
        '--prompt-file',
        at.promptFile,
      ],
      runLocal: () => assert.fail('a placed session never runs locally'),
    },
    { repoRoot, env, say: s => said.push(s), spawnSync, clock },
  )
  assert.notEqual(leaseId, null, said.join('\n'))
  assert.deepEqual(midRun, ['wait'], 'the node is never re-placed while the session runs')
  assert.deepEqual(released, [true], 'the finally release found the held lease')
  assert.deepEqual(live(), [], 'nothing holds the node after the session')
  assert.ok(!said.some(s => s.includes('LEASE_')), said.join('\n'))
})

function slotFixture(t: TestContext) {
  const dir = scratch(t, 'kovo-qa-1fcb55c19-slot-')
  const tmp = join(dir, 'tmp')
  mkdirSync(tmp)
  const git = (_cwd: string, args: string[]) => {
    const wt = args.find(a => a.startsWith(tmp))
    if (wt && args[1] === 'add') mkdirSync(wt, { recursive: true })
    if (wt && args[1] === 'remove') rmSync(wt, { recursive: true, force: true })
    return { code: 0 }
  }
  /** Make the held slot's release throw: its lock owner record becomes unreadable (a directory). */
  const breakRelease = () => {
    const lock = readdirSync(tmp).find(n => /^gate-slot-\d+\.lock$/.test(n))!
    rmSync(join(tmp, lock, 'owner'))
    mkdirSync(join(tmp, lock, 'owner'))
  }
  const run = <T>(fn: () => T) =>
    withScratchWorktree(
      { repoRoot: dir, sha: SHA, env: { ...process.env, KOVO_TMPDIR: tmp }, git, prefix: 'qa-' },
      () => fn(),
    )
  return { run, breakRelease }
}

function captureStderr(t: TestContext): string[] {
  const lines: string[] = []
  const original = process.stderr.write.bind(process.stderr)
  process.stderr.write = ((chunk: string | Uint8Array) => {
    lines.push(String(chunk))
    return true
  }) as typeof process.stderr.write
  t.after(() => {
    process.stderr.write = original
  })
  return lines
}

test('a throwing slot release keeps the work return value and logs the cleanup failure', t => {
  const f = slotFixture(t)
  const logged = captureStderr(t)
  const v = f.run(() => {
    f.breakRelease()
    return 'work-result'
  })
  assert.equal(v, 'work-result')
  assert.ok(
    logged.some(l => l.includes('SCRATCH_WORKTREE_CLEANUP_FAILED step=slot-release')),
    logged.join(''),
  )
})

test('a throwing slot release keeps the work own error', t => {
  const f = slotFixture(t)
  captureStderr(t)
  assert.throws(
    () =>
      f.run(() => {
        f.breakRelease()
        throw new Error('work failed')
      }),
    /^Error: work failed$/,
  )
})
