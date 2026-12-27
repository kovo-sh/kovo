/**
 * Red fix-forward lane boundary (merge-train-red-fix-forward.mts `settleFault`): when the settle AND the release of the
 * claim both throw (a queue flock still busy), the daemon's own live pid keeps the claim in_flight and no dead-pid
 * reclaim ever frees it. The attempt ledgers it as `stranded`; the next attempt releases it first, so the emergency
 * ticket is claimable again. A ledgered claim the queue no longer names (re-claimed since, even while the release
 * waits for the queue flock: the comparison runs under it) is never touched. A fix re-enqueued at a new head since keeps
 * the stranded claim as its superseded one: the release ends exactly that record, so the new head is claimable.
 * A fix the gate already landed is never put back in the queue: its ticket settles landed, at once or on that attempt.
 * Real git repo + temp queue + real lock primitive; the release is made to fail by blocking the queue's atomic-write
 * temp path (a directory there), which throws inside `withQueue` exactly as a busy flock does: before any write.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { after, test, type TestContext } from 'node:test'
import { readRedLock, stampRedLock } from '../scripts/lib/main-red-lock-ownership.mts'
import { criticalClaimable } from '../scripts/lib/merge-train-queue.mjs'
import {
  enqueueBranch,
  QUEUE_LOCK_BUSY,
  queuePath,
  readQueue,
} from '../scripts/lib/merge-train-queue-store.mts'
import {
  attemptRedFixForward,
  readRedFixForwardRecord,
  type RedFixForwardDeps,
} from '../scripts/lib/merge-train-red-fix-forward.mts'
import type { WaivedGate } from '../scripts/lib/merge-train-red-revert-landing.mts'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'

const ENV_KEYS = ['KOVO_STATE_DIR', 'KOVO_GATE_STATE_DIR', 'KOVO_TMPDIR', 'KOVO_POOL_LEASES_PATH']
const SAVED_ENV = Object.fromEntries(ENV_KEYS.map(k => [k, process.env[k]]))
after(() => {
  for (const [k, v] of Object.entries(SAVED_ENV))
    if (v === undefined) delete process.env[k]
    else process.env[k] = v
})

function fixture(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-red-ff-stranded-'))
  const repo = join(root, 'repo')
  const state = join(root, 'state')
  mkdirSync(repo)
  seedThisHostTrainRecord(state)
  process.env.KOVO_STATE_DIR = state
  process.env.KOVO_GATE_STATE_DIR = state
  process.env.KOVO_TMPDIR = join(root, 'tmp')
  process.env.KOVO_POOL_LEASES_PATH = join(root, 'pool-leases.json')
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const env: NodeJS.ProcessEnv = {
    ...Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith('GIT_'))),
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_AUTHOR_NAME: 't',
    GIT_AUTHOR_EMAIL: 't@t',
    GIT_COMMITTER_NAME: 't',
    GIT_COMMITTER_EMAIL: 't@t',
  }
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, env, encoding: 'utf8' })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'base.txt'), 'base\n')
  git('add', '.')
  git('commit', '-q', '-m', 'base')
  git('checkout', '-q', '-b', 'agents/fix-a', 'main')
  writeFileSync(join(repo, 'fix.txt'), 'fix\n')
  git('add', '.')
  git('commit', '-q', '-m', 'fix')
  const sha = git('rev-parse', 'HEAD')
  git('checkout', '-q', 'main')
  // The lock is present at enqueue: the critical ticket is admitted `main_red` (an emergency fix-forward).
  const lockFile = join(state, 'main-red.lock')
  const body = `source=merge_batch_main_red\nsha=${'c'.repeat(40)}\nfailed_tests=tests/x.test.ts\n`
  assert.equal(stampRedLock(lockFile, body, 'create').outcome, 'created')
  const token = readRedLock(lockFile)!.token
  const file = queuePath()
  enqueueBranch({ branch: 'agents/fix-a', sha, priority: 'critical', nonKernel: true }, {
    file,
    now: () => '2026-01-01T00:00:00.000Z',
  } as { file: string })
  const ticket = () =>
    readQueue(file).entries.find(e => e.branch === 'agents/fix-a')! as ReturnType<
      typeof readQueue
    >['entries'][number] & { readonly claimedBy?: number | null }
  /** Commits once more on the fix branch and re-enqueues it at that head. */
  const rehead = (): string => {
    git('checkout', '-q', 'agents/fix-a')
    writeFileSync(join(repo, 'fix.txt'), 'better fix\n')
    git('commit', '-q', '-am', 'better fix')
    const head = git('rev-parse', 'HEAD')
    git('checkout', '-q', 'main')
    enqueueBranch(
      { branch: 'agents/fix-a', sha: head, priority: 'critical', nonKernel: true },
      { file },
    )
    return head
  }
  /** Block (or unblock) `withQueue`'s atomic-write temp path, so every queue write throws before it lands. */
  const blockWrites = () => mkdirSync(`${file}.tmp.${process.pid}`)
  const unblockWrites = () => rmSync(`${file}.tmp.${process.pid}`, { recursive: true })
  const lines: string[] = []
  const gates: string[] = []
  const d: RedFixForwardDeps = {
    repo,
    base: 'main',
    push: false,
    lockFile,
    stateDir: state,
    queueFile: file,
    acquireLock: () => ({ release() {} }),
    runMergeBatch: async (branch): Promise<WaivedGate> => {
      gates.push(branch)
      return { kind: 'reported', row: { branch, status: 'GATE_FAILED', sha: '', note: 'gate' } }
    },
    clearProvenLock: async () => assert.fail('no rowless landing here'),
    abortSignal: new AbortController().signal,
    log: l => lines.push(l),
    now: () => '2026-12-24T00:00:00.000Z',
  }
  /** A gate whose settle throws QUEUE_LOCK_BUSY, with every later queue write blocked (the release throws too). */
  const strandingGate = async (branch: string): Promise<WaivedGate> => {
    const busy = Object.assign(new Error('merge-train queue lock busy for 15s'), {
      code: QUEUE_LOCK_BUSY,
    })
    const row = {
      branch,
      status: 'GATE_FAILED',
      sha: '',
      get note(): string {
        blockWrites()
        throw busy
      },
    }
    return { kind: 'reported', row }
  }
  /** A gate that landed the fix on main; its settle then throws, with later queue writes blocked or not. */
  const landingGate =
    (block: boolean) =>
    async (branch: string): Promise<WaivedGate> => {
      git('merge', '-q', '--ff-only', branch)
      let thrown = false
      const row = {
        branch,
        status: 'MERGED',
        sha,
        get note(): string {
          if (thrown) return ''
          thrown = true
          if (block) blockWrites()
          throw new Error('settle threw')
        },
      }
      return { kind: 'reported', row }
    }
  return {
    file,
    state,
    token,
    ticket,
    rehead,
    unblockWrites,
    lines,
    gates,
    d,
    strandingGate,
    landingGate,
  }
}

test('a fault whose release also throws ledgers the claim; the next attempt releases it and re-gates the fix', async t => {
  const f = fixture(t)
  const r = await attemptRedFixForward({ ...f.d, runMergeBatch: f.strandingGate })
  assert.equal(r.kind === 'attempted' && r.record.outcome, 'fault')
  assert.match(r.kind === 'attempted' ? r.record.detail : '', /^released=0 /)
  const stuck = f.ticket()
  assert.deepEqual([stuck.state, stuck.claimedBy], ['in_flight', process.pid], 'still owned')
  assert.deepEqual(readRedFixForwardRecord(f.state)?.stranded, {
    branch: 'agents/fix-a',
    sha: stuck.sha,
    claimedBy: process.pid,
    claimedAt: (stuck as { claimedAt?: string }).claimedAt,
  })
  assert.equal(criticalClaimable(f.file, 'emergency'), false, 'a live-pid claim no reclaim frees')

  // The queue is writable again: the next attempt releases the ledgered claim first, then gates the fix.
  f.unblockWrites()
  const again = await attemptRedFixForward(f.d)
  assert.ok(
    f.lines.some(
      l => l.startsWith('RED_FIX_FORWARD_STRANDED_RELEASED ') && l.includes('owned=true'),
    ),
  )
  assert.equal(again.kind === 'attempted' && again.record.outcome, 'failed')
  assert.deepEqual(f.gates, ['agents/fix-a'], 'the released fix was re-claimed and gated')
  assert.equal(readRedFixForwardRecord(f.state)?.stranded, null)
  assert.equal(
    readRedLock(join(f.state, 'main-red.lock'))?.token,
    f.token,
    'a failed fix keeps the lock',
  )
})

test('a release that throws again keeps the ledger; a ledgered claim re-claimed since is never released', async t => {
  const f = fixture(t)
  await attemptRedFixForward({ ...f.d, runMergeBatch: f.strandingGate })
  // Writes still blocked: the stranded release throws again, the ledger stays, nothing is claimed.
  const blocked = await attemptRedFixForward(f.d)
  assert.deepEqual(blocked, { kind: 'none', reason: 'stranded_release_failed' })
  assert.ok(readRedFixForwardRecord(f.state)?.stranded, 'still ledgered for the next attempt')
  f.unblockWrites()

  // Another claimant re-claimed the ticket since (a new claim time): the ledger is dropped, the claim untouched.
  const q = JSON.parse(readFileSync(f.file, 'utf8'))
  const e = q.entries.find((x: { branch: string }) => x.branch === 'agents/fix-a')
  e.claimedAt = '2026-12-24T01:00:00.000Z'
  writeFileSync(f.file, `${JSON.stringify(q, null, 2)}\n`)
  const r = await attemptRedFixForward(f.d)
  assert.ok(
    f.lines.some(
      l => l.startsWith('RED_FIX_FORWARD_STRANDED_RELEASED ') && l.includes('owned=false'),
    ),
  )
  assert.deepEqual(r, { kind: 'none', reason: 'no_emergency_ticket' })
  assert.deepEqual([f.ticket().state, f.gates], ['in_flight', []])
  assert.equal(readRedFixForwardRecord(f.state)?.stranded, null)
})

test('a re-claim landing while the stranded release waits for the queue flock is never re-queued', async t => {
  const f = fixture(t)
  await attemptRedFixForward({ ...f.d, runMergeBatch: f.strandingGate })
  f.unblockWrites()
  const stranded = readRedFixForwardRecord(f.state)!.stranded!
  // Another consumer holds the queue flock (inside dequeueReadyBatch): while it holds it, it re-claims the ticket
  // under a new claim, then releases. The stranded release reads the ledgered claim before that and waits on the lock.
  const held = join(f.state, 'held')
  const reclaimedAt = '2026-12-24T02:00:00.000Z'
  const done = join(f.state, 'done')
  const holderJs = `const fs = require('node:fs'); const [file, held, at, done] = process.argv.slice(1)
fs.writeFileSync(held, '')
Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 400)
const q = JSON.parse(fs.readFileSync(file, 'utf8'))
q.entries.find(e => e.branch === 'agents/fix-a').claimedAt = at
fs.writeFileSync(file, JSON.stringify(q, null, 2) + '\\n')
fs.writeFileSync(done, '')`
  // Backgrounded by sh (the holder outlives the spawnSync), so the test process never owns a live child handle.
  const bg = spawnSync(
    'sh',
    [
      '-c',
      '"$@" >/dev/null 2>&1 &',
      'sh',
      'flock',
      `${f.file}.lock`,
      process.execPath,
      '-e',
      holderJs,
    ].concat([f.file, held, reclaimedAt, done]),
    { stdio: 'ignore' },
  )
  assert.equal(bg.status, 0)
  while (!existsSync(held)) await delay(5)
  const r = await attemptRedFixForward(f.d)
  assert.ok(existsSync(done), 'the holder re-claimed before releasing the flock')
  assert.ok(
    f.lines.some(
      l => l.startsWith('RED_FIX_FORWARD_STRANDED_RELEASED ') && l.includes('owned=false'),
    ),
    'the claimant comparison ran under the flock, after the re-claim',
  )
  assert.notEqual(stranded.claimedAt, reclaimedAt)
  assert.deepEqual(r, { kind: 'none', reason: 'no_emergency_ticket' })
  const e = f.ticket() as { state: string; claimedAt?: string }
  assert.deepEqual(
    [e.state, e.claimedAt, f.gates],
    ['in_flight', reclaimedAt, []],
    'live claim kept',
  )
})

/** Strands the claim on the fix's first head, then re-enqueues the fix at a new head; returns that head. */
async function strandThenRehead(f: ReturnType<typeof fixture>): Promise<string> {
  await attemptRedFixForward({ ...f.d, runMergeBatch: f.strandingGate })
  f.unblockWrites()
  const sha = f.rehead()
  const e = f.ticket()
  assert.deepEqual([e.state, e.sha, e.supersededClaim?.claimedBy], ['queued', sha, process.pid])
  assert.equal(criticalClaimable(f.file, 'emergency'), false, 'held by the stranded claim')
  return sha
}

test('a fix re-enqueued at a new head over its stranded claim is claimed and gated by the next attempt', async t => {
  const f = fixture(t)
  const sha = await strandThenRehead(f)
  const r = await attemptRedFixForward(f.d)
  assert.equal(r.kind === 'attempted' && r.record.outcome, 'failed', JSON.stringify(r))
  assert.equal(r.kind === 'attempted' && r.record.sha, sha, 'the new head was gated')
  assert.deepEqual(f.gates, ['agents/fix-a'])
  assert.equal(f.ticket().supersededClaim, null)
  assert.equal(readRedFixForwardRecord(f.state)?.stranded, null)
})

test('a superseded claim other than the stranded one keeps holding the new head: its gate may still run', async t => {
  const f = fixture(t)
  await strandThenRehead(f)
  const q = JSON.parse(readFileSync(f.file, 'utf8'))
  const e = q.entries.find((x: { branch: string }) => x.branch === 'agents/fix-a')
  e.supersededClaim.claimedAt = '2026-12-24T01:00:00.000Z'
  writeFileSync(f.file, `${JSON.stringify(q, null, 2)}\n`)
  assert.deepEqual(await attemptRedFixForward(f.d), { kind: 'none', reason: 'no_emergency_ticket' })
  assert.deepEqual(f.ticket().supersededClaim, e.supersededClaim)
  assert.deepEqual(f.gates, [])
})

test('a settle that throws after the fix landed settles the ticket landed, never back in the queue', async t => {
  const f = fixture(t)
  const r = await attemptRedFixForward({ ...f.d, runMergeBatch: f.landingGate(false) })
  assert.equal(r.kind === 'attempted' && r.record.outcome, 'landed', JSON.stringify(r))
  const e = f.ticket() as { state: string; landedSha?: string | null; sha: string }
  assert.deepEqual([e.state, e.landedSha], ['landed', e.sha])
})

test('a landed fix whose claim is stranded settles landed on the next attempt, never gated again', async t => {
  const f = fixture(t)
  const r = await attemptRedFixForward({ ...f.d, runMergeBatch: f.landingGate(true) })
  assert.equal(r.kind === 'attempted' && r.record.outcome, 'fault')
  assert.equal(f.ticket().state, 'in_flight')
  f.unblockWrites()
  assert.deepEqual(await attemptRedFixForward(f.d), { kind: 'none', reason: 'no_emergency_ticket' })
  assert.deepEqual([f.ticket().state, f.gates], ['landed', []])
  assert.equal(readRedFixForwardRecord(f.state)?.stranded, null)
})
