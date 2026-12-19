/**
 * Fail closed (pmr-5d92ea48d623): a supervisor process that started after a dead claim's `claimedAt` is no proof the
 * claim ended by a restart. Start times do not show that the dead claimant belonged to that supervisor (a one-shot
 * sweep claims as its own pid) or that it died after the supervisor went down (a consume child that crashed before
 * a later daemon restart). Only the claimant's own `claimStop` mark (scripts/lib/merge-train-claim-stop.mts) refunds
 * a dead claim uncharged; everything else stays a charged `crash` bounded by RETRY_BUDGET
 * (merge-train-batch-size.mts reclaimDeadClaims under merge-train-queue.mjs dequeueReadyBatch). Real queue file, real
 * dequeue, real fresh processes as the "restarted" supervisors. < 2s.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { spawnDisposable } from './helpers/disposable.ts'

const LIB = join(resolve(dirname(fileURLToPath(import.meta.url)), '..'), 'scripts', 'lib')
const q = await import(pathToFileURL(join(LIB, 'merge-train-queue.mjs')).href)
const standing = await import(pathToFileURL(join(LIB, 'merge-train-standing-consumer.mts')).href)

type Entry = Record<string, unknown>

function queueFile(t: TestContext, claimedBy: number, extra: Entry = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-restart-fail-closed-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const file = join(dir, 'merge-train-queue.json')
  const claimedAt = new Date(Date.now() - 60_000).toISOString()
  const entry = {
    branch: 'agents/p0-fix',
    sha: 'a'.repeat(40),
    stream: 'p0-fix',
    state: 'in_flight',
    attempts: 1,
    infraFaults: 1,
    enqueuedAt: '2026-12-16T00:00:00.000Z',
    updatedAt: claimedAt,
    claimedBy,
    claimedAt,
    status: null,
    ...extra,
  }
  const doc = { schema: q.QUEUE_SCHEMA, updatedAt: null, entries: [entry] }
  writeFileSync(file, `${JSON.stringify(doc)}\n`)
  return { file, ticket: () => (JSON.parse(readFileSync(file, 'utf8')).entries as Entry[])[0] }
}

function claim(file: string, env: NodeJS.ProcessEnv): string {
  const lines: string[] = []
  const write = process.stderr.write
  process.stderr.write = ((s: string) => (lines.push(String(s)), true)) as typeof write
  try {
    q.dequeueReadyBatch({ file, env, claimant: process.pid })
    return lines.join('')
  } finally {
    process.stderr.write = write
  }
}

/** A live process started now (after the claim), with `argv` as its trailing arguments. */
function freshProcess(t: TestContext, ...argv: string[]): number {
  const args = ['-e', 'setInterval(() => {}, 1000)', ...argv]
  return spawnDisposable(t, process.execPath, args, { stdio: 'ignore' }).child.pid as number
}

const deadPid = () => spawnSync(process.execPath, ['-e', '']).pid as number

test('unmarked dead claim + user manager and standing consumer started after claimedAt: charged crash', t => {
  const dead = deadPid()
  const f = queueFile(t, dead)
  const consumer = freshProcess(t, join(dirname(f.file), 'merge-queue-daemon.mjs'), '--daemon')
  standing.registerStandingConsumer(standing.standingConsumerPath(dirname(f.file)), consumer)
  const log = claim(f.file, { ...process.env, MANAGERPID: String(freshProcess(t)) })
  assert.ok(new RegExp(`RECLAIMED n=1 from_pid=${dead} cause=crash`).test(log), log)
  assert.ok(!/cause=restart|DEAD_CLAIM_RESTART_REQUEUED/.test(log), log)
  assert.equal(f.ticket().infraFaults, 2, 'a later supervisor start never erases a head crash')
})

test('twin: a claimant-written claimStop mark is still refunded uncharged', t => {
  const dead = deadPid()
  const f = queueFile(t, dead, { claimStop: 'SIGTERM' })
  const env = { ...process.env }
  delete env.MANAGERPID
  const log = claim(f.file, env)
  assert.ok(new RegExp(`RECLAIMED n=1 from_pid=${dead} cause=stop`).test(log), log)
  assert.equal(f.ticket().infraFaults, 1)
})
