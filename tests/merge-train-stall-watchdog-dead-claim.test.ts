/**
 * Merge-train consumer stall watchdog: an `in_flight` ticket whose claimer is dead is not work in flight. A train
 * stuck behind a dead claim with no live standing consumer alerts MERGE_TRAIN_CONSUMER_STALLED (consumer_dead, exit 1);
 * a ticket held by a live claimer stays healthy `in_flight`.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  CONSUMER_STALLED,
  consumerStallInput,
  evaluateConsumerStall,
} from '../scripts/lib/merge-train-stall-watchdog.mts'

const ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const WATCHDOG = join(ROOT, 'scripts/lib/merge-train-stall-watchdog.mts')
const MIN = 60_000

/** A pid that has exited: a finished child (reaped by spawnSync). */
function deadPid(): number {
  const r = spawnSync(process.execPath, ['-e', 'process.stdout.write(String(process.pid))'], {
    encoding: 'utf8',
  })
  const pid = Number(r.stdout)
  assert.ok(pid > 0, r.stderr)
  return pid
}

const ticket = (
  branch: string,
  state: string,
  ageMin: number,
  claimedBy: number | null = null,
) => ({
  branch,
  sha: 'f'.repeat(40),
  state,
  enqueuedAt: new Date(Date.now() - ageMin * MIN).toISOString(),
  claimedBy,
})

function stateDir(t: { after: (fn: () => void) => void }, entries: object[]): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-train-dead-claim-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  writeFileSync(
    join(dir, 'merge-train-queue.json'),
    JSON.stringify({ schema: 'kovo.merge-train-queue/v1', entries }),
  )
  return dir
}
const runCli = (dir: string) =>
  spawnSync(process.execPath, [WATCHDOG, '--json'], {
    env: { ...process.env, KOVO_STATE_DIR: dir },
    encoding: 'utf8',
  })

test('input: an in_flight ticket counts only while its claimer is alive', () => {
  const now = Date.now()
  const q = { entries: [ticket('agents/a', 'queued', 1), ticket('agents/b', 'in_flight', 1, 7)] }
  assert.equal(consumerStallInput(q, null, now, () => false).inFlight, 0)
  assert.equal(consumerStallInput(q, null, now, () => true).inFlight, 1)
})

test('verdict: no consumer + only dead claims -> consumer_dead; a live claim stays healthy in_flight', () => {
  const now = Date.now()
  const q = { entries: [ticket('agents/a', 'queued', 1), ticket('agents/b', 'in_flight', 1, 7)] }
  const dead = evaluateConsumerStall(consumerStallInput(q, null, now, () => false))
  assert.ok(
    dead.kind === 'stalled' && dead.code === CONSUMER_STALLED && dead.cause === 'consumer_dead',
  )
  const live = evaluateConsumerStall(consumerStallInput(q, null, now, () => true))
  assert.ok(live.kind === 'healthy' && live.reason === 'in_flight')
})

test('CLI (real process): ready tickets behind a dead claimer, no standing consumer -> exit 1 consumer_dead', t => {
  const dir = stateDir(t, [
    ticket('agents/a', 'queued', 2),
    ticket('agents/b', 'in_flight', 30, deadPid()),
  ])
  const r = runCli(dir)
  assert.equal(r.status, 1, r.stdout + r.stderr)
  const v = JSON.parse(r.stdout)
  assert.equal(v.code, CONSUMER_STALLED)
  assert.equal(v.cause, 'consumer_dead')
  assert.equal(v.queued, 1)
  assert.equal(v.inFlight, 0)
})

test('CLI (real process): a ticket claimed by a live process stays healthy in_flight -> exit 0', t => {
  const dir = stateDir(t, [
    ticket('agents/a', 'queued', 30),
    ticket('agents/b', 'in_flight', 1, process.pid),
  ])
  const r = runCli(dir)
  assert.equal(r.status, 0, r.stdout + r.stderr)
  assert.equal(JSON.parse(r.stdout).reason, 'in_flight')
})
