/**
 * QA bug-hunt baa9a8ece item 2: an abandoned unreadable DAG-run dir (a pruner SIGKILLed mid-delete left it without
 * `meta.json`) never wedges queued `--wait-leases` / `--after-branch` dispatches, and the inbox pruner removes it; a
 * dir whose recorded writer is live stays busy (fail closed). Removal is rename-then-delete, so a half-deleted run dir
 * never sits in the scan set.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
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
import { test, type TestContext } from 'node:test'
import { currentOwner } from '../scripts/lib/boot-safe-lock.mts'
import { removeDagRunDir } from '../scripts/lib/dag-run-dir-reap.mts'
import { dagRunsDir, openDagRun } from '../scripts/lib/kovo-dispatch-dag-inbox.mts'
import { waitForQueuePreconditions } from '../scripts/lib/kovo-dispatch-lease-queue.mts'

function scratch(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-abandoned-run-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** A PID that named a real process which has exited. */
function deadPid(): number {
  const r = spawnSync(process.execPath, ['-e', 'console.log(process.pid)'], { encoding: 'utf8' })
  return Number(r.stdout.trim())
}

const runIdOf = (pid: number) => `20261221T000000-${pid}-abcdef`

/** A run dir as a pruner SIGKILLed mid `rmSync` leaves it: `meta.json` gone, `inbox/` / `claimed/` remain. */
function halfDeleted(root: string, pid: number): string {
  const runId = runIdOf(pid)
  mkdirSync(join(root, runId, 'inbox'), { recursive: true })
  mkdirSync(join(root, runId, 'claimed'))
  writeFileSync(join(root, runId, 'inbox', 'x.json'), '{}')
  return runId
}

function leaseWait(stateDir: string, lines: string[]) {
  return waitForQueuePreconditions({
    afterBranches: [],
    waitLeases: true,
    requestedFiles: ['src/a.ts'],
    exclusive: false,
    stateDir,
    repoDir: stateDir,
    pollMs: 1,
    maxWaitSec: 0,
    log: l => lines.push(l),
    registeredAt: new Date().toISOString(),
    missingGraceMs: 0,
    env: { KOVO_STATE_DIR: stateDir },
    claim: { kind: 'none' },
    landingRecords: async () => [],
    now: () => 0,
  })
}

test('queue: a half-deleted run dir with no live owner neither blocks nor survives the scan', async t => {
  const dir = scratch(t)
  const runId = halfDeleted(dir, deadPid())
  const lines: string[] = []
  const r = await leaseWait(dir, lines)
  assert.equal(r.ok, true, lines.join('\n'))
  assert.equal(existsSync(join(dir, runId)), false)
  const pruned = lines.filter(l => l.includes('DAG_RUN_PRUNED') && l.includes(`run_id=${runId}`))
  assert.equal(pruned.length, 1, lines.join('\n'))
  assert.match(pruned[0]!, /reason=abandoned-unreadable owner=run-id why="no meta\.json"/)
  assert.deepEqual(readdirSync(dir), [], 'no trash dir is left behind')
})

test('queue: a run dir whose run id names a live writer but has no meta.json yet still blocks', async t => {
  const dir = scratch(t)
  const runId = halfDeleted(dir, process.pid)
  const lines: string[] = []
  const r = await leaseWait(dir, lines)
  assert.equal(r.ok, false, lines.join('\n'))
  assert.equal(!r.ok && r.reason, 'timeout')
  assert.ok((!r.ok ? r.pending : '').includes(`unreadable-run:${runId}`))
  assert.ok(existsSync(join(dir, runId, 'inbox', 'x.json')))
})

test('queue: a malformed meta.json is judged by the boot-safe owner it records, ahead of the run id', async t => {
  const dir = scratch(t)
  const gone = deadPid()
  const live = runIdOf(gone) // run id names a dead PID, meta.json a live owner: busy
  const dead = `20261221T000001-${process.pid}-abcdef` // run id names a live PID, meta.json a dead owner: pruned
  mkdirSync(join(dir, live))
  mkdirSync(join(dir, dead))
  writeFileSync(
    join(dir, live, 'meta.json'),
    JSON.stringify({ version: 2, pid: process.pid, owner: currentOwner() }),
  )
  writeFileSync(
    join(dir, dead, 'meta.json'),
    JSON.stringify({ version: 2, pid: gone, owner: null }),
  )
  const lines: string[] = []
  const r = await leaseWait(dir, lines)
  assert.equal(r.ok, false, lines.join('\n'))
  assert.ok((!r.ok ? r.pending : '').includes(`unreadable-run:${live}`))
  assert.equal(existsSync(join(dir, live)), true)
  assert.equal(existsSync(join(dir, dead)), false)
  assert.ok(
    lines.some(l => l.includes(`run_id=${dead}`) && l.includes('owner=meta.json')),
    lines.join('\n'),
  )
})

test('queue: an unreadable entry not named like a run id stays busy and is never removed', async t => {
  const dir = scratch(t)
  mkdirSync(join(dir, 'run-torn'))
  writeFileSync(join(dir, 'other-file'), 'x')
  const lines: string[] = []
  const r = await leaseWait(dir, lines)
  assert.equal(r.ok, false, lines.join('\n'))
  assert.match(!r.ok ? r.pending : '', /unreadable-run:run-torn/)
  assert.deepEqual(readdirSync(dir).sort(), ['other-file', 'run-torn'])
})

test('removeDagRunDir: rename-then-delete; a concurrent loser reads false', t => {
  const dir = scratch(t)
  mkdirSync(join(dir, 'r', 'inbox'), { recursive: true })
  assert.equal(removeDagRunDir(dir, 'r'), true)
  assert.equal(removeDagRunDir(dir, 'r'), false)
  assert.deepEqual(readdirSync(dir), [])
})

test('prune at openDagRun: the half-deleted dir and a leftover trash dir go, a live-owner dir stays', t => {
  const state = scratch(t)
  const env = { KOVO_STATE_DIR: state }
  const root = dagRunsDir(env)
  mkdirSync(root, { recursive: true })
  const abandoned = halfDeleted(root, deadPid())
  const liveId = runIdOf(process.pid)
  mkdirSync(join(root, liveId, 'inbox'), { recursive: true })
  mkdirSync(join(root, '.trash-old-run-abc123', 'inbox'), { recursive: true })
  const lines: string[] = []
  const run = openDagRun({
    env,
    repo: state,
    baseRef: 'HEAD',
    waveTitle: '',
    appendWindowSec: 0,
    normalizeJob: () => {
      throw new Error('unused')
    },
    UsageError: Error,
    cliKernelLane: { allowKernel: undefined, kernelReview: undefined, syncKernelReview: undefined },
    say: l => void lines.push(l),
    signoffs: { admit: () => {} },
  })
  run.close()
  const left = readdirSync(root).sort()
  assert.deepEqual(left, [liveId, run.runId].sort(), lines.join('\n'))
  const pruned = lines.filter(
    l => l.includes('DAG_RUN_PRUNED') && l.includes(`run_id=${abandoned}`),
  )
  assert.equal(pruned.length, 1, lines.join('\n'))
  assert.match(pruned[0]!, /reason="no meta\.json" owner=run-id/)
  assert.ok(
    lines.some(l => l.includes('DAG_RUN_PRUNE_SKIP') && l.includes(`run_id=${liveId}`)),
    lines.join('\n'),
  )
})

test('prune at openDagRun: a live run mid-settle (closed, closedTs null) is never pruned; an expired close is', t => {
  const state = scratch(t)
  const env = { KOVO_STATE_DIR: state }
  const root = dagRunsDir(env)
  const lines: string[] = []
  let clock = Date.UTC(2026, 11, 22)
  const open = (appendWindowSec: number) =>
    openDagRun({
      env,
      repo: state,
      baseRef: 'HEAD',
      waveTitle: '',
      appendWindowSec,
      normalizeJob: () => {
        throw new Error('unused')
      },
      UsageError: Error,
      cliKernelLane: {
        allowKernel: undefined,
        kernelReview: undefined,
        syncKernelReview: undefined,
      },
      say: l => void lines.push(l),
      signoffs: { admit: () => {} },
      now: () => clock,
    })
  const settling = open(60)
  assert.equal(settling.settle(), false) // final drain: meta.closed=true, closedTs still null
  const meta = JSON.parse(readFileSync(join(root, settling.runId, 'meta.json'), 'utf8'))
  assert.equal(meta.closed, true)
  assert.equal(meta.closedTs, null)
  const sibling = open(0)
  assert.ok(existsSync(join(root, settling.runId)), lines.join('\n'))
  assert.ok(
    !lines.some(l => l.includes(`run_id=${settling.runId}`) && l.includes('DAG_RUN_PRUNED')),
  )
  // Once really closed, it ages from closedTs: kept inside the retention window, pruned after it.
  settling.close()
  sibling.close()
  clock += 60_000
  open(0).close()
  assert.ok(existsSync(join(root, settling.runId)), lines.join('\n'))
  clock += 24 * 60 * 60_000
  open(0).close()
  assert.ok(!existsSync(join(root, settling.runId)), lines.join('\n'))
  assert.ok(
    lines.some(l => l.includes(`DAG_RUN_PRUNED run_id=${settling.runId} reason=closed`)),
    lines.join('\n'),
  )
})
