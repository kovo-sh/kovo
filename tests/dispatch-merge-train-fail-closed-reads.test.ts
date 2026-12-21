/**
 * Five fail-open reads in dispatch and merge-train tooling, each now fail closed:
 *   1. worker-exec RESULT relay: an unreadable worker log is an infra fault, never "no result" (worker blame).
 *   2. `--append` boolean flags: `=false` turns the option off; any value but true/false is refused.
 *   3. stall watchdog (real process): a consumer-record / ledger read fault exits 3 with its own line, never 1.
 *   4. MAIN_RED classifier: an absent, unreadable or empty gate log is MAIN_RED_UNKNOWN, never branch blame.
 *   5. queue wait: an unreadable live-run descriptor is busy (pending + logged), never skipped.
 * Each fault case carries its clean twin.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  RESULT_LOG_UNREADABLE,
  readWorkerResult as readResult,
} from '../scripts/lib/worker-result-relay.mts'
import { parseAppendArgs } from '../scripts/lib/kovo-dispatch-dag-append-args.mts'
import {
  WATCHDOG_READ_FAULT,
  WATCHDOG_READ_FAULT_EXIT,
} from '../scripts/lib/merge-train-stall-watchdog.mts'
import { MAIN_RED_UNKNOWN, createMainRedClassifier } from '../scripts/lib/merge-batch-main-red.mts'
import { waitForQueuePreconditions } from '../scripts/lib/kovo-dispatch-lease-queue.mts'

const ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const WATCHDOG = join(ROOT, 'scripts/lib/merge-train-stall-watchdog.mts')

function scratch(t: { after: (fn: () => void) => void }, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

const readWorkerResult = (res: Parameters<typeof readResult>[0]) =>
  readResult(res, log => (log.startsWith('R:') ? log.slice(2).trim() : null))

test('1. RESULT relay: an unreadable worker log is an infra fault; a readable one relays its result', t => {
  const dir = scratch(t, 'kovo-result-relay-')
  assert.equal(RESULT_LOG_UNREADABLE, 'RESULT_LOG_UNREADABLE')
  const isDir = readWorkerResult({ logPath: dir })
  assert.equal(isDir.kind, 'infra_fault')
  assert.match(isDir.kind === 'infra_fault' ? isDir.detail : '', /^EISDIR /)
  assert.equal(readWorkerResult({ logPath: join(dir, 'gone.log') }).kind, 'infra_fault')
  const log = join(dir, 'w.log')
  writeFileSync(log, 'R: done\n')
  assert.deepEqual(readWorkerResult({ logPath: log }), { kind: 'text', text: 'done' })
  writeFileSync(log, 'no frames\n')
  assert.deepEqual(readWorkerResult({ logPath: log }), { kind: 'none' })
  assert.deepEqual(readWorkerResult({ text: 'codex', logPath: dir }), {
    kind: 'text',
    text: 'codex',
  })
  assert.deepEqual(readWorkerResult({ logPath: null }), { kind: 'none' })
})

class UsageError extends Error {}
const append = (...extra: string[]) =>
  parseAppendArgs(
    ['--append', 'latest', '--stream', 's', '--prompt-file', 'p.md', ...extra],
    UsageError,
  )

test('2. --append boolean flags: =false is off, =true / bare is on, any other value is refused', () => {
  assert.equal(append('--allow-raw-security-terms=false').allowRawSecurityTerms, false)
  assert.equal(append('--allow-raw-security-terms=true').allowRawSecurityTerms, true)
  assert.equal(append('--allow-raw-security-terms').allowRawSecurityTerms, true)
  assert.equal(append('--dry-run=false').dryRun, false)
  assert.equal(append('--no-auto-chain=false').autoChain, true)
  assert.equal(append('--no-auto-chain').autoChain, false)
  assert.equal(append('--sync-kernel-review=false').single.syncKernelReview, undefined)
  assert.throws(() => append('--allow-raw-security-terms=yes'), UsageError)
  assert.throws(() => append('--dry-run=0'), UsageError)
  assert.throws(() => append('--allow-proactive-cyber='), UsageError)
})

const runWatchdog = (dir: string) =>
  spawnSync(process.execPath, [WATCHDOG, '--json'], {
    env: { ...process.env, KOVO_STATE_DIR: dir, KOVO_GATE_STATE_DIR: dir },
    encoding: 'utf8',
  })

test('3. watchdog (real process): an EISDIR review ledger exits 3 with its own line, never the stall exit 1', t => {
  const dir = scratch(t, 'kovo-watchdog-read-fault-')
  const queue = { schema: 'kovo.merge-train-queue/v1', entries: [] }
  writeFileSync(join(dir, 'merge-train-queue.json'), JSON.stringify(queue))
  const clean = runWatchdog(dir)
  assert.equal(clean.status, 0, clean.stdout + clean.stderr)
  mkdirSync(join(dir, 'post-merge-reviews.jsonl'))
  const r = runWatchdog(dir)
  assert.equal(r.status, WATCHDOG_READ_FAULT_EXIT, r.stdout + r.stderr)
  assert.notEqual(WATCHDOG_READ_FAULT_EXIT, 1)
  assert.match(r.stderr, new RegExp(`^${WATCHDOG_READ_FAULT} code=EISDIR\\b`, 'm'))
  assert.equal(r.stdout, '')
})

test('4. MAIN_RED classifier: absent / unreadable / empty gate log -> MAIN_RED_UNKNOWN, never normal blame', async t => {
  const dir = scratch(t, 'kovo-main-red-log-')
  const lines: string[] = []
  const classifier = createMainRedClassifier({
    repo: dir,
    rerunOnBase: async () => {
      throw new Error('no base re-run without a failing test')
    },
    say: l => lines.push(l),
    isKernelTest: () => false,
    openFlakyTests: () => new Set(),
    rerunChecksOnBase: async () => {
      throw new Error('no base check without a failed phase')
    },
  })
  const empty = join(dir, 'empty.log')
  writeFileSync(empty, '  \n')
  for (const logPath of ['', join(dir, 'gone.log'), dir, empty]) {
    const v = await classifier.classify({ baseSha: 'a'.repeat(40), logPath })
    assert.equal(v.inconclusive, true, logPath)
    assert.equal(v.mainRed, false, logPath)
    assert.ok(v.note.startsWith(`${MAIN_RED_UNKNOWN}: gate log`), v.note)
  }
  assert.equal(lines.filter(l => l.includes(MAIN_RED_UNKNOWN)).length, 4, lines.join('\n'))
})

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

test('5. queue wait: an unreadable live-run descriptor is busy (fail closed) and logged', async t => {
  const dir = scratch(t, 'kovo-queue-unreadable-')
  const cleanLines: string[] = []
  const clean = await leaseWait(dir, cleanLines)
  assert.equal(clean.ok, true, cleanLines.join('\n'))
  // The torn descriptor's run id names a live writer (this process): busy, never pruned.
  const torn = `20261221T000000-${process.pid}-abcdef`
  mkdirSync(join(dir, torn))
  writeFileSync(join(dir, torn, 'meta.json'), '{torn')
  const lines: string[] = []
  const r = await leaseWait(dir, lines)
  assert.equal(r.ok, false, lines.join('\n'))
  assert.equal(!r.ok && r.reason, 'timeout')
  assert.ok((!r.ok ? r.pending : '').includes(`unreadable-run:${torn}`))
  assert.ok(lines.some(l => l.includes('QUEUE_SCAN_UNREADABLE_BUSY') && l.includes(`run_id=${torn}`)))
})
