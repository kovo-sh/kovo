/**
 * Merge-train consumer stall watchdog: a malformed post-merge review ledger line must not hide a real stall. Bad lines
 * are skipped and counted (LEDGER_BAD_LINES n=…); a stalled queue still exits 1. Exit 2 stays only for a ledger with
 * lines of which none could be read.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { CONSUMER_STALLED, LEDGER_BAD_LINES } from '../scripts/lib/merge-train-stall-watchdog.mts'

const ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const WATCHDOG = join(ROOT, 'scripts/lib/merge-train-stall-watchdog.mts')
const MIN = 60_000

const ticket = (branch: string, ageMin: number) => ({
  branch,
  sha: 'f'.repeat(40),
  state: 'queued',
  enqueuedAt: new Date(Date.now() - ageMin * MIN).toISOString(),
  claimedBy: null,
})

const goodRow = JSON.stringify({
  kind: 'review_started',
  reviewId: 'kernel-bad-line',
  base: 'a'.repeat(40),
  head: 'c'.repeat(40),
  landed: ['d'.repeat(40)],
  ts: new Date().toISOString(),
  backstopSec: 60,
  reviewer: null,
})

function stateDir(
  t: { after: (fn: () => void) => void },
  entries: object[],
  ledger: string,
): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-train-bad-line-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  writeFileSync(
    join(dir, 'merge-train-queue.json'),
    JSON.stringify({ schema: 'kovo.merge-train-queue/v1', entries }),
  )
  writeFileSync(join(dir, 'post-merge-reviews.jsonl'), ledger)
  return dir
}
const runCli = (dir: string, args: string[] = ['--json']) =>
  spawnSync(process.execPath, [WATCHDOG, ...args], {
    env: { ...process.env, KOVO_STATE_DIR: dir, KOVO_GATE_STATE_DIR: dir },
    encoding: 'utf8',
  })

test('CLI (real process): a stalled queue plus one garbage ledger line exits 1 and reports the bad-line count', t => {
  const dir = stateDir(t, [ticket('agents/a', 30)], `${goodRow}\n{garbage\n`)
  const r = runCli(dir)
  assert.equal(r.status, 1, r.stdout + r.stderr)
  const v = JSON.parse(r.stdout)
  assert.equal(v.code, CONSUMER_STALLED)
  assert.equal(v.ledgerBadLines, 1)
  assert.match(r.stderr, new RegExp(`${LEDGER_BAD_LINES} n=1\\b`))
  const txt = runCli(dir, [])
  assert.equal(txt.status, 1, txt.stdout + txt.stderr)
  assert.ok(txt.stdout.startsWith(CONSUMER_STALLED), txt.stdout)
  assert.match(txt.stderr, new RegExp(`${LEDGER_BAD_LINES} n=1\\b`))
})

test('CLI (real process): a stalled queue with an all-garbage ledger still exits 1', t => {
  const dir = stateDir(t, [ticket('agents/a', 30)], '{torn\n')
  assert.equal(runCli(dir).status, 1)
})

test('CLI (real process): healthy queue, some readable ledger lines + one bad line -> exit 0 with the count', t => {
  const dir = stateDir(t, [], `${goodRow}\n{garbage\n`)
  const r = runCli(dir)
  assert.equal(r.status, 0, r.stdout + r.stderr)
  assert.equal(JSON.parse(r.stdout).ledgerBadLines, 1)
  assert.match(r.stderr, new RegExp(`${LEDGER_BAD_LINES} n=1\\b`))
})

test('CLI (real process): healthy queue and no readable ledger line at all -> exit 2', t => {
  const dir = stateDir(t, [], '{torn\n')
  const r = runCli(dir)
  assert.equal(r.status, 2, r.stdout + r.stderr)
  assert.match(r.stderr, /1 malformed line/)
})
