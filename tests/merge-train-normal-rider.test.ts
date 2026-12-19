/**
 * NORMAL-LANE-STARVE: a — a P0 (critical) batch carries the oldest ready `normal` / `high` ticket as one rider
 * (merge-train-priority.mts selectPriorityBatch), so a steady critical stream never starves the normal lane. The
 * rider counts against `max`, rides after the criticals (their order and slots unchanged), is ejected first on a
 * red gate (merge-batch-piggyback.mts), and is named in the claim line and `status` (real queue CLI).
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  formatClaimLine,
  lastClaimStatusLine,
  selectPriorityBatch,
} from '../scripts/lib/merge-train-priority.mts'
import { leadsFirst, splitPiggybacked } from '../scripts/lib/merge-batch-piggyback.mts'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'

const QUEUE = resolve(
  dirname(fileURLToPath(import.meta.url)),
  '..',
  'scripts',
  'lib',
  'merge-train-queue.mjs',
)
// The untyped queue module (its .d.mts declares the public surface only).
const q = await import(pathToFileURL(QUEUE).href)
const MIN = 60_000
const NOW = Date.parse('2026-12-17T13:00:00Z')
const at = (minAgo: number) => new Date(NOW - minAgo * MIN).toISOString()
const NO_BOOST = { boostMs: 0, nowMs: NOW }
const sha = (i: number) => i.toString(16).padStart(40, 'a')

type T = { branch: string; sha: string; priority: string; enqueuedAt: string }
const ticket = (branch: string, i: number, priority: string, minAgo: number): T => ({
  branch,
  sha: sha(i),
  priority,
  enqueuedAt: at(minAgo),
})

function tempDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-normal-rider-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

test('a steady critical stream still lands the oldest normal ticket', () => {
  // Every claim a fresh critical arrives; normals and a high wait. Without the rider the P0 lane holds every claim.
  let queue: T[] = [
    ticket('n-old', 1, 'normal', 280),
    ticket('h1', 2, 'high', 200),
    ticket('n2', 3, 'normal', 120),
  ]
  const landed: string[][] = []
  for (let i = 0; i < 3; i++) {
    queue = [...queue, ticket(`c${i}`, 10 + i, 'critical', 30 - i)]
    const sel = selectPriorityBatch(queue, 'critical', 2, NO_BOOST, null)
    assert.equal(sel.lane, 'critical')
    landed.push(sel.picked.map(e => e.branch))
    queue = queue.filter(e => !sel.picked.includes(e))
  }
  assert.deepEqual(landed, [
    ['c0', 'n-old'],
    ['c1', 'h1'],
    ['c2', 'n2'],
  ])
})

test('critical order and slots are unchanged; the rider counts against max', () => {
  const ready = [
    ticket('n-old', 1, 'normal', 90),
    ticket('c1', 2, 'critical', 60),
    ticket('h1', 3, 'high', 50),
    ticket('c2', 4, 'critical', 40),
    ticket('h2', 5, 'high', 30),
    ticket('c3', 6, 'critical', 20),
    ticket('low', 7, 'low', 100),
  ]
  const sel = selectPriorityBatch(ready, null, 5, NO_BOOST, null)
  assert.deepEqual(
    sel.picked.map(e => e.branch),
    ['c1', 'c2', 'c3', 'n-old', 'h1'],
  )
  assert.equal(sel.kind === 'priority' ? sel.rider?.branch : null, 'n-old')
  assert.deepEqual(
    sel.piggybacked.map(e => e.branch),
    ['n-old', 'h1'],
  )
  const full = selectPriorityBatch(ready, null, 3, NO_BOOST, null)
  assert.deepEqual(
    full.picked.map(e => e.branch),
    ['c1', 'c2', 'c3'],
    'criticals filling max keep every slot',
  )
  assert.equal(full.kind === 'priority' ? full.rider : 'drum', null)
  const line = formatClaimLine(sel.picked, sel, 0)
  assert.match(line, / lane=critical n=5 \(\+1 high \+1 normal\) rider=n-old$/)
  // Sizing cut the rider (claimed = the criticals only): the line names no rider.
  assert.doesNotMatch(formatClaimLine(sel.picked.slice(0, 3), sel, 0), /rider=/)
  // No critical ready: no rider; the spare slots fill in claim-lane order (E2L-BACKLOG a).
  const calm = selectPriorityBatch(
    ready.filter(e => e.priority !== 'critical'),
    null,
    5,
    NO_BOOST,
    null,
  )
  assert.equal(calm.kind === 'priority' ? calm.rider : 'drum', null)
  assert.deepEqual(
    calm.piggybacked.map(e => e.branch),
    ['n-old', 'low'],
  )
})

test('a rider is ejected first on a red gate (the criticals re-gate alone)', () => {
  const sel = selectPriorityBatch(
    [ticket('n-old', 1, 'normal', 90), ticket('c1', 2, 'critical', 10)],
    null,
    4,
    NO_BOOST,
    null,
  )
  // merge-batch receives the claim's per-ticket lanes (normal tickets carry no priority: default normal).
  const priorities = { c1: 'critical' }
  const members = sel.picked.map(e => ({ name: e.branch }))
  assert.deepEqual(
    leadsFirst([...members].reverse(), { priorities, drumLeads: [] }).map(b => b.name),
    ['c1', 'n-old'],
  )
  const split = splitPiggybacked(members, { priorities, drumLeads: [] })
  assert.equal(split.kind, 'eject')
  if (split.kind !== 'eject') return
  assert.deepEqual(
    split.lead.map(b => b.name),
    ['c1'],
  )
  assert.deepEqual(
    split.piggybacked.map(b => b.name),
    ['n-old'],
  )
})

test('dequeueReadyBatch records the rider; the real queue CLI status shows it', t => {
  const dir = seedThisHostTrainRecord(tempDir(t))
  const file = join(dir, 'merge-train-queue.json')
  const env = { ...process.env, KOVO_STATE_DIR: dir, KOVO_GATE_STATE_DIR: dir }
  const entry = (branch: string, i: number, priority: string, minAgo: number) => ({
    ...ticket(branch, i, priority, minAgo),
    state: 'queued',
    attempts: 0,
    infraFaults: 0,
    nonKernel: true,
    updatedAt: at(minAgo),
  })
  writeFileSync(
    file,
    JSON.stringify({
      schema: q.readQueue(join(dir, 'absent.json')).schema,
      entries: [entry('agents/n-old', 1, 'normal', 200), entry('agents/c1', 2, 'critical', 5)],
    }),
  )
  const claimed = (q.dequeueReadyBatch({ file, soloSlots: 4, env }) as { branch: string }[]).map(
    e => e.branch,
  )
  assert.deepEqual(claimed, ['agents/c1', 'agents/n-old'])
  const doc = q.readQueue(file)
  assert.equal(lastClaimStatusLine(doc)?.includes('lane=critical rider=agents/n-old'), true)
  const status = spawnSync(process.execPath, [QUEUE, 'status'], { cwd: dir, env, encoding: 'utf8' })
  assert.equal(status.status, 0, status.stderr)
  assert.match(status.stderr, /^last_claim lane=critical rider=agents\/n-old at=/m)
})
