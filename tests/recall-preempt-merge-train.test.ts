/**
 * P0-RECALL-PREEMPT: a — queue order only, never a gate skip. A ready ticket enqueued `critical` (`p0`) is claimed
 * ahead of every earlier p1/p2 ticket (the oldest p1/p2 rides as the batch's rider, NORMAL-LANE-STARVE: a; the
 * remaining spare slots fill with p1s, then p2s by their OWN priority, E2L-NORMAL-STARVE a), a lone
 * ticket's coalesce wait ends the moment a P0 becomes claimable, and p1/p2 tickets batch normally once no P0 waits.
 * The coord-backlog drainer leaves p1/p2/p3 rows open while they overlap an unlanded P0 stream's lease or (kernel
 * rows) while a critical kernel train ticket has not landed; non-overlapping work keeps flowing. Hermetic: temp queue / state.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { suiteStateEnv } from '../scripts/lib/kovo-state-dir.mts'
import { planWave } from '../scripts/lib/coord-backlog-drainer.mts'
import {
  activeP0Streams,
  p0YieldSkip,
  type ActiveP0,
} from '../scripts/lib/coord-backlog-drainer-p0-yield.mts'
import type { BacklogItem } from '../scripts/lib/coord-backlog.mts'
import { coalesceSingleTicket } from '../scripts/lib/merge-train-coalesce.mts'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'

const ROOT = join(import.meta.dirname, '..')
const LIB = join(ROOT, 'scripts', 'lib', 'merge-train-queue.mjs')
const q = await import(pathToFileURL(LIB).href)
type Ticket = { readonly branch: string; readonly state: string; readonly priority?: unknown }
const MIN = 60_000
/** Operator critical lane (merge-train-priority.mts admitTicketLane); inert for non-critical lanes. */
const MERGE_INFRA = ['--critical-reason', 'merge-infra', '--skip-check']
const sha = (i: number) => i.toString(16).padStart(40, 'a')

function stateDir(t: TestContext): { dir: string; env: NodeJS.ProcessEnv; file: string } {
  const dir = seedThisHostTrainRecord(mkdtempSync(join(tmpdir(), 'kovo-p0-preempt-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const env = { ...process.env, ...suiteStateEnv(dir), KOVO_PRIORITY_AGE_BOOST_SEC: '600' }
  return { dir, env, file: q.queuePath(env) }
}

const claim = (file: string, env: NodeJS.ProcessEnv): string[] =>
  (q.dequeueReadyBatch({ file, soloSlots: 8, env }) as { branch: string }[])
    .map(c => c.branch)
    .sort()

test('a later p0 ticket jumps every earlier p1/p2 ticket; the rider, p1s and p2s fill its spare slots (real CLI)', t => {
  const { dir, env, file } = stateDir(t)
  const enqueue = (branch: string, i: number, priority: string) => {
    const r = spawnSync(
      process.execPath,
      [LIB, 'enqueue', '--branch', branch, '--sha', sha(i), '--priority', priority, ...MERGE_INFRA],
      { cwd: dir, env, encoding: 'utf8' },
    )
    assert.equal(r.status, 0, r.stderr)
  }
  enqueue('agents/refactor-a', 1, 'p2')
  enqueue('agents/refactor-b', 2, 'p2')
  enqueue('agents/hygiene', 3, 'p1')
  enqueue('agents/recall-fix', 4, 'P0')
  // ACCELERATE-WAVE2: b: the p1 piggybacks on the p0 batch's spare slots; NORMAL-LANE-STARVE: a: the oldest p1/p2
  // (refactor-a) rides as the rider; E2L-NORMAL-STARVE a: the other p2 fills a remaining spare slot.
  assert.deepEqual(
    claim(file, env),
    ['agents/hygiene', 'agents/recall-fix', 'agents/refactor-a', 'agents/refactor-b'],
    'the p0 batch carries its rider, then fills spare slots with p1s and p2s',
  )
  assert.deepEqual(claim(file, env), [])
})

test('age-boosted p1/p2 tickets share the P0 lane; the oldest rides a true P0 batch, the rest fill its spare slots', t => {
  const { env, file } = stateDir(t)
  const at = (minute: number) => () => new Date(Date.UTC(2026, 11, 14) + minute * MIN).toISOString()
  // Boost = 10 min/lane: after 60 min both refactors have climbed to the P0 lane.
  q.enqueueBranch({ branch: 'agents/old-p2-a', sha: sha(1), priority: 'p2' }, { file, now: at(0) })
  q.enqueueBranch({ branch: 'agents/old-p2-b', sha: sha(2), priority: 'p2' }, { file, now: at(1) })
  q.enqueueBranch(
    { branch: 'agents/p0-a', sha: sha(3), priority: 'p0', criticalReason: 'merge-infra' },
    { file, now: at(59) },
  )
  q.enqueueBranch(
    { branch: 'agents/p0-b', sha: sha(4), priority: 'p0', criticalReason: 'merge-infra' },
    { file, now: at(60) },
  )
  assert.deepEqual(
    claim(file, env),
    ['agents/old-p2-a', 'agents/old-p2-b', 'agents/p0-a', 'agents/p0-b'],
    'several P0s still batch, with the oldest p2 as rider and the next p2 in a spare slot',
  )
  assert.deepEqual(claim(file, env), [])
})

test('a lone p2 coalesce wait ends the moment a p0 becomes claimable; no wait for non-p0 feeders', async t => {
  const { file } = stateDir(t)
  q.enqueueBranch({ branch: 'agents/p2', sha: sha(1), priority: 'p2' }, { file })
  let clock = 0
  let polls = 0
  const result = await coalesceSingleTicket({
    claimable: () => (q.readQueue(file).entries as Ticket[]).filter(e => e.state === 'queued'),
    targetBatchSize: () => 8,
    log: () => {},
    windowMs: 15_000,
    feeders: () => 3,
    pollMs: 1000,
    now: () => clock,
    sleep: async ms => {
      clock += ms
      if (++polls === 2)
        q.enqueueBranch(
          { branch: 'agents/p0', sha: sha(2), priority: 'p0', criticalReason: 'merge-infra' },
          { file },
        )
    },
  })
  assert.deepEqual(result, {
    waitedMs: 2000,
    queued: 2,
    feeders: 3,
    targetBatchSize: 8,
    reason: 'p0',
  })
  // Without a P0 the same lone p2 waits the whole window for the live feeders.
  const { file: other } = stateDir(t)
  q.enqueueBranch({ branch: 'agents/p2', sha: sha(1), priority: 'p2' }, { file: other })
  let c2 = 0
  const waited = await coalesceSingleTicket({
    claimable: () => q.readQueue(other).entries,
    targetBatchSize: () => 8,
    log: () => {},
    windowMs: 3000,
    feeders: () => 3,
    now: () => c2,
    sleep: async ms => void (c2 += ms),
  })
  assert.equal(waited.reason, 'window_elapsed')
})

const STAMP = '2026-12-14T00:00:00.000Z'
const row = (id: string, options: Partial<BacklogItem> = {}): BacklogItem => ({
  id,
  source: 'defensive-qa',
  track: 'qa',
  priority: 'p1',
  urgency: 'pull',
  summary: 'Check the fixture contracts.',
  files: [`notes/${id}.md`],
  status: 'open',
  createdAt: STAMP,
  updatedAt: STAMP,
  ...options,
})

test('activeP0Streams: live claimed p0 rows and live critical tickets; abandoned claims never hold work back', () => {
  const backlog = [
    row('p0-running', { priority: 'p0', status: 'claimed', files: ['notes/a.md'] }),
    row('p0-in-train', { priority: 'p0', status: 'claimed', allowKernel: true }),
    row('p0-abandoned', { priority: 'p0', status: 'claimed' }),
    row('p1-claimed', { status: 'claimed' }),
    row('p0-open', { priority: 'p0' }),
  ]
  const tickets = [
    { branch: 'agents/p0-in-train', stream: 'p0-in-train', state: 'queued', priority: 'critical' },
    { branch: 'agents/manual-p0', stream: 'manual-p0', state: 'in_flight', priority: 'critical' },
    { branch: 'agents/docs-p0', state: 'queued', priority: 'critical', nonKernel: true },
    { branch: 'agents/landed-p0', state: 'landed', priority: 'critical' },
    { branch: 'agents/normal', state: 'queued', priority: 'normal' },
  ]
  const active = activeP0Streams(backlog, tickets, new Set(['p0-running', 'p1-claimed']))
  assert.deepEqual(active, [
    { source: 'backlog', stream: 'p0-running', files: ['notes/a.md'] },
    { source: 'backlog', stream: 'p0-in-train', files: ['notes/p0-in-train.md'] },
    { source: 'train', stream: 'p0-in-train', kernel: true },
    { source: 'train', stream: 'manual-p0', kernel: true },
    { source: 'train', stream: 'docs-p0', kernel: false },
  ])
})

const idleFleet = {
  red: false,
  trainStall: { stalled: false, reasons: [] },
  liveWip: 0,
  busyJobs: [],
  starting: [],
  unleased: [],
  pool: { leases: [], lastPlacedAt: {}, gateDemand: null },
  sprintLock: { kind: 'inactive' as const },
  subsystemLocks: {
    lockDir: '/nonexistent/subsystem-locks',
    queuePath: '/nonexistent/q.json',
    owner: 'coord-backlog-drainer',
    pid: process.pid,
  },
}
const node = (name: string, local: boolean) => ({
  name,
  host: name,
  online: true,
  local,
  interactive: local,
  hasClaude: true,
  hasDocker: true,
  hasCodex: local,
  load1: 0.5,
  load5: 0.5,
  nproc: 64,
  memTotalKb: 256 * 1024 * 1024,
  memAvailKb: 240 * 1024 * 1024,
})
const config = {
  maxWip: Infinity,
  repoDir: ROOT,
  stateDir: join(tmpdir(), 'unused-p0-yield-plan'),
  probe: async () => [node('kovo-worker-1', false), node('local', true)],
  now: Date.parse(STAMP),
}
const KERNEL_FILE = 'src/server/kernel/oracles/family-1.ts'

test('drainer: p1/p2 rows overlapping a live p0 lease yield; disjoint work flows; p0 rows never yield', async () => {
  const p0Streams: ActiveP0[] = [
    { source: 'backlog', stream: 'p0-recall', files: ['notes/shared/**'] },
  ]
  const items = [
    row('overlap-p1', { files: ['notes/shared/a.md'] }),
    row('overlap-p2', { priority: 'p2', files: ['notes/shared/b.md'] }),
    row('disjoint-p2', { priority: 'p2', files: ['notes/other.md'] }),
    row('p0-sibling', { priority: 'p0', files: ['notes/shared/c.md'] }),
  ]
  const decision = await planWave(items, { ...idleFleet, p0Streams }, config)
  assert.equal(decision.status, 'planned', JSON.stringify(decision))
  if (decision.status !== 'planned') return
  assert.deepEqual(decision.wave.items.map(i => i.id).sort(), ['disjoint-p2', 'p0-sibling'])
  assert.deepEqual(
    decision.wave.skippedBriefLint.map(s => [s.id, s.reason]),
    [
      ['overlap-p1', 'p0_yield: lease overlaps active p0 stream p0-recall'],
      ['overlap-p2', 'p0_yield: lease overlaps active p0 stream p0-recall'],
    ],
  )
  const idle = await planWave(items, { ...idleFleet, p0Streams: [] }, config)
  assert.equal(idle.status, 'planned')
  if (idle.status === 'planned')
    assert.equal(idle.wave.items.length, 4, 'no live p0: every lease-disjoint row runs')
})

test('drainer: kernel hygiene yields until a critical kernel train ticket lands; non-kernel work keeps flowing', async () => {
  const kernelRow = row('kernel-hygiene', { track: 'kernel-refactor', files: [KERNEL_FILE] })
  const plainRow = row('plain-p2', { priority: 'p2' })
  const lanes = {
    meet: () => false,
    kernelLease: (files: readonly string[]) => files.some(f => f.startsWith('src/server/kernel/')),
  }
  const kernelP0s: ActiveP0[] = [{ source: 'train', stream: 'manual-p0', kernel: true }]
  for (const live of kernelP0s) {
    const why = `p0_yield: p0 kernel stream ${live.stream} has not landed`
    assert.equal(p0YieldSkip(kernelRow, [live], lanes)?.reason ?? null, why)
    assert.equal(
      p0YieldSkip({ ...plainRow, allowKernel: true }, [live], lanes)?.reason ?? null,
      why,
    )
    assert.equal(p0YieldSkip(plainRow, [live], lanes)?.reason ?? null, null)
    assert.equal(p0YieldSkip({ ...kernelRow, priority: 'p0' }, [live], lanes)?.reason ?? null, null)
  }
  const nonKernelP0: ActiveP0 = { source: 'train', stream: 'docs-p0', kernel: false }
  assert.equal(p0YieldSkip(kernelRow, [nonKernelP0], lanes)?.reason ?? null, null)

  const p0Streams: ActiveP0[] = [{ source: 'train', stream: 'manual-p0', kernel: true }]
  const decision = await planWave([kernelRow, plainRow], { ...idleFleet, p0Streams }, config)
  assert.equal(decision.status, 'planned', JSON.stringify(decision))
  if (decision.status !== 'planned') return
  assert.deepEqual(
    decision.wave.items.map(i => i.id),
    ['plain-p2'],
  )
  assert.deepEqual(decision.wave.skippedBriefLint, [
    {
      id: 'kernel-hygiene',
      file: '<generated kernel-hygiene.md>',
      reason: 'p0_yield: p0 kernel stream manual-p0 has not landed',
    },
  ])
  // Only kernel work waits: with the lone kernel row the drainer reports why nothing is eligible.
  assert.deepEqual(await planWave([kernelRow], { ...idleFleet, p0Streams }, config), {
    status: 'blocked',
    reason: 'no-eligible-items',
    skippedBriefLint: decision.wave.skippedBriefLint,
  })
})
