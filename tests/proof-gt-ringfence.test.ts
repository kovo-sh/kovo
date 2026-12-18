/**
 * Proof-GT ring-fence (`PROOF-GT-10X-RESET: d`, scripts/lib/proof-gt-ringfence.mts): lane classification, the drainer's
 * 30% background slot cap (work-conserving when no proof_gt work exists), the merge-train claim order
 * p0_fp > proof_gt > background through the real enqueue CLI, and the canonical `proof-gt-latest.json` guard: a partial
 * (< 12-app) micro-loop slice never becomes the Gate-0 ceiling (real value-stream-dbr process).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, utimesSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import { suiteStateEnv } from '../scripts/lib/kovo-state-dir.mts'
import { readGate0Ceiling } from '../scripts/lib/north-star-recall.mts'
import {
  fenceTicketLane,
  planRingFence,
  proofGtTicketQueued,
  ringFenceAdmitted,
  workLaneOfItem,
} from '../scripts/lib/proof-gt-ringfence.mts'
import { NO_DRUM } from '../scripts/lib/merge-train-drum.mts'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'

const ROOT = join(import.meta.dirname, '..')
const LIB = join(ROOT, 'scripts', 'lib', 'merge-train-queue.mjs')
const DBR = join(ROOT, 'scripts', 'value-stream-dbr.mts')
const q = await import(pathToFileURL(LIB).href)
const sha = (i: number) => i.toString(16).padStart(40, 'a')
const scratch = (t: TestContext, tag: string) => {
  const dir = mkdtempSync(join(tmpdir(), `kovo-ringfence-${tag}-`))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

test('lane classification: p0_fp, proof_gt (stream, recall track, drum), background', () => {
  const lane = (id: string, track = 'qa', priority = 'p1') =>
    workLaneOfItem({ id, track, priority })
  for (const id of ['fix-p0-abc', 'r305-k1', 'emergency-red', 'red-lock-fix', 'agents/fix-p0-x'])
    assert.equal(lane(id), 'p0_fp', id)
  for (const id of ['pgt-a3', 'pgt10x-feed', 'c10-boundary', 'recall-cliff', 'feat-proof-gt-x'])
    assert.equal(lane(id), 'proof_gt', id)
  assert.equal(lane('any-row', 'recall'), 'proof_gt', 'a recall backlog row is proof_gt')
  assert.equal(lane('any-row', 'recall', 'p0'), 'proof_gt', 'a P0 recall row stays proof_gt')
  assert.equal(lane('qa-row', 'qa', 'p0'), 'p0_fp', 'a p0 row / approved wave job is never capped')
  for (const id of ['bh-12', 'qa-p1-x', 'infra-merge', 'docs-sweep', 'onboarding-x'])
    assert.equal(lane(id), 'background', id)
  // A ticket feeding the proof_gt_ceiling drum is proof_gt whatever its name.
  const fed = fenceTicketLane(
    'agents/plain',
    { priority: 'high', drum: { kind: 'feeds', drumId: 'proof_gt_ceiling' } },
    false,
  )
  assert.deepEqual(fed, { priority: 'high', moved: null })
  // The drum auto-tagger's funnel match is the one Proof-GT name classifier (plus pgt10x / c10*).
  assert.equal(lane('agents/c105-seal'), 'proof_gt')
})

test('drainer cap: background <= 30% of coding slots while proof_gt is active; 100% fill when idle', () => {
  const lanes = Array.from({ length: 10 }, () => 'background' as const)
  const idle = planRingFence(lanes, ['bh-1', null])
  assert.equal(idle.active, false)
  const all = lanes.map((_, i) => i)
  assert.deepEqual(
    ringFenceAdmitted(all, { lanes, liveWip: 2, liveStreams: ['bh-1', null], active: idle.active }),
    all,
    'no proof_gt work: every admitted background slot fills (work-conserving)',
  )

  // A live proof_gt job activates the fence: 10 slots, 0 live → floor(0.3 x 10) = 3 background.
  const live = planRingFence(lanes, ['pgt-live'])
  assert.equal(live.active, true)
  assert.deepEqual(
    ringFenceAdmitted(all, { lanes, liveWip: 0, liveStreams: ['pgt-live'], active: true }),
    [0, 1, 2],
  )
  // Live background jobs count against the budget first: 4 live (2 bg) + 6 admitted = 10 → 3 bg, 2 already live.
  assert.deepEqual(
    ringFenceAdmitted(all.slice(0, 6), {
      lanes,
      liveWip: 4,
      liveStreams: ['pgt-live', 'qa-1', 'bh-2', null],
      active: true,
    }),
    [0],
  )

  // Dispatchable proof_gt candidates place first; p0_fp is never capped.
  const mixed = ['background', 'background', 'proof_gt', 'p0_fp', 'background'] as const
  const fence = planRingFence(mixed, [])
  assert.deepEqual(fence, { active: true, order: [2, 3, 0, 1, 4] })
  const ordered = fence.order.map(i => mixed[i]!)
  const kept = ringFenceAdmitted([0, 1, 2, 3, 4], {
    lanes: ordered,
    liveWip: 0,
    liveStreams: [],
    active: true,
  })
  assert.deepEqual(
    kept.map(i => ordered[i]),
    ['proof_gt', 'p0_fp', 'background'],
    'floor(0.3 x 5) = 1 background slot; the other two stay reserved',
  )
})

test('merge-train enqueue lane: proof_gt floors to high, background high caps while proof_gt is queued', () => {
  const pgt = fenceTicketLane('pgt-a3', { priority: 'normal', drum: NO_DRUM }, false)
  assert.deepEqual(pgt, { priority: 'high', moved: { from: 'normal', lane: 'proof_gt' } })
  const bgIdle = fenceTicketLane('qa-p1', { priority: 'high', drum: NO_DRUM }, false)
  assert.deepEqual(bgIdle, { priority: 'high', moved: null }, 'work-conserving')
  const bg = fenceTicketLane('qa-p1', { priority: 'high', drum: NO_DRUM }, true)
  assert.deepEqual(bg, { priority: 'normal', moved: { from: 'high', lane: 'background' } })
  // A feeder of another active drum (the DBR bottleneck, e.g. soundness_ci) is never capped.
  const soundness = { kind: 'feeds', drumId: 'soundness_ci' } as const
  assert.equal(
    fenceTicketLane('qa-p1', { priority: 'high', drum: soundness }, true).priority,
    'high',
  )
  // critical stays the admission's alone; p0_fp is never demoted.
  assert.equal(
    fenceTicketLane('bh-1', { priority: 'critical', drum: NO_DRUM }, true).priority,
    'critical',
  )
  assert.equal(
    fenceTicketLane('r305-k1', { priority: 'high', drum: NO_DRUM }, true).priority,
    'high',
  )
  assert.equal(
    proofGtTicketQueued([
      { branch: 'agents/pgt-x', state: 'landed' },
      { branch: 'agents/qa', state: 'queued' },
    ]),
    false,
  )
  assert.equal(proofGtTicketQueued([{ branch: 'agents/recall-x', state: 'in_flight' }]), true)
})

test('merge-train claim order p0_fp > proof_gt > background (real enqueue CLI)', t => {
  const dir = seedThisHostTrainRecord(scratch(t, 'train'))
  const env = { ...process.env, ...suiteStateEnv(dir), KOVO_PRIORITY_AGE_BOOST_SEC: '0' }
  const file = q.queuePath(env)
  const enqueue = (branch: string, i: number, extra: readonly string[]) => {
    const args = [LIB, 'enqueue', '--branch', branch, '--sha', sha(i), '--skip-check', ...extra]
    const r = spawnSync(process.execPath, args, { cwd: dir, env, encoding: 'utf8' })
    assert.equal(r.status, 0, r.stderr)
    return r.stderr
  }
  enqueue('agents/qa-old', 1, ['--priority', 'normal'])
  enqueue('agents/bh-hunt', 2, ['--priority', 'normal'])
  const floored = enqueue('agents/pgt-feature', 3, ['--priority', 'normal'])
  assert.match(
    floored,
    /PRIORITY_RINGFENCED branch=agents\/pgt-feature from=normal to=high lane=proof_gt/,
  )
  const capped = enqueue('agents/docs-high', 4, ['--priority', 'high'])
  assert.match(
    capped,
    /PRIORITY_RINGFENCED branch=agents\/docs-high from=high to=normal lane=background/,
  )
  enqueue('agents/fix-p0-zz', 5, ['--priority', 'critical', '--critical-reason', 'merge-infra'])
  const entries = q.readQueue(file).entries as { branch: string; priority: string }[]
  assert.deepEqual(Object.fromEntries(entries.map(e => [e.branch, e.priority])), {
    'agents/qa-old': 'normal',
    'agents/bh-hunt': 'normal',
    'agents/pgt-feature': 'high',
    'agents/docs-high': 'normal',
    'agents/fix-p0-zz': 'critical',
  })
  const claim = () =>
    (q.dequeueReadyBatch({ file, soloSlots: 8, env }) as { branch: string }[]).map(c => c.branch)
  // The P0 batch carries the oldest normal/high ticket as its one rider (NORMAL-LANE-STARVE: a), then its `high`
  // tickets (proof_gt), then fills the remaining spare slots with `normal` tickets (E2L-NORMAL-STARVE a): capped
  // background rides last, never ahead of proof_gt.
  assert.deepEqual(
    claim(),
    [
      'agents/fix-p0-zz',
      'agents/qa-old',
      'agents/pgt-feature',
      'agents/bh-hunt',
      'agents/docs-high',
    ],
    'p0_fp, its oldest-normal rider, then proof_gt, then background last',
  )
  assert.deepEqual(claim(), [])
})

const gate0 = (provable0fp: number, totalFindings: number, appCount: number) =>
  JSON.stringify({
    provable0fp,
    totalFindings,
    ceilingPct: (100 * provable0fp) / totalFindings,
    fpP0: 0,
    appCount,
  })

const SCORECARD = `# Proof-GT org-bench pilot scorecard

- **Run:** 2026-12-14T06:00:00Z on \`farm\` (verifier \`docker\`)

## Totals

| Bucket | Count |
| --- | ---: |
| \`FP_P0\` | 0 |
| Findings PROVABLE_0FP / total | 2/4 (50%) |
| Decoys rejected / total | 1/1 |

## Per app

| App | Boot | Findings | PROVABLE_0FP | BLOCKED | UNMODELED | VACUOUS | Decoys rejected | FP_P0 | Recall |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| alpha | - | 2 | 1 | 1 | 0 | 0 | 0/0 | 0 | 50% |
| beta | - | 2 | 1 | 0 | 1 | 0 | 1/1 | 0 | 50% |
`

test('a partial < 12-app slice over proof-gt-latest.json never becomes the canonical ceiling', t => {
  const home = scratch(t, 'gate0')
  const runs = join(home, 'runs')
  mkdirSync(join(runs, 'proof-gt-org-bench'), { recursive: true })
  const latest = join(runs, 'proof-gt-latest.json')
  // Only a partial slice: fail closed with the reason, never a 3-app ceiling.
  writeFileSync(latest, gate0(1, 22, 3))
  const only = readGate0Ceiling(runs)
  assert.equal(only.kind, 'invalid')
  assert.match(only.kind === 'invalid' ? only.reason : '', /partial 3-app slice \(< 12 apps\)/)
  const dbr = spawnSync(process.execPath, [DBR, '--json'], {
    env: { ...process.env, HOME: home },
    encoding: 'utf8',
  })
  assert.equal(dbr.status, 1)
  assert.match(dbr.stderr, /partial 3-app slice/)

  // An older full scorecard exists: the newer partial slice is skipped and the scorecard wins.
  const card = join(runs, 'proof-gt-org-bench', 'scorecard.md')
  writeFileSync(card, SCORECARD)
  const old = new Date(Date.now() - 3_600_000)
  utimesSync(card, old, old)
  const fallback = readGate0Ceiling(runs)
  assert.equal(fallback.kind, 'ok')
  assert.equal(fallback.kind === 'ok' && fallback.source, '`proof-gt-org-bench/scorecard.md`')

  // A full cohort (>= 12 apps) written canonically is the ceiling again.
  writeFileSync(latest, gate0(20, 100, 12))
  const full = readGate0Ceiling(runs)
  assert.equal(full.kind === 'ok' && full.appCount, 12)
})
