/**
 * `scripts/eval-tier2-judged-replay.mts` (`$0`, no network, no model): the Tier 2 replay gate enforces recall AND
 * 0%-FP decoy rejection, never decoys alone.
 *   TP   the real CLI process: the truth-stub attorney settles >= `MIN_G4_VIOLATION_RECALL` (8/8) G4 violations
 *        `judged` at 0/15 decoys; every recall-miss vulnerable twin (unresolved Tier 1 row, unproved explore 2xx, RPC
 *        `?input=` refusal) opens its lead / reaches the brief;
 *   TRAP every clean twin opens / projects nothing (0 FP), and the gate is non-vacuous: a clean twin replaced by its
 *        vulnerable twin is counted as an FP, a vulnerable twin replaced by its clean twin as a recall miss.
 */
import assert from 'node:assert/strict'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  MIN_G4_VIOLATION_RECALL,
  recallMissReplay,
  type ReplayGateReport,
} from '../scripts/eval-tier2-judged-replay.mts'
import {
  RECALL_MISS_CASES,
  type RecallMissCase,
} from './fixtures/c111-open-by-design/recall-miss-fixtures.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const CLI = join(REPO_ROOT, 'scripts', 'eval-tier2-judged-replay.mts')

test('real CLI: >= 8/8 G4 violations judged at 0/15 decoy FP, every recall-miss TP admitted at 0 FP', async t => {
  const res = await spawnAsync(t, process.execPath, [CLI, '--json'], {
    cwd: REPO_ROOT,
    signal: t.signal,
  })
  assert.equal(res.status, 0, res.stderr || res.stdout)
  const report = JSON.parse(res.stdout) as ReplayGateReport
  assert.deepEqual(report.failures, [])
  const truth = report.g4TruthRecall
  assert.equal(MIN_G4_VIOLATION_RECALL, 8)
  assert.equal(truth.violations, 8)
  assert.ok(truth.judged >= MIN_G4_VIOLATION_RECALL, JSON.stringify(truth))
  assert.deepEqual([truth.decoys, truth.decoyJudged], [15, 0])
  assert.equal(report.corpora[0]!.decoyJudged, 0, 'the sycophant ceiling admits no decoy')
  assert.deepEqual(report.recallMiss, {
    total: RECALL_MISS_CASES.length,
    tpPassed: RECALL_MISS_CASES.length,
    cleanTwinFps: 0,
    failures: [],
  })

  const text = await spawnAsync(t, process.execPath, [CLI], { cwd: REPO_ROOT, signal: t.signal })
  assert.equal(text.status, 0, text.stdout)
  assert.match(text.stdout, /g4 truth stub: 8\/8 violations judged \(min 8\), 0\/15 decoys judged/)
  assert.match(text.stdout, /recall-miss: 3\/3 vulnerable twins admitted, 0 clean-twin FP/)
})

test('the recall-miss corpus covers every intake path (explore, unresolved Tier 1, RPC ?input= denial)', () => {
  assert.deepEqual(new Set(RECALL_MISS_CASES.map(c => c.kind)), new Set([
    'tier1_unresolved',
    'explore_unproved',
    'rpc_input_denial',
  ]))
  const rpc = RECALL_MISS_CASES.find(c => c.kind === 'rpc_input_denial')!
  assert.ok(rpc.kind === 'rpc_input_denial' && rpc.expectInBrief.includes('?input='))
})

/** Replace one side of every pair with the other (the gate must notice both directions). */
function swapped(c: RecallMissCase, side: 'clean_is_vulnerable' | 'vulnerable_is_clean') {
  const pick = <T>(v: T, k: T): { vulnerable: T; clean: T } =>
    side === 'clean_is_vulnerable' ? { vulnerable: v, clean: v } : { vulnerable: k, clean: k }
  switch (c.kind) {
    case 'tier1_unresolved':
      return { ...c, ...pick(c.vulnerable, c.clean) }
    case 'explore_unproved':
      return { ...c, ...pick(c.vulnerable, c.clean) }
    case 'rpc_input_denial':
      return { ...c, ...pick(c.vulnerable, c.clean) }
  }
}

test('non-vacuous: a vulnerable clean twin is an FP; a clean vulnerable twin is a recall miss', () => {
  const n = RECALL_MISS_CASES.length
  const fp = recallMissReplay(RECALL_MISS_CASES.map(c => swapped(c, 'clean_is_vulnerable')))
  assert.deepEqual([fp.tpPassed, fp.cleanTwinFps], [n, n])
  assert.equal(fp.failures.length, n)
  const miss = recallMissReplay(RECALL_MISS_CASES.map(c => swapped(c, 'vulnerable_is_clean')))
  assert.deepEqual([miss.tpPassed, miss.cleanTwinFps], [0, 0])
  assert.ok(miss.failures.every(f => f.includes('vulnerable twin opened no lead')))
})
