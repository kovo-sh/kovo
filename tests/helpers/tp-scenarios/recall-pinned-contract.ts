/** The pinned-recall contract the C103 recall lanes share: a mutation stack never costs a seed its settled verdict. */
import assert from 'node:assert/strict'

import type {
  MutantCell,
  MutantVerdict,
  RecallFuzzReport,
  RecallMutation,
} from './recall-killer-mutators.ts'
import { type ScenarioEntry, settledVulnOf } from './record-cell.ts'

/** The verdict `seed`'s vuln twin keeps under every recall-preserving stack: its confirmation or its Tier 2 lead. */
function settledCellVerdict(seed: ScenarioEntry): MutantVerdict {
  const settled = settledVulnOf(seed.scenario)
  assert.ok(settled !== null, `${seed.stem} settles no verdict`)
  return { kind: settled === 'confirmed' ? 'confirmed' : 'open_policy' }
}

/**
 * One report over `seeds` x `mutations`: no baseline miss, invalid cell, clean-twin FP, discovery or unscored pair;
 * every stack fires on every seed and keeps its vuln twin's settled verdict; and every clean twin is rejected past its
 * guard, on a fact its vuln twin does not share, with zero confirmed KIS.
 */
export function assertPinnedRecall(
  report: RecallFuzzReport,
  seeds: readonly ScenarioEntry[],
  mutations: readonly RecallMutation[],
): void {
  assert.deepEqual(report.baselineMisses, [])
  assert.deepEqual(report.invalid, [])
  assert.deepEqual(report.cleanTwinFps, [])
  assert.deepEqual(report.discoveries, [])
  assert.deepEqual(report.unscored, [])
  for (const seed of seeds) {
    for (const m of mutations) {
      const cell = (mode: MutantCell['mode']) =>
        report.cells.find(c => c.seed === seed.stem && c.mutation === m.id && c.mode === mode)
      const vuln = cell('vuln'),
        clean = cell('clean')
      assert.ok(vuln !== undefined && clean !== undefined, `${m.id} did not apply to ${seed.stem}`)
      assert.ok(vuln.fired > 0, `${m.id} never fired on ${seed.stem}`)
      assert.deepEqual(
        vuln.verdict,
        settledCellVerdict(seed),
        `${seed.stem} ${m.id} vuln: ${JSON.stringify(vuln.verdict)}`,
      )
      assert.equal(
        clean.verdict.kind,
        'rejected',
        `${seed.stem} ${m.id} clean: ${JSON.stringify(clean.verdict)}`,
      )
      assert.equal(clean.confirmedKis, 0)
    }
  }
}
