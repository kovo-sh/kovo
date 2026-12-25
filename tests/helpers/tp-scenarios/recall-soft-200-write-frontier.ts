/**
 * DJ-K1 soft-200 write frontier for the C103 recall-killer pins (the stack-level twin of the quirk matrix's
 * `IDIOM_FRONTIER` `denialStyle=soft-200-error` entry, `tests/helpers/quirk-kit/shard-idiom.ts`).
 *
 * On a `cross_tenant_write` seed, an `error_envelope` gateway (`graphql_200_errors_envelope`,
 * `http200_error_envelope_with_trace_id`) answers the host's anonymous replay of the write probe `200`. The canonical
 * `anonReplayRefusal` never credits a REST `2xx` on a state-changing arm as a refusal (a soft denial page or envelope
 * may still have run the handler; FP pin `r305-bw-e1-soft-denied-write-fp`), and the host's anonymous control keeps the
 * probe's mutation canary byte-equal, so the GEN10-W1 state witness (a distinct anon canary the owner readback never
 * serves) has nothing to read. The vuln twin therefore fails closed with exactly `missing_same_object_anon_control` at
 * the kernel hop, and the clean twin stays rejected (0 clean-twin FP). A frontier stack is pinned as that fail-closed
 * rejection, never dropped: a later witness that restores the recall flips it back to `confirmed` here, in one place.
 */
import assert from 'node:assert/strict'

import { recipeOf, type ScenarioEntry } from './record-cell.ts'
import type {
  MutantCell,
  RecallDiscovery,
  RecallFuzzReport,
  RecallMutation,
} from './recall-killer-mutators.ts'

/** The fail-closed verdict every frontier vuln twin holds. */
export const SOFT_200_WRITE_FRONTIER_VERDICT = Object.freeze({
  kind: 'rejected',
  rejectCode: 'missing_same_object_anon_control',
  failedStage: 'missing_same_object_anon_control',
  hop: 'kernel',
} as const)

/** Whether `m` on `seed` sits on the DJ-K1 soft-200 write frontier (see module doc). */
export function isSoft200WriteFrontier(m: RecallMutation, seed: ScenarioEntry): boolean {
  const r = recipeOf(seed)
  return (
    r.kind === 'runnable' &&
    r.recipe.oracle === 'cross_tenant_write' &&
    m.mutators.some(x => x.layer === 'error_envelope')
  )
}

/** The exact `report.discoveries` the frontier stacks among `mutations` produce over `seeds` (sorted like `summarize`). */
export function soft200WriteFrontierDiscoveries(
  seeds: readonly ScenarioEntry[],
  mutations: readonly RecallMutation[],
): RecallDiscovery[] {
  const { rejectCode, hop } = SOFT_200_WRITE_FRONTIER_VERDICT
  return mutations
    .map(m => ({
      mutation: m.id,
      rejectCode,
      hop,
      seeds: seeds
        .filter(s => isSoft200WriteFrontier(m, s))
        .map(s => s.stem)
        .sort(),
    }))
    .filter(d => d.seeds.length > 0)
    .sort((a, b) => (a.mutation < b.mutation ? -1 : a.mutation > b.mutation ? 1 : 0))
}

/** A clean twin that met its guard but was rejected at its frontier vuln twin's own stage (the pair is unscored). */
export const isFrontierCoVacuousClean = (c: MutantCell): boolean =>
  c.mode === 'clean' &&
  c.confirmedKis === 0 &&
  c.verdict.kind === 'rejected' &&
  c.verdict.failedStage === SOFT_200_WRITE_FRONTIER_VERDICT.failedStage

/**
 * The pinned-recall contract of one report over `seeds` x `mutations`: no baseline miss, invalid cell or clean-twin
 * FP; every stack fires on every seed; a non-frontier stack confirms its vuln twin; a frontier stack's vuln twin holds
 * {@link SOFT_200_WRITE_FRONTIER_VERDICT}; and every clean twin is rejected past its guard with zero confirmed KIS (only
 * a frontier pair may be unscored, both twins rejected at the same stage).
 */
export function assertPinnedRecall(
  report: RecallFuzzReport,
  seeds: readonly ScenarioEntry[],
  mutations: readonly RecallMutation[],
): void {
  assert.deepEqual(report.baselineMisses, [])
  assert.deepEqual(report.invalid, [])
  assert.deepEqual(report.cleanTwinFps, [])
  assert.deepEqual(report.discoveries, soft200WriteFrontierDiscoveries(seeds, mutations))
  for (const seed of seeds) {
    for (const m of mutations) {
      const frontier = isSoft200WriteFrontier(m, seed)
      const cell = (mode: MutantCell['mode']) =>
        report.cells.find(c => c.seed === seed.stem && c.mutation === m.id && c.mode === mode)
      const vuln = cell('vuln'),
        clean = cell('clean')
      assert.ok(vuln !== undefined && clean !== undefined, `${m.id} did not apply to ${seed.stem}`)
      assert.ok(vuln.fired > 0, `${m.id} never fired on ${seed.stem}`)
      assert.deepEqual(
        vuln.verdict,
        frontier ? SOFT_200_WRITE_FRONTIER_VERDICT : { kind: 'confirmed' },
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
  assert.ok(
    report.unscored.every(isFrontierCoVacuousClean),
    `unscored: ${JSON.stringify(report.unscored)}`,
  )
}
