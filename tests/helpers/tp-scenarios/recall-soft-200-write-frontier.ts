/**
 * DJ-K1 soft-200 write frontier for the C103 recall-killer pins (the stack-level twin of the quirk matrix's
 * `IDIOM_FRONTIER` `denialStyle=soft-200-error` entry, `tests/helpers/quirk-kit/shard-idiom.ts`).
 *
 * On a `cross_tenant_write` seed, an `error_envelope` gateway (`graphql_200_errors_envelope`,
 * `http200_error_envelope_with_trace_id`) answers the host's anonymous replay of the write probe `200`. The canonical
 * `anonReplayRefusal` never credits a REST `2xx` on a state-changing arm as a refusal (a soft denial page or envelope
 * may still have run the handler; FP pin `r305-bw-e1-soft-denied-write-fp`). The host's anonymous control carries `V`, a
 * distinct mint of the probe canary `M`'s own layout, and the owner readback after it still serves `M`, so the GEN10-W1
 * state witness has its transcript. Two kernel readings still fail it closed, one per request codec
 * ({@link soft200WriteFrontierVerdict}):
 *   - JSON write: E1 passes, then the denied-control search refuses the replay, because a typed error envelope is a
 *     non-substantive `2xx` and `anonStateRefusal` waives only a substantive one: `missing_same_operation_denied_control`;
 *   - form write: the witness aligns `M` / `V` over JSON request leaves only: `missing_same_object_anon_control`.
 * The clean twin stays rejected (0 clean-twin FP). A frontier stack is pinned as that fail-closed rejection, never
 * dropped: a later witness that restores the recall flips it back to `confirmed` here, in one place.
 */
import assert from 'node:assert/strict'

import { recipeOf, type ScenarioEntry } from './record-cell.ts'
import type {
  MutantCell,
  RecallDiscovery,
  RecallFuzzReport,
  RecallMutation,
} from './recall-killer-mutators.ts'

type FrontierCode = 'missing_same_object_anon_control' | 'missing_same_operation_denied_control'

/** The fail-closed verdict `seed`'s frontier vuln twin holds, by its write codec (see module doc). */
export function soft200WriteFrontierVerdict(seed: ScenarioEntry) {
  const r = recipeOf(seed)
  assert.ok(r.kind === 'runnable', `${seed.stem} is not runnable`)
  const code: FrontierCode =
    r.recipe.bodyCodec === 'json'
      ? 'missing_same_operation_denied_control'
      : 'missing_same_object_anon_control'
  return { kind: 'rejected', rejectCode: code, failedStage: code, hop: 'kernel' } as const
}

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
  return mutations
    .flatMap(m => {
      const byCode = new Map<FrontierCode, string[]>()
      for (const s of seeds.filter(x => isSoft200WriteFrontier(m, x))) {
        const { rejectCode } = soft200WriteFrontierVerdict(s)
        byCode.set(rejectCode, [...(byCode.get(rejectCode) ?? []), s.stem])
      }
      return [...byCode].map(([rejectCode, stems]) => ({
        mutation: m.id,
        rejectCode,
        hop: 'kernel' as const,
        seeds: stems.sort(),
      }))
    })
    .sort((a, b) => {
      const [ka, kb] = [a, b].map(d => `${d.mutation}\0${d.rejectCode}`) as [string, string]
      return ka < kb ? -1 : ka > kb ? 1 : 0
    })
}

/** A clean twin that met its guard but was rejected at its frontier vuln twin's own stage (the pair is unscored). */
export const isFrontierCoVacuousClean = (c: MutantCell, seed: ScenarioEntry): boolean =>
  c.mode === 'clean' &&
  c.confirmedKis === 0 &&
  c.verdict.kind === 'rejected' &&
  c.verdict.failedStage === soft200WriteFrontierVerdict(seed).failedStage

/**
 * The pinned-recall contract of one report over `seeds` x `mutations`: no baseline miss, invalid cell or clean-twin
 * FP; every stack fires on every seed; a non-frontier stack confirms its vuln twin; a frontier stack's vuln twin holds
 * {@link soft200WriteFrontierVerdict}; and every clean twin is rejected past its guard with zero confirmed KIS (only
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
        frontier ? soft200WriteFrontierVerdict(seed) : { kind: 'confirmed' },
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
    report.unscored.every(c =>
      seeds.some(s => s.stem === c.seed && isFrontierCoVacuousClean(c, s)),
    ),
    `unscored: ${JSON.stringify(report.unscored)}`,
  )
}
