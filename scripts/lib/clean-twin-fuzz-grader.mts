/**
 * The pre-enqueue clean-twin gate's one fuzzer invocation (`pre-enqueue-clean-twin-fuzz.mts` runs it base-pinned):
 * which script, which flags, and which base-tree paths it reads. A dependency-free leaf, so the suite that runs this
 * exact lane for real (`tests/pre-enqueue-clean-twin-fuzz.test.ts`, 10k worlds) is selected by a change to it without
 * also loading the gate's merge-infra module graph.
 */
import type { BasePinnedGrader } from './base-pinned-grader.mts'

/** The fuzzer, always read from the base commit (base-pinned-grader.mts), never the merged tree's copy. */
const FUZZER_SCRIPT = 'scripts/kernel-clean-twin-fuzzer.mts'
/** The gate's seeded property worlds (`--worlds`): the pre-enqueue 10k-world lane. */
export const GATE_WORLDS = 10_000
/** Base-tree paths the `--fast` lane reads beyond the grader tree: its seed helpers and the parity corpus. */
const FUZZER_BASE_PATHS = ['tests/helpers', 'tests/parity/corpus'] as const

/**
 * `base`'s `--fast` fuzzer over a candidate's `src` with `worlds` seeded property worlds (the gate: GATE_WORLDS): the
 * fuzzer, its mutators, its seed helpers and the parity corpus all materialize from `base`. So do the BMC known-live
 * pins: a candidate that seals one leaves base's pin stale, hence `--allow-sealed-known-live` here and nowhere else (the
 * candidate's own BMC tests still require that it deleted the pin).
 */
export const cleanTwinFuzzGrader = (base: string, worlds: number): BasePinnedGrader => ({
  base,
  entry: FUZZER_SCRIPT,
  args: ['--fast', '--allow-sealed-known-live', '--worlds', String(worlds)],
  subject: ['src'],
  extraBasePaths: FUZZER_BASE_PATHS,
})
