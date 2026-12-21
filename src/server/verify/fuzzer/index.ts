/**
 * Program-analysis & differential-input-exploration host primitives:
 *   - `exploreGrammar`: seeded grammar-driven slot exploration keyed by structural response fingerprints, with
 *     `ddmin`-compacted frontier witnesses (`scripts/kovo-explore-grammar.mts`).
 *   - `backwardSlice`: language-agnostic Tree-sitter backward def-use slicer (`scripts/kovo-slice.mts`).
 *   - `fuzzUnit`: air-gapped (`--network none --read-only`) stdio micro-harness fuzzing of one pure target function
 *     against a caller invariant, with `ddmin`-compacted counterexamples (`scripts/kovo-fuzz-unit.mts`).
 *   - `exploreSequences`: stateful setup → act → mutate → revoke → replay ordering & concurrency explorer with
 *     `ddmin`-compacted shortest-repro sequences (`scripts/kovo-explore-sequences.mts`).
 */
export {
  exploreGrammar,
  type CfgGrammar,
  type ExploreGrammarRequest,
  type ExploreGrammarResult,
  type FrontierWitness,
  type FuzzObservation,
  type FuzzPorts,
  type ResponseFingerprint,
  type ServerLogDelta,
} from './slot-grammar-fuzzer.ts'
export {
  backwardSlice,
  SLICE_SUPPORTED_EXTENSIONS,
  type BackwardSliceRequest,
  type BackwardSliceResult,
  type SliceCriterion,
} from './backward-slice.ts'
export {
  fuzzUnit,
  engineUnitChannel,
  type FuzzUnitRequest,
  type FuzzUnitResult,
  type UnitChannel,
  type UnitCounterexample,
  type UnitHarnessMount,
  type UnitHarnessPorts,
  type UnitHarnessTarget,
} from './unit-micro-harness.ts'
export {
  exploreSequences,
  type ExploreSequencesRequest,
  type ExploreSequencesResult,
  type SequenceAnomaly,
  type SequenceAnomalyReport,
  type SequenceStep,
  type SequenceWitness,
  type StepBinding,
} from './sequence-explorer.ts'
