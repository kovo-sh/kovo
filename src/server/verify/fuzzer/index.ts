/**
 * Program-analysis & differential-input-exploration host primitives:
 *   - `exploreGrammar`: seeded grammar-driven slot exploration keyed by structural response fingerprints, with
 *     `ddmin`-compacted frontier witnesses (`scripts/kovo-explore-grammar.mts`).
 *   - `backwardSlice`: language-agnostic Tree-sitter backward def-use slicer (`scripts/kovo-slice.mts`).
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
