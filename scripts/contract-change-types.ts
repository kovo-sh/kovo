/** Shared result/diff types for the Contract-Change Diff Lint (`scripts/check-contract-change.ts`). */
export type ContractChangeKind = 'tunable_constant_change' | 'gate_assert_literal_change'

export interface ContractChangeHit {
  kind: ContractChangeKind
  id: string
  file: string
  line: number
  symbol?: string
  before: string
  after: string
}

export interface ParsedDiffHunk {
  oldStart: number
  newStart: number
  removed: Array<{ lineNo: number; text: string }>
  added: Array<{ lineNo: number; text: string }>
  /** Git funcname section text after the closing `@@` (enclosing top-level declaration, if any). */
  section?: string
  /** Ordered hunk body (context, removed, added) so enclosing-scope state can be tracked. */
  body?: Array<{ op: ' ' | '-' | '+'; text: string; oldLineNo: number; newLineNo: number }>
}

export interface ParsedDiffFile {
  file: string
  hunks: ParsedDiffHunk[]
  deleted?: boolean
}

export interface ParityCorpusCovers {
  files: string[]
  classes: string[]
}

export interface ParityCorpusCaseMeta {
  id: string
  file: string
  side: 'tp' | 'fp' | 'retest' | null
  covers?: ParityCorpusCovers
}

export interface CommitParitySlice {
  sha: string
  diffText: string
  commitMessage: string
  baseRef?: string | null
  headRef?: string | null
  filePairs?: ReadonlyMap<string, { base: string | null; head: string | null }>
}

export interface MissingLooseningSide {
  file: string
  missing: Array<'tp' | 'fp'>
}

export interface CommitParityEvalResult {
  sha: string
  required: boolean
  ok: boolean
  warned: boolean
  kernelFilesTouched: string[]
  corpusFilesTouched: string[]
  parityCaseTrailers: string[]
  validParityCaseIds: string[]
  invalidParityCaseIds: string[]
  uncoveredKernelFiles: string[]
  loosening: boolean
  missingLooseningSides: MissingLooseningSide[]
  reviewedByTrailers: string[]
  overridden: boolean
  overrideTrailer: string | null
  cosmeticVerified?: boolean
  cosmeticReason?: string | null
  kernelMoveVerified?: boolean
  kernelMoveTicket?: string | null
  kernelMoveFailure?: string | null
  reason: string | null
}

export interface ParityGateEvalResult {
  required: boolean
  ok: boolean
  warned: boolean
  kernelFilesTouched: string[]
  corpusFilesTouched: string[]
  parityCaseTrailers: string[]
  validParityCaseIds: string[]
  invalidParityCaseIds: string[]
  uncoveredKernelFiles: string[]
  loosening: boolean
  missingLooseningSides: MissingLooseningSide[]
  reviewedByTrailers: string[]
  overridden: boolean
  overrideTrailer: string | null
  cosmeticVerified?: boolean
  cosmeticReason?: string | null
  kernelMoveVerified?: boolean
  kernelMoveTicket?: string | null
  commitResults?: CommitParityEvalResult[]
  reason: string | null
}

export interface ContractChangeEvalResult {
  ok: boolean
  mode: 'strict' | 'warn'
  sourceLabel: string
  hits: ContractChangeHit[]
  trailerPresent: boolean
  trailerValue: string | null
  trailers: string[]
  missingTrailerIds: string[]
  warned: boolean
  parity?: ParityGateEvalResult
}

export interface ContractChangeRepoResult {
  ok: boolean
  rootDir: string
  committed: ContractChangeEvalResult
  uncommitted: ContractChangeEvalResult | null
  durationMs: number
}

export interface CheckGitRepoOptions {
  rootDir?: string
  baseRef?: string | null
  strictUncommitted?: boolean
}
