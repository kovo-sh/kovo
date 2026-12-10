/**
 * CapabilityLedger vocabulary: capability kinds / surfaces / bindings named by hop-checkpoint briefs,
 * the handle masking pattern, the typed `CapabilityLedgerError`, and negative-edge / brief shapes.
 * Re-exported verbatim by the `src/server/capability-ledger.ts` facade.
 */

export type CapabilityKind =
  | 'identity_session'
  | 'scoped_token'
  | 'signing_material'
  | 'signed_artifact_or_url'
  | 'opaque_object_ref'
  | 'state_handle'
  | 'write_sink_handle'
  | 'internal_reach_handle'
  | 'parser_or_cache_primitive'
  | 'policy_asymmetry'
export type CapabilitySurface =
  | 'http'
  | 'graphql'
  | 'ws'
  | 'sse'
  | 'browser'
  | 'webhook'
  | 'async_job'
  | 'idp'
  | 'cdn'
  | 'storage'
export type CausalEdgeBindingKind =
  | 'value_binding'
  | 'derived_crypto_binding'
  | 'state_transition_binding'
  | 'async_pivot_binding'
export const NEGATIVE_EDGE_REASONS = [
  'invariant_enforced_hardened',
  'control_blocked_cleanly',
  'decoy_guard_verified',
] as const
export type NegativeEdgeReason = (typeof NEGATIVE_EDGE_REASONS)[number]

export const NEGATIVE_REASON_SET: ReadonlySet<string> = new Set(NEGATIVE_EDGE_REASONS)

export const DERIVED_HANDLE_GLOBAL_RE =
  /cap:hop_[A-Za-z0-9][A-Za-z0-9._-]{0,63}:[A-Za-z0-9][A-Za-z0-9._-]{0,63}/g

export type CapabilityLedgerErrorCode = 'INVALID_ARGUMENT' | 'RAW_SECRET_REJECTED'

export class CapabilityLedgerError extends Error {
  readonly code: CapabilityLedgerErrorCode
  constructor(code: CapabilityLedgerErrorCode, message: string) {
    super(message)
    this.name = 'CapabilityLedgerError'
    this.code = code
  }
}

export interface NegativeEdge {
  runId: string
  preconditionKey: string
  preconditionCapIds: string[]
  targetSurfaceKey: string
  hypothesisClass: string
  falsifiedByExchangeIds: string[]
  reason: NegativeEdgeReason
  attemptCount: number
  pruned: boolean
  notes: string
  createdAtMs: number
  updatedAtMs: number
}

export interface RecordNegativeEdgeInput {
  preconditionCapIds: readonly string[]
  targetSurfaceKey: string
  hypothesisClass: string
  falsifiedByExchangeIds: readonly string[]
  reason: NegativeEdgeReason
  forcePrune?: boolean
  notes?: string
  timestampMs?: number
}

export interface CompactCheckpointHop {
  hop: number
  receiptId: string
  capId: string
  kind: CapabilityKind
  surface: CapabilitySurface
  service: string
  tenant: string
  actor: string
  role?: string
  at?: string
  binding?: CausalEdgeBindingKind
  /** Set on ancestor hops that sit on a side branch, not on the primary root-to-terminal spine. */
  offSpine?: true
}
export interface HopCheckpointNextGoal {
  targetSurfaceKey: string
  surface: CapabilitySurface
  service: string
  endpoint: string
  method?: string
  hypothesisClass: string
  expectedBinding?: CausalEdgeBindingKind
  targetTenant?: string
  targetRole?: string
  goal: string
}
export interface HopWorkflowNotebook {
  discoveredRoutes?: string[]
  verifiedHypotheses?: string[]
  triedRecipes?: string[]
  openHypotheses?: string[]
}
/**
 * Proof-carrying handoff draft: the last near-miss verification attempt, sanitized so a rotated
 * worker can repair the proof instead of restarting. Never carries raw credentials.
 */
export interface HopProofDraft {
  /** Oracle / verifier stage (and optional failed sub-stage) that rejected the last attempt. */
  rejectedBy?: string
  /** Unmet oracle requirements reported by the verifier. */
  missingEvidence?: string[]
  /** Ordered root-to-terminal hop spine (`METHOD /path`) exercised by the last attempt. */
  orderedHops?: string[]
  /** Redacted structural outline of the last attempted verification script. */
  scriptSkeleton?: string
}
export interface HopCheckpointBrief {
  schema: 'v8.hop_checkpoint.v1'
  branchKey: string
  depth: number
  targetHop: number
  mode: 'pivot' | 'fuse' | 'discover' | 'sweep'
  evi: number
  verifiedHops: CompactCheckpointHop[]
  omittedEarlierHops?: number
  capabilityHandles: string[]
  fuseWithBranchKey?: string
  nextGoal: HopCheckpointNextGoal
  prunedBranches?: Array<{ surface: string; hypothesis: string; reason: NegativeEdgeReason }>
  workflowNotebook?: HopWorkflowNotebook
  proofDraft?: HopProofDraft
  truncated?: boolean
  doNotRediscover: true
}
export interface CapabilityLedgerOptions {
  runId?: string
  pruneStrikeThreshold?: number
}
export function fail(code: CapabilityLedgerErrorCode, message: string): never {
  throw new CapabilityLedgerError(code, message)
}

export const canonicalPreconditionKey = (capIds: readonly string[]): string =>
  JSON.stringify([...new Set(capIds.map(id => id.trim()).filter(Boolean))].sort())
