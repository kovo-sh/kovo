/**
 * Patch workflow types, the LLM author output schema, and the facade host port.
 *
 * Split from `patch-workflow.ts` (Council 15); public types are re-exported unchanged by the facade.
 */
import type { RegistryPolicy, RepoExecResult } from './repo-exec.ts'
import { z } from 'zod'
import type { Finding } from '../../domain.ts'
import type { DeclarativeReplaySpec } from '../../replay-spec.ts'
import type { ScopedBrowser } from '../boundary/browser/scoped-browser.ts'
import type {
  BrokerExchangeResult,
  BrokerHttpRequest,
  Grant,
  RequestBroker,
} from '../boundary/transport/broker.ts'
import type { CanaryBroker } from '../boundary/transport/canary-broker.ts'
import type {
  CausalEdgeBinding,
  CausalEdgeKind,
  CompositeProofReceipt,
  CompositeReceiptVerification,
  CompositeVerifyOptions,
  HopReceipt,
  HopSurface,
  HostAsyncPollRecord,
  HostBrowserTrace,
  HostOobEvent,
  HostSignedTranscript,
  HostTranscriptEntry,
  compositeProofReceiptSchema as kernelCompositeProofReceiptSchema,
  sha256Hex as kernelSha256Hex,
  signHostRecord as kernelSignHostRecord,
  verifyCompositeReceipt as kernelVerifyCompositeReceipt,
  verifyHostRecordSignature as kernelVerifyHostRecordSignature,
} from '../composite-receipt.ts'
import type {
  HostFactLog,
  hasVaultScrubbedToken as kernelHasVaultScrubbedToken,
} from '../host-fact-log.ts'
import type { LabRunner } from '../lab-runner.ts'
import type { ImpactStep } from '../proof-receipt.ts'
import type { NamedSecret } from '../redact.ts'
import type { assessRetestHealth as kernelAssessRetestHealth } from '../retest-health.ts'
import type { ResolvedModelProfile } from '../runtime/llm/model-settings.ts'
import type { UsageCallback } from '../runtime/llm/provider.ts'
import type { WorkerBackend } from '../runtime/sandbox/worker-backend.ts'
import type { Store } from '../store.ts'

declare const repoRelPathBrand: unique symbol
/**
 * A repository-relative POSIX path in final form: the exact key the diff parser, the patched-copy writer, and every
 * gate compare. Values come only from `admitRawRepoRelPath` (author / finding input) or `hostParsedRepoRelPath`
 * (already-parsed `normalizedPath` / `filesModified`); nothing ever re-strips a prefix from one.
 */
export type RepoRelPath = string & { readonly [repoRelPathBrand]: 'RepoRelPath' }

/** Outcome of admitting an untrusted path; a refusal names the exact rule so the author can resend the path. */
export type RawRepoRelPathAdmission =
  | { kind: 'admitted'; path: RepoRelPath }
  | { kind: 'refused'; raw: string; reason: string }

const DIFF_SIDE_PREFIX_RE = /^[ab]\//

/** Structural defect of a candidate repo-relative path, or `null` when it is canonical. */
function repoRelPathDefect(path: string): string | null {
  if (path === '') return 'empty path'
  if (/[\x00-\x1f\x7f]/.test(path)) return 'control character in path'
  if (path.includes('\\')) return 'backslash separator (use `/`)'
  if (path.startsWith('/')) return 'absolute path (cite it relative to the repository root)'
  if (path.split('/').some(seg => seg === '' || seg === '.' || seg === '..'))
    return 'empty, `.` or `..` path segment'
  return null
}

/**
 * Admit an author- or finding-supplied path verbatim. A diff-side `a/` / `b/` prefix is refused, never stripped,
 * and the disk is never probed for a candidate spelling: the cited string is the path every gate compares.
 */
export function admitRawRepoRelPath(raw: string): RawRepoRelPathAdmission {
  const defect = DIFF_SIDE_PREFIX_RE.test(raw)
    ? 'diff-side `a/` or `b/` prefix (cite the repository-relative path without it)'
    : repoRelPathDefect(raw)
  return defect === null
    ? { kind: 'admitted', path: raw as RepoRelPath }
    : { kind: 'refused', raw, reason: `Refused repository path "${raw}": ${defect}.` }
}

/**
 * Brand a path the host already parsed (`parseUnifiedDiff` `normalizedPath`, `applyUnifiedDiffToDirectory`
 * `filesModified`) verbatim: its one diff prefix is already gone, so a top-level `a/` directory stays itself.
 * A structurally invalid value is a host wiring bug and throws (fail closed).
 */
export function hostParsedRepoRelPath(path: string): RepoRelPath {
  const defect = repoRelPathDefect(path)
  if (defect !== null)
    throw new Error(`Host-parsed repository path "${path}" is invalid: ${defect}.`)
  return path as RepoRelPath
}

/** `export_blocked`: the verified diff carries exact credential material, so it can never ship byte-identical. */
export type PatchStatus = 'draft' | 'approved' | 'rejected' | 'withheld' | 'export_blocked'
export type CallerCompatibility = 'attacker_only' | 'needs_operator_step' | 'breaks_callers'
export type DynamicRetestVerdict = 'fixed' | 'reproduced' | 'skipped'

export interface PatchCodeLocation {
  repo: string
  file: string
  startLine: number
  endLine: number
  snippet?: string
  label?: string
}
export interface CoverageInventoryEntry {
  file: string
  line?: number
  symbol: string
  role: 'primary_sink' | 'sibling_route' | 'sibling_writer' | 'middleware' | 'helper'
  coveredByPatch: boolean
  notes: string
}
/**
 * Host offline syntax / static-AST verdict for an authored patch. A discriminated union so "never ran" can never read
 * as a pass: only `passed` clears Gate 1 (`not_applicable` = nothing checkable, e.g. a pure deletion diff).
 */
export type PatchSyntaxCheckResult =
  | { kind: 'passed'; command: string; output?: string }
  | { kind: 'failed'; command: string; output: string }
  | { kind: 'toolchain_unavailable'; reason: string; output?: string }
  | { kind: 'not_applicable'; reason: string }
export interface PatchApplicabilityResult {
  applicable: boolean
  filesModified: string[]
  syntaxCheck: PatchSyntaxCheckResult
  hasSubstantiveDiffChange: boolean
  citedFileModified: boolean
  fixAppliedToCitedFile: boolean
  error?: string
  /** `kovo.repoExec` run of the author's `testCommand` against the patched scratch copy (absent when none given). */
  repoExec?: RepoExecResult
}
export interface PatchAuthorOutput {
  repo: string
  coverageInventory: CoverageInventoryEntry[]
  fixBefore: string
  fixAfter: string
  diff: string
  codeLocations: PatchCodeLocation[]
  rationale: string
  /** Author-synthesized repo test command run via `kovo.repoExec` on the patched copy (optional). */
  testCommand?: string
  syntaxCheck: PatchSyntaxCheckResult
  applicability?: PatchApplicabilityResult
}
export interface PatchGateResult {
  gate: 1 | 2 | 3 | 4 | 5 | 6
  name:
    | 'applicability'
    | 'security_closure'
    | 'sibling_coverage'
    | 'caller_compatibility'
    | 'repo_conventions'
    | 'dynamic_retest'
  passed: boolean
  detail: string
  enforcingLocation?: string
}
/** Host-decided gate rows for one authored patch (static gates 1/2/3/5; Gate 4 + 6 settle in the lab trial). */
export interface PatchGateEvaluation {
  approved: boolean
  status: PatchStatus
  callerCompatibility: CallerCompatibility
  gates: PatchGateResult[]
  reviewNotes: string
  enforcingLocation?: string
}
export interface PatchProposalResult {
  id: string
  runId: string
  findingId: string
  repo: string
  status: PatchStatus
  callerCompatibility: CallerCompatibility
  fixBefore: string
  fixAfter: string
  diff: string
  codeLocations: PatchCodeLocation[]
  coverageInventory: CoverageInventoryEntry[]
  gates: PatchGateResult[]
  reviewNotes: string
  dynamicRetestVerdict: DynamicRetestVerdict
  dynamicRetestSummary?: string
  patchBrokeHopId?: string | null
  compositeVerdict?: CompositePatchRetestVerdict | null
  compositeRetestProof?: CompositePatchRetestProof
  labRevision?: string
  createdAt: number
  updatedAt: number
}
export type PatchLlmCall = (prompt: { systemPrompt: string; userPrompt: string }) => Promise<string>

export interface PatchLabRetestContext {
  labRunner: LabRunner
  runId: string
  sanitizedRepoDir?: string
  replaySpec: DeclarativeReplaySpec
  replaySpecId?: string
  envelopeTrust?: 'host_persisted' | 'untrusted'
  broker: RequestBroker
  browser?: ScopedBrowser
  canaryBroker?: CanaryBroker
  factLog?: HostFactLog
  backend: WorkerBackend
  grant: Grant
  storage?: Store
  assignmentId?: string
  baselineCaller?: BrokerHttpRequest
  baselineExpectStatus?: number[]
  compositeReceipt?: CompositeProofReceipt
  compositeRunner?: CompositePatchReplayRunner
  compositeVerifyOptions?: CompositeVerifyOptions
  hopActors?: Readonly<Record<string, string | null>>
  labRevision?: string
  prePatchReproductionProof?: CompositePatchRetestProof
}
export interface PatchWorkflowParams {
  runId: string
  finding: Finding & { codeLocations?: PatchCodeLocation[] }
  repo: string
  reposDir: string
  backend?: WorkerBackend
  authorLlmCall?: PatchLlmCall
  modelProfiles?: readonly ResolvedModelProfile[]
  candidatePatch?: Partial<PatchAuthorOutput>
  labRetest?: PatchLabRetestContext
  signal?: AbortSignal
  secrets?: readonly NamedSecret[]
  onUsage?: UsageCallback
  /** Run-scoped telemetry counter sink (e.g. `remediation.repo_exec.runs`). */
  onCounter?: (name: string) => void
  /** `kovo.repoExec` Tier-2 public-registry dependency install policy (required at every hop; never defaulted). */
  registryPolicy: RegistryPolicy
}
export interface FocusedFileContext {
  file: string
  startLine?: number
  endLine?: number
  totalLines: number
  truncated: boolean
  includedRanges: Array<[number, number]>
  content: string | null
}
export interface SynthesizedBaselineCaller {
  caller: BrokerHttpRequest
  expectStatus: number[]
  source: 'explicit' | 'receipt_exchange' | 'recipe_control' | 'spec_control' | 'phase0_exchange'
}

// ============================================================================
// Multi-Hop CompositeProofReceipt DAG Patch-Retest (consolidated compat surface)
// ============================================================================

export type CompositePatchRetestVerdict =
  | 'fixed'
  | 'still_vulnerable'
  | 'inconclusive'
  | 'precondition_changed'
export type CompositeHopReplayOutcome =
  | 'succeeded'
  | 'blocked'
  | 'transport_error'
  | 'auth_setup_failed'
  | 'precondition_changed'
  | 'inconclusive'
export interface CompositeBrokeCausalEdge {
  edgeIndex: number
  kind: CausalEdgeKind
  fromHopId: string
  toHopId: string
}
export interface CompositeHopReplaySummary {
  hopId: string
  surface: HopSurface
  outcome: CompositeHopReplayOutcome | 'skipped_after_break'
  httpStatuses: number[]
  exchangeIds: string[]
  oobEventIds: string[]
  browserTraceIds: string[]
  emittedCapabilities: string[]
  consumedCapabilities: string[]
  reason?: string
  errorCode?: string
}
export interface CompositeHopReplayContext {
  receipt: CompositeProofReceipt
  hop: HopReceipt
  hopIndex: number
  topoOrder: readonly string[]
  incomingEdges: readonly CausalEdgeBinding[]
  outgoingEdges: readonly CausalEdgeBinding[]
  availableCapabilities: readonly string[]
  priorHopResults: Readonly<Record<string, CompositeHopReplaySummary>>
  transcriptSoFar: HostSignedTranscript
  signal?: AbortSignal
}
export interface CompositeHopReplayResult {
  /** Runner-claimed outcome (required: an empty result must never classify as `succeeded`). */
  outcome: CompositeHopReplayOutcome
  entries?: readonly HostTranscriptEntry[]
  oobEvents?: readonly HostOobEvent[]
  browserTraces?: readonly HostBrowserTrace[]
  asyncPollRecords?: readonly HostAsyncPollRecord[]
  replayedExchangeIds?: readonly string[]
  replayedOobEventIds?: readonly string[]
  replayedBrowserTraceIds?: readonly string[]
  replayedAblationExchangeIds?: Readonly<Record<string, readonly string[]>>
  replayedPollRecordIds?: Readonly<Record<string, string>>
  reboundValueDigests?: Readonly<Record<string, string>>
  preChainControlExchangeIds?: readonly string[]
  postChainReadbackExchangeIds?: readonly string[]
  reason?: string
  errorCode?: string
  httpStatus?: number | null
}
export interface CompositePreconditionSetupResult {
  status: 'ok' | 'precondition_changed' | 'transport_error' | 'auth_setup_failed' | 'inconclusive'
  reason?: string
  errorCode?: string
  httpStatus?: number | null
  entries?: readonly HostTranscriptEntry[]
  oobEvents?: readonly HostOobEvent[]
  browserTraces?: readonly HostBrowserTrace[]
  asyncPollRecords?: readonly HostAsyncPollRecord[]
  preChainControlExchangeIds?: readonly string[]
}
export interface CompositePatchReplayRunner {
  preparePreconditions?: (ctx: {
    receipt: CompositeProofReceipt
    topoOrder: readonly string[]
    signal?: AbortSignal
  }) => Promise<CompositePreconditionSetupResult> | CompositePreconditionSetupResult
  replayHop: (
    ctx: CompositeHopReplayContext,
  ) => Promise<CompositeHopReplayResult> | CompositeHopReplayResult
  readbackTerminalState?: (ctx: {
    receipt: CompositeProofReceipt
    transcriptSoFar: HostSignedTranscript
    signal?: AbortSignal
  }) => Promise<CompositeTerminalReadbackResult> | CompositeTerminalReadbackResult
}
/** Post-chain terminal-state reads replayed by a retest runner (fresh ids per citation channel). */
export interface CompositeTerminalReadbackResult {
  status?: 'ok' | 'transport_error' | 'precondition_changed' | 'inconclusive'
  reason?: string
  errorCode?: string
  httpStatus?: number | null
  entries?: readonly HostTranscriptEntry[]
  postChainReadbackExchangeIds?: readonly string[]
  /** Fresh replays of the receipt's text-export owner-corroboration reads (kernel's dedicated channel). */
  textExportCorroborationExchangeIds?: readonly string[]
}
export interface BrokerCompositeReplayContext {
  broker: RequestBroker
  grant: Grant
  storage?: Store
  runId?: string
  assignmentId?: string
  findingId?: string
  replaySpecId?: string
  replaySpec?: DeclarativeReplaySpec
  browser?: ScopedBrowser
  canaryBroker?: CanaryBroker
  factLog?: HostFactLog
  labRevision?: string
  hopActors?: Readonly<Record<string, string | null>>
  hopRequestOverrides?: Readonly<Record<string, Partial<BrokerHttpRequest>>>
  /**
   * Persist authoritative finding-level retest row in `retest_runs` (default: false).
   * R4-H-10: Ignored whenever `patchId` is set (candidate-patch trials are proposal-scoped
   * and NEVER write finding-level `retest_runs` or mutate `replay_specs.proof_receipt`).
   */
  persistRetest?: boolean
  /** Optional callback to record replayed exchanges; returns persisted exchangeId. */
  onExchange?: (ex: BrokerExchangeResult) => string | undefined
}
export interface RetestCompositeChainParams {
  receipt: CompositeProofReceipt
  runner?: CompositePatchReplayRunner
  brokerContext?: BrokerCompositeReplayContext
  verifyOptions?: CompositeVerifyOptions
  /** Authoritative pre-patch reproduction proof from the same runner (verdict === 'still_vulnerable'). */
  prePatchProof?: CompositePatchRetestProof
  /** True when executing the pre-patch reproduction control itself on the unpatched target. */
  prePatchControlRun?: boolean
  /** Enforce pre-patch reproduction control before certifying 'fixed' (default: true for broker runs). */
  requireUnpatchedControl?: boolean
  retestId?: string
  targetRevision?: string
  patchId?: string
  secrets?: readonly NamedSecret[]
  signal?: AbortSignal
  now?: () => number
}
export interface CompositePatchRetestProof {
  schemaVersion: 1
  retestId: string
  chainId: string
  terminalVulnClass: string
  terminalHopId: string
  verdict: CompositePatchRetestVerdict
  patchClosed: boolean
  patchBrokeHopId: string | null
  brokeCausalEdge: CompositeBrokeCausalEdge | null
  brokeReason: string | null
  benignPrefixHops: string[]
  topoOrder: string[]
  hopResults: CompositeHopReplaySummary[]
  exchangeIds: string[]
  summary: string
  compositeVerification?: CompositeReceiptVerification
  targetRevision?: string
  patchId?: string
  testedAt: string
  proofSha256: string
}
export interface PortableCompositePatchRetestRecord {
  retestId: string
  verdict: 'reproduced' | 'fixed' | 'inconclusive'
  compositeVerdict: CompositePatchRetestVerdict
  chainId: string
  terminalVulnClass: string
  patchClosed: boolean
  patchBrokeHopId: string | null
  brokeCausalEdge: CompositeBrokeCausalEdge | null
  brokeReason: string | null
  benignPrefixHops: string[]
  summary: string
  exchangeIds: string[]
  testedAt: string
  proofSha256: string
}

export type IndexedEdge = { edgeIndex: number; edge: CausalEdgeBinding }
export type HopArt = {
  exchangeIds: string[]
  oobEventIds: string[]
  browserTraceIds: string[]
  entries: HostTranscriptEntry[]
  oobEvents: HostOobEvent[]
  browserTraces: HostBrowserTrace[]
  asyncPollRecords: HostAsyncPollRecord[]
  ablationByEdge: Record<string, readonly string[]>
  pollByEdge: Record<string, string>
}

export interface ExtractedSlotToken {
  source: 'json' | 'header' | 'body'
  path: string
  keyNorm: string
  value: string
  digest: string
}

export interface OriginalValueSlot {
  edgeKey: string
  capabilityHandle?: string
  originalValue: string
  originalDigest: string
  slotSource: 'json' | 'header' | 'body'
  slotPath: string
  appearsInConsumer: boolean
}

export interface LiveReboundValue {
  edgeKey: string
  capabilityHandle?: string
  originalValue: string | null
  originalDigest: string | null
  freshValue: string
  freshDigest: string
  slotPath: string
  appearsInConsumer: boolean
}

// ============================================================================
// LLM author output schema
// ============================================================================

export const authorOutputSchema = z.object({
  coverageInventory: z
    .array(
      z.object({
        file: z.string().min(1),
        line: z.number().int().positive().optional(),
        symbol: z.string().min(1),
        role: z.enum(['primary_sink', 'sibling_route', 'sibling_writer', 'middleware', 'helper']),
        coveredByPatch: z.boolean(),
        notes: z.string(),
      }),
    )
    .default([]),
  fixBefore: z.string().min(1),
  fixAfter: z.string(),
  diff: z.string().optional(),
  codeLocations: z
    .array(
      z.object({
        repo: z.string().min(1).optional(),
        file: z.string().min(1),
        startLine: z.number().int().positive(),
        endLine: z.number().int().positive(),
        snippet: z.string().optional(),
        label: z.string().optional(),
      }),
    )
    .min(1),
  rationale: z.string().min(1),
  testCommand: z.string().min(1).optional(),
})

// ============================================================================
// Facade host port
// ============================================================================

export interface HttpPreconditionDriftInput {
  status: number
  body: string
  isTerminalHop: boolean
  hopIndex: number
  originalStatus?: number | null
}

/**
 * Capabilities owned by the `patch-workflow.ts` facade that the split stages call: the confirmation-kernel
 * primitives (bound from the verify-layer `patchRetestKernel` handoff; remediation never value-imports the
 * kernel), the facade-owned transcript classifiers, and the facade's ratchet-pinned context, Gate-6 baseline, and
 * per-run lock helpers. The facade binds the port once at module load; the stages are only
 * reachable through the facade, so an unbound port is a wiring bug and fails closed.
 */
export interface PatchWorkflowHostPort {
  readonly sha256Hex: typeof kernelSha256Hex
  readonly signHostRecord: typeof kernelSignHostRecord
  readonly verifyHostRecordSignature: typeof kernelVerifyHostRecordSignature
  readonly hasVaultScrubbedToken: typeof kernelHasVaultScrubbedToken
  readonly compositeProofReceiptSchema: typeof kernelCompositeProofReceiptSchema
  readonly verifyCompositeReceipt: typeof kernelVerifyCompositeReceipt
  readonly assessRetestHealth: typeof kernelAssessRetestHealth
  readonly detectHttpPreconditionDrift: (params: HttpPreconditionDriftInput) => string | null
  readonly buildActorDescriptor: (grant: Grant, personaHandle: string | null) => ImpactStep['actor']
  readonly entryHasToken: (e: HostTranscriptEntry, tok: string, withHdrs: boolean) => boolean
  readonly extractFocusedFileContext: (
    repoRoot: string,
    relFile: string,
    targetRanges: ReadonlyArray<{ startLine: number; endLine?: number }>,
    maxChars?: number,
  ) => FocusedFileContext
  readonly synthesizeGate6BaselineCaller: (
    params: Gate6BaselineCallerParams,
  ) => SynthesizedBaselineCaller | null
  readonly withGate6RunLock: <T>(runId: string, fn: () => Promise<T>) => Promise<T>
}

/** Inputs for the facade's safe read-only Gate-6 baseline caller synthesis. */
export interface Gate6BaselineCallerParams {
  explicitBaselineCaller?: BrokerHttpRequest
  explicitExpectStatus?: number[]
  replaySpec: DeclarativeReplaySpec
  finding?: Finding
  storage?: Store
  runId?: string
  grant?: Grant
}

let boundHostPort: PatchWorkflowHostPort | null = null

export function bindPatchWorkflowHostPort(port: PatchWorkflowHostPort): void {
  boundHostPort = port
}

export function patchWorkflowHost(): PatchWorkflowHostPort {
  if (boundHostPort === null)
    throw new Error(
      'patch-workflow host port is unbound: load src/server/remediation/patch-workflow.ts first',
    )
  return boundHostPort
}

export const sha256Hex: PatchWorkflowHostPort['sha256Hex'] = value =>
  patchWorkflowHost().sha256Hex(value)
export const signHostRecord: PatchWorkflowHostPort['signHostRecord'] = (record, signingKey) =>
  patchWorkflowHost().signHostRecord(record, signingKey)
export const verifyHostRecordSignature: PatchWorkflowHostPort['verifyHostRecordSignature'] = (
  record,
  signingKey,
) => patchWorkflowHost().verifyHostRecordSignature(record, signingKey)
export const hasVaultScrubbedToken: PatchWorkflowHostPort['hasVaultScrubbedToken'] = value =>
  patchWorkflowHost().hasVaultScrubbedToken(value)
export const compositeProofReceiptSchema = {
  safeParse: (value: unknown) => patchWorkflowHost().compositeProofReceiptSchema.safeParse(value),
}
export const detectHttpPreconditionDrift: PatchWorkflowHostPort['detectHttpPreconditionDrift'] =
  params => patchWorkflowHost().detectHttpPreconditionDrift(params)
export const buildActorDescriptor: PatchWorkflowHostPort['buildActorDescriptor'] = (
  grant,
  personaHandle,
) => patchWorkflowHost().buildActorDescriptor(grant, personaHandle)
export const entryHasToken: PatchWorkflowHostPort['entryHasToken'] = (e, tok, withHdrs) =>
  patchWorkflowHost().entryHasToken(e, tok, withHdrs)
