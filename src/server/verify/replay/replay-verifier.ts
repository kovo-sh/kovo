import type { VerificationTier } from '../../../domain.ts'
import { declarativeReplaySpecSchema, floorRecipeEnvelopeSchema, replaySpecOrigins } from '../../../replay-spec.ts'
import type { DeclarativeReplaySpec, ReplayAssertionOutcome } from '../../../replay-spec.ts'
import type { BrokerExchangeResult, Grant, RequestBroker } from '../../boundary/transport/broker.ts'
import type { CanaryBroker } from '../../boundary/transport/canary-broker.ts'
import type { ScopedBrowser } from '../../boundary/browser/scoped-browser.ts'
import type { Store } from '../../store.ts'
import type { WorkerBackend } from '../../runtime/sandbox/worker-backend.ts'
import { validateReplayAgentScriptEnvelope } from '../../proof-receipt.ts'
import type { ProofReceipt, ProofReceiptMode, ReceiptVerification } from '../../proof-receipt.ts'
import { persistedAgentScriptOf, retestPersistedAgentScript } from '../script/agent-script-proof.ts'
import { outcomeText, payloadSha256, retestPersistedProveArtifact } from './replay-prove-retest.ts'

// Re-export stable verifier helpers so callers (`exec-verify.ts`, `replay-feedback.ts`, benchmarks) keep importing
// them from the verifier.
export { MAX_REPLAY_REGEX_HAYSTACK_LENGTH, MAX_REPLAY_REGEX_PATTERN_LENGTH, isSafeRegexPattern, proofReceiptMode, safeRegexTest } from '../../proof-receipt.ts'
export type { ProofReceiptMode } from '../../proof-receipt.ts'

// Inline verification feedback lives in its own module; re-exported here.
export { buildInlineVerifyFeedback, verifyReplaySpecInline } from '../../replay-feedback.ts'
export type {
  EnrichedInlineVerifyFeedback,
  InlineExchangeHeaderSummary,
  InlineReplayVerificationResult,
  InlineStepBodyPreview,
  VerifyReplaySpecInlineParams,
} from '../../replay-feedback.ts'

// Agent-script proof execution lives in its own module; re-exported here.
export { persistedAgentScriptOf, retestPersistedAgentScript, runAgentScriptProof } from '../script/agent-script-proof.ts'
export type { AgentScriptProofParams, AgentScriptProofResult } from '../script/agent-script-proof.ts'

// Re-exported for tests and callers that only import the verifier.
export {
  awaitReplayCanary,
  defaultReplayCanaryImmediateMs,
  intersectStructuralDeltas,
  normalizeStructuralTokens,
  structuralDiff,
  structuralSimilarity,
} from '../script/verify-support.ts'
export type { CanaryWaitOutcome, ReplayCanaryWaitOptions, StructuralDiff } from '../script/verify-support.ts'

export type ReplayVerdict = 'confirmed' | 'static_verified' | 'dismissed' | 'inconclusive'
export type RetestVerdict = 'reproduced' | 'fixed' | 'inconclusive'

export interface VerifyReplaySpecParams {
  spec: DeclarativeReplaySpec | unknown
  broker: RequestBroker
  browser?: ScopedBrowser
  canaryBroker?: CanaryBroker
  backend: WorkerBackend
  /** Host path of the read-only repo mount; required for static_ast_proof. */
  reposDir?: string
  grant: Grant
  signal: AbortSignal
  storage?: Store
  runId?: string
  assignmentId?: string
  onExchange?: (exchange: BrokerExchangeResult) => string | void
  /** The retested finding: `retestReplaySpec` re-executes its persisted prove artifact (C42 Gate-6 input). */
  findingId?: string
  /** Trust level for `recipe`/`agentScript` envelopes (`'untrusted'` blocks model-supplied envelopes). */
  envelopeTrust?: 'host_persisted' | 'untrusted'
}

export interface ReplayVerificationResult {
  verdict: ReplayVerdict
  /** 'runtime_confirmed' only for runtime-confirmed verdicts; 'static_verified' for static_ast_proof; never both. */
  verificationTier?: VerificationTier
  outcome: ReplayAssertionOutcome
  exchangeIds: string[]
  exchanges: BrokerExchangeResult[]
  evidencePayload: Record<string, unknown>
  evidenceSha256: string
  /**
   * ProofReceipt check over the host-recorded transcript. Present whenever the replay could be
   * expressed as a receipt (impact or out-of-band). `mode` defaults to `'strict'` (gating), or
   * `'shadow'` when explicitly opted in via `KOVO_PROOF_RECEIPT=shadow`; see `proofReceiptMode`.
   */
  receipt?: ReplayReceiptCheck
}

export interface ReplayReceiptCheck {
  receipt: ProofReceipt
  verification: ReceiptVerification
  mode: Exclude<ProofReceiptMode, 'off'>
}

export interface RetestReplayResult {
  verdict: RetestVerdict
  replay: ReplayVerificationResult
}

export const RETIRED_LEGACY_SPEC_REASON = 'retired_legacy_spec_kind: use kovo_verify'


export function inconclusiveResult(
  reason: string,
  exchanges: BrokerExchangeResult[],
  exchangeIds: string[],
  evidencePayload: Record<string, unknown>,
): ReplayVerificationResult {
  const payload = { ...evidencePayload, error: reason }
  const text = outcomeText(reason)
  return {
    verdict: 'inconclusive',
    outcome: {
      confirmed: false,
      controlPassed: false,
      observed: text,
      expected: 'Clean replay execution passing control and deterministic assertions.',
      reason: text,
    },
    exchangeIds,
    exchanges,
    evidencePayload: payload,
    evidenceSha256: payloadSha256(payload),
  }
}

/** Every declarative spec kind is retired: proofs are submitted through `kovo_verify` / coding-prove scripts. */
function retiredLegacyResult(kind: string): ReplayVerificationResult {
  const evidencePayload = { kind, retired: true, reason: RETIRED_LEGACY_SPEC_REASON }
  return {
    verdict: 'dismissed',
    outcome: {
      confirmed: false,
      controlPassed: false,
      observed: RETIRED_LEGACY_SPEC_REASON,
      expected: 'Proof submitted via kovo_verify or a coding-prove proof script.',
      reason: RETIRED_LEGACY_SPEC_REASON,
    },
    exchangeIds: [],
    exchanges: [],
    evidencePayload,
    evidenceSha256: payloadSha256(evidencePayload),
  }
}

/** A pre-C42 record (no persisted prove artifact) can never establish `fixed`: its retest is `inconclusive`. */
function legacyRecordRetest(spec: unknown, reason: string): RetestReplayResult {
  const rec = spec && typeof spec === 'object' && !Array.isArray(spec) ? (spec as Record<string, unknown>) : {}
  const recipe = floorRecipeEnvelopeSchema.safeParse(rec.recipe)
  const retestHealth = { healthy: false, code: 'receipt_unbuildable', failureReason: 'receipt_unbuildable', reason }
  return {
    verdict: 'inconclusive',
    replay: inconclusiveResult(reason, [], [], {
      kind: typeof rec.kind === 'string' ? rec.kind : 'unknown',
      ...(recipe.success ? { recipeId: recipe.data.recipeId } : {}),
      retired: true,
      reason,
      retestHealth,
    }),
  }
}

const LEGACY_RECORD_REASON = 'legacy_record_without_prove_artifact: retest requires a persisted coding-prove proof script'

/**
 * Structural + scope validation of a submitted replay spec. No declarative kind executes any more (the typed floor
 * runners are deleted), so every in-scope spec settles as retired; nothing here can confirm.
 */
export async function verifyReplaySpec(params: VerifyReplaySpecParams): Promise<ReplayVerificationResult> {
  const parsed = declarativeReplaySpecSchema.safeParse(params.spec)
  if (!parsed.success) {
    return inconclusiveResult(`Invalid DeclarativeReplaySpec: ${parsed.error.issues[0]?.message ?? 'schema mismatch'}`, [], [], {})
  }
  const spec = parsed.data
  const origins = [...new Set([...replaySpecOrigins(spec), spec.origin])]
  for (const origin of origins) {
    if (!params.grant.canRead(origin)) {
      params.grant.audit('denied', origin)
      return inconclusiveResult(`Replay spec origin ${origin} is not in approved scope.`, [], [], { kind: spec.kind, origins })
    }
  }
  const recipe = floorRecipeEnvelopeSchema.safeParse((params.spec as { recipe?: unknown }).recipe)
  if (recipe.success) return legacyRecordRetest(params.spec, RETIRED_LEGACY_SPEC_REASON).replay
  return retiredLegacyResult(spec.kind)
}

/**
 * Dynamic fix retest: a finding with a persisted prove artifact re-executes it through `retestProveScript`; a
 * host-persisted agent-script envelope re-runs its script; any other record is a pre-C42 record and `inconclusive`.
 */
export async function retestReplaySpec(params: VerifyReplaySpecParams): Promise<RetestReplayResult> {
  const proved = await retestPersistedProveArtifact(params)
  if (proved) return proved
  const agentScript = persistedAgentScriptOf(params.spec)
  if (agentScript) {
    const trust = params.envelopeTrust === 'host_persisted' ? 'host_persisted' : 'untrusted'
    const scriptCheck = validateReplayAgentScriptEnvelope({
      specKind: params.spec && typeof params.spec === 'object' ? (params.spec as { kind?: unknown }).kind : undefined,
      origin: agentScript.origin, verdict: agentScript.envelope.verdict, envelopeTrust: trust,
      tier: params.grant.tier ?? 1, canRead: o => params.grant.canRead(o),
    })
    if (!scriptCheck.ok) {
      params.grant.audit('denied', agentScript.origin)
      return { verdict: 'inconclusive', replay: inconclusiveResult(scriptCheck.reason, [], [], { kind: 'agent_script' }) }
    }
    return retestPersistedAgentScript(agentScript.envelope, { ...params, origin: agentScript.origin } as VerifyReplaySpecParams & { origin?: string })
  }
  return legacyRecordRetest(params.spec, LEGACY_RECORD_REASON)
}
