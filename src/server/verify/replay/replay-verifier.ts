import type { VerificationTier } from '../../../domain.ts'
import { agentScriptProofEnvelopeSchema, floorRecipeEnvelopeSchema } from '../../../replay-spec.ts'
import type { AgentScriptProofEnvelope, DeclarativeReplaySpec, ReplayAssertionOutcome } from '../../../replay-spec.ts'
import type { BrokerExchangeResult, Grant, RequestBroker } from '../../boundary/transport/broker.ts'
import type { Store } from '../../store.ts'
import { validateReplayAgentScriptEnvelope } from '../../kernel/support/replay-envelope-guard.ts'
import type { ReceiptVerification } from '../../core/receipts/receipt-records.ts'
import type { ProofReceipt } from '../../core/receipts/receipt-schemas.ts'
import type { ProofReceiptMode } from '../../kernel/support/replay-envelope-guard.ts'
import { outcomeText, payloadSha256, retestPersistedProveArtifact } from './replay-prove-retest.ts'

/** Parse a persisted legacy agent-script envelope off a replay spec (`null` when absent or malformed). */
export function persistedAgentScriptOf(spec: unknown): { envelope: AgentScriptProofEnvelope; origin: string } | null {
  if (!spec || typeof spec !== 'object' || Array.isArray(spec)) return null
  const record = spec as Record<string, unknown>
  const parsed = agentScriptProofEnvelopeSchema.safeParse(record.agentScript)
  if (!parsed.success) return null
  return { envelope: parsed.data, origin: typeof record.origin === 'string' ? record.origin : '' }
}

export type ReplayVerdict = 'confirmed' | 'static_verified' | 'dismissed' | 'inconclusive'
export type RetestVerdict = 'reproduced' | 'fixed' | 'inconclusive'

export interface VerifyReplaySpecParams {
  spec: DeclarativeReplaySpec | unknown
  broker: RequestBroker
  /** Host path of the project's repos mount; a prove-artifact retest without a repo there is refused (`source_missing`). */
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

function inconclusiveResult(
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
 * Dynamic fix retest: a finding with a persisted prove artifact re-executes it through `retestProveScript`. Every
 * other record — including a host-persisted legacy agent-script envelope — is a pre-C42 record and settles
 * `inconclusive` (never `fixed`); an untrusted / out-of-scope agent-script envelope is still denied and audited first.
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
  }
  return legacyRecordRetest(params.spec, LEGACY_RECORD_REASON)
}
