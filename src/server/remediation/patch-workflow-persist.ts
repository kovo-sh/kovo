/**
 * Composite patch-retest proof persistence and health: Gate-6 proof lookup/persistence, retest metadata,
 * oracle-input exchange-id remapping, and the canonical retest-health check over replayed transcripts.
 *
 * Split from `patch-workflow.ts` (Council 15).
 */
import type { Finding } from '../../domain.ts'
import type {
  CompositeProofReceipt,
  CompositeReceiptVerification,
  CompositeVerifyOptions,
  HostBrowserTrace,
  HostOobEvent,
  HostTranscriptEntry,
} from '../composite-receipt.ts'
import type { NamedSecret } from '../redact.ts'
import type { OracleFailureCode } from '../retry-governor.ts'
import { assertNever } from '../run-status.ts'
import type { RetestArmObservation } from '../retest-health.ts'
import { terminalImpactExchangeIds } from '../verify/receipt-exchange-ids.ts'
import { toPortablePatchRetestProof } from './patch-workflow-git.ts'
import {
  compositeProofReceiptSchema,
  patchWorkflowHost,
  type BrokerCompositeReplayContext,
  type CompositePatchRetestProof,
  type DynamicRetestVerdict,
  type PatchLabRetestContext,
  type PatchStatus,
} from './patch-workflow-types.ts'

/**
 * The finding's persisted composite proof for Gate 6, or `null` when none was ever persisted (single-spec findings).
 * Fails closed: a composite receipt that is present but does not parse, or a replay-spec read that throws, propagates
 * as an error (the Gate-6 trial withholds) instead of silently downgrading a composite finding to single-spec replay.
 */
export function resolvePersistedCompositeProofForGate6(
  lr: PatchLabRetestContext,
  finding: Pick<Finding, 'id' | 'replaySpecId'>,
): {
  receipt: CompositeProofReceipt
  replaySpecId?: string
  hopActors?: Record<string, string | null>
} | null {
  const claimedSpecId = lr.replaySpecId ?? finding.replaySpecId ?? undefined
  if (lr.compositeReceipt) {
    return {
      receipt: parseGate6CompositeReceipt(lr.compositeReceipt, 'Gate-6 context'),
      replaySpecId: claimedSpecId,
      ...(lr.hopActors ? { hopActors: { ...lr.hopActors } } : {}),
    }
  }
  if (!lr.storage) return null
  const fromRow = (specRow: { id: string; proofReceipt: unknown }) => {
    const rawProof = specRow.proofReceipt
    if (!rawProof || typeof rawProof !== 'object') return null
    const obj = rawProof as Record<string, unknown>
    const candidate =
      obj.compositeReceipt ??
      (Array.isArray(obj.hops) && typeof obj.chainId === 'string' ? obj : undefined)
    if (!candidate) return null
    const storedHopActors =
      obj.hopActors && typeof obj.hopActors === 'object'
        ? (obj.hopActors as Record<string, string | null>)
        : undefined
    const hopActors = lr.hopActors ? { ...lr.hopActors } : storedHopActors
    return {
      receipt: parseGate6CompositeReceipt(candidate, `replay spec ${specRow.id}`),
      replaySpecId: specRow.id,
      ...(hopActors ? { hopActors } : {}),
    }
  }
  const claimed = claimedSpecId ? fromRow(lr.storage.getReplaySpec(lr.runId, claimedSpecId)) : null
  if (claimed) return claimed
  for (const row of lr.storage.listReplaySpecsForFinding(lr.runId, finding.id)) {
    const hit = fromRow(row)
    if (hit) return hit
  }
  return null
}

function parseGate6CompositeReceipt(candidate: unknown, source: string): CompositeProofReceipt {
  const parsed = compositeProofReceiptSchema.safeParse(candidate)
  if (parsed.success) return parsed.data
  throw new Error(
    `Gate-6 composite proof from ${source} is malformed (${parsed.error.issues[0]?.message ?? 'schema mismatch'}); ` +
      'refusing to downgrade a composite finding to single-spec replay',
  )
}

export function remapOracleInputIds(
  value: unknown,
  remapEx: (id: string) => string,
  depth = 0,
): unknown {
  if (depth > 6 || value == null) return value
  if (typeof value === 'string') return remapEx(value)
  if (Array.isArray(value)) return value.map(item => remapOracleInputIds(item, remapEx, depth + 1))
  if (typeof value === 'object') {
    const out: Record<string, unknown> = {}
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = remapOracleInputIds(v, remapEx, depth + 1)
    }
    return out
  }
  return value
}

export function persistProposalGate6CompositeArtifact(
  lr: PatchLabRetestContext,
  input: {
    patchId: string
    findingId: string
    replaySpecId?: string
    labRevision: string
    status: PatchStatus
    dynamicRetestVerdict: DynamicRetestVerdict
    proof: CompositePatchRetestProof
    secrets?: readonly NamedSecret[]
  },
): void {
  // R4-H-10: Persist Gate-6 candidate-patch composite metadata ONLY as a proposal-scoped
  // `patch` artifact tagged with `patchId` and `labRevision` — NEVER into finding-level
  // `retest_runs` or `replay_specs.proof_receipt`.
  if (!lr.storage) return
  try {
    const run = lr.storage.run(lr.runId)
    const assignment =
      (lr.assignmentId
        ? lr.storage.workerList(run.id).find(w => w.id === lr.assignmentId)
        : undefined) ?? lr.storage.workerList(run.id).at(-1)
    if (!assignment) return
    const portable = toPortablePatchRetestProof(input.proof)
    lr.storage.addArtifact(
      run,
      assignment,
      'patch',
      `Patch proposal Gate-6 composite retest · ${input.patchId.slice(0, 8)} (${input.proof.verdict})`,
      JSON.stringify(
        {
          kind: 'patch_proposal_gate6_retest',
          patchId: input.patchId,
          labRevision: input.labRevision,
          findingId: input.findingId,
          ...(input.replaySpecId ? { replaySpecId: input.replaySpecId } : {}),
          proposalStatus: input.status,
          dynamicRetestVerdict: input.dynamicRetestVerdict,
          ...portable,
        },
        null,
        2,
      ),
      `patch-gate6-composite:${input.patchId}`,
      input.secrets,
    )
  } catch {
    // Non-fatal if caller supplied a partial/ephemeral mock store.
  }
}

export function persistCompositeRetestMetadata(
  ctx: BrokerCompositeReplayContext | undefined,
  proof: CompositePatchRetestProof,
  secrets?: readonly NamedSecret[],
): void {
  // R4-H-10: Candidate-patch trials (carrying `patchId`) and default broker calls MUST NEVER
  // write finding-level `retest_runs` or overwrite `replay_specs.proof_receipt`.
  // Only an explicit authoritative finding-level Verify Fix call (`persistRetest === true` with NO `patchId`)
  // records a finding-level `retest_runs` row + its linked structured artifact.
  if (
    !ctx ||
    ctx.persistRetest !== true ||
    proof.patchId ||
    !ctx.storage ||
    !ctx.runId ||
    !ctx.findingId ||
    !ctx.replaySpecId
  )
    return
  try {
    const storage = ctx.storage
    const run = storage.run(ctx.runId)
    const portable = toPortablePatchRetestProof(proof)
    const evidenceIds: string[] = []

    const assignment =
      (ctx.assignmentId
        ? storage.workerList(run.id).find(w => w.id === ctx.assignmentId)
        : undefined) ?? storage.workerList(run.id).at(-1)
    if (assignment) {
      const artifact = storage.addArtifact(
        run,
        assignment,
        'replay',
        `Composite Verify Fix retest · ${proof.chainId} (${proof.verdict})`,
        JSON.stringify(
          {
            kind: 'composite_patch_retest',
            findingId: ctx.findingId,
            replaySpecId: ctx.replaySpecId,
            ...portable,
          },
          null,
          2,
        ),
        `composite-retest:${proof.retestId}`,
        secrets,
      )
      evidenceIds.push(artifact.id)
    }

    storage.recordRetestRun(
      run,
      ctx.findingId,
      ctx.replaySpecId,
      portable.verdict,
      proof.summary,
      evidenceIds,
      proof.exchangeIds,
    )
  } catch {
    // Non-fatal if caller supplied a partial/ephemeral mock store without a persisted run/spec row.
  }
}

/**
 * Typed custody classification of a replayed receipt's terminal evidence. The verdict branches on this code
 * (computed from the ids the fresh host transcript actually holds), never on the verifier's English `reason`.
 */
export type TerminalEvidenceCustody =
  | { code: 'custody_complete' }
  | { code: 'terminal_hop_ambiguous'; missingIds: string[] }
  | { code: 'terminal_exchange_absent'; missingIds: string[] }
  | { code: 'terminal_exchange_unanswered'; missingIds: string[] }
  | { code: 'cited_exchange_absent'; missingIds: string[] }
  | { code: 'cited_oob_event_absent'; missingIds: string[] }
  | { code: 'cited_browser_trace_absent'; missingIds: string[] }
  | { code: 'terminal_probe_unanswered'; missingIds: string[] }

export interface TerminalCustodyTranscript {
  entries: readonly HostTranscriptEntry[]
  oobEvents: readonly HostOobEvent[]
  browserTraces: readonly HostBrowserTrace[]
}

export function classifyTerminalEvidenceCustody(
  receipt: CompositeProofReceipt,
  tx: TerminalCustodyTranscript,
): TerminalEvidenceCustody {
  const ti = receipt.terminalImpact
  const termHops = receipt.hops.filter(h => h.hopId === ti.terminalHopId)
  if (termHops.length > 1) return { code: 'terminal_hop_ambiguous', missingIds: [ti.terminalHopId] }
  const termHop = termHops[0]
  if (!termHop) return { code: 'terminal_exchange_absent', missingIds: [ti.terminalHopId] }
  const byId = new Map(tx.entries.map(e => [e.exchangeId, e]))
  const absent = (ids: readonly string[], have: (id: string) => boolean) =>
    [...new Set(ids)].filter(id => !have(id))
  if (ti.terminalExchangeId && !byId.has(ti.terminalExchangeId))
    return { code: 'terminal_exchange_absent', missingIds: [ti.terminalExchangeId] }
  if (ti.terminalExchangeId && !termHop.exchangeIds.includes(ti.terminalExchangeId))
    return { code: 'terminal_exchange_absent', missingIds: [ti.terminalExchangeId] }
  const citedEx = [...termHop.exchangeIds, ...terminalImpactExchangeIds(ti)]
  const missingEx = absent(citedEx, id => byId.has(id))
  if (missingEx.length) return { code: 'cited_exchange_absent', missingIds: missingEx }
  const oobIds = new Set(tx.oobEvents.map(o => o.id))
  const missingOob = absent(termHop.oobEventIds, id => oobIds.has(id))
  if (missingOob.length) return { code: 'cited_oob_event_absent', missingIds: missingOob }
  const traceIds = new Set(tx.browserTraces.map(t => t.id))
  const missingTr = absent(termHop.browserTraceIds, id => traceIds.has(id))
  if (missingTr.length) return { code: 'cited_browser_trace_absent', missingIds: missingTr }
  const isAnsweredProbe = (id: string) => {
    const e = byId.get(id)
    return e !== undefined && e.step.arm !== 'control' && typeof e.step.status === 'number'
  }
  if (ti.terminalExchangeId && !isAnsweredProbe(ti.terminalExchangeId))
    return { code: 'terminal_exchange_unanswered', missingIds: [ti.terminalExchangeId] }
  const answered = termHop.exchangeIds.some(isAnsweredProbe)
  const hasNonExchangeTerminal =
    termHop.oobEventIds.length > 0 || termHop.browserTraceIds.length > 0
  if (!answered && !hasNonExchangeTerminal)
    return { code: 'terminal_probe_unanswered', missingIds: [...termHop.exchangeIds] }
  return { code: 'custody_complete' }
}

/**
 * Typed class of a `terminal_impact` composite rejection. Only `impact_not_reproduced` (the host oracle ran over
 * the patched replay and the impact did not recur) may feed the fixed gate; malformed/unbuildable/unverified
 * receipts and any rejection code this table does not map fail closed to inconclusive. Decides on the host's
 * machine codes (`rejectedBy`, `terminalVerification.failureCode`), never on the English `reason`.
 */
export type TerminalImpactRejectionClass =
  | { kind: 'impact_not_reproduced'; code: string }
  | { kind: 'receipt_structural'; code: string }
  | { kind: 'rejection_unmapped'; code: string }

function classifyOracleFailureCode(code: OracleFailureCode): TerminalImpactRejectionClass {
  switch (code) {
    case 'remediation_boolean_no_delta':
    case 'remediation_timing_no_separation':
    case 'remediation_mutation_idempotent':
    case 'remediation_balance_conserved':
    case 'remediation_access_denied':
      return { kind: 'impact_not_reproduced', code }
    case 'composite_stage_rejected':
    case 'receipt_unbuildable':
    case 'oracle_disagreement':
      return { kind: 'receipt_structural', code }
    default:
      return assertNever(code)
  }
}

const V8_ORACLE_REJECTION_PREFIX = 'v8_oracle_'
/** Host code for a rejection by the host-supplied terminal oracle (attested by the retest caller). */
export const HOST_TERMINAL_ORACLE_REJECTED = 'host_terminal_oracle_rejected'

/**
 * The kernel emits a code-less terminal_impact rejection for a host-supplied terminal oracle. Wrap that oracle
 * to attest it actually rejected, and only then stamp the host code, so an untyped rejection never maps to `fixed`.
 */
export function attestHostTerminalOracle(verifyOptions: CompositeVerifyOptions | undefined): {
  options: CompositeVerifyOptions | undefined
  tag: (v: CompositeReceiptVerification) => CompositeReceiptVerification
} {
  const hostOracle = verifyOptions?.verifyTerminalImpact
  if (!hostOracle) return { options: verifyOptions, tag: v => v }
  let rejected = false
  return {
    options: {
      ...verifyOptions,
      verifyTerminalImpact: (r, tx) => {
        const out = hostOracle(r, tx)
        rejected = !out.confirmed
        return out
      },
    },
    tag: v =>
      v.failedStage === 'terminal_impact' && !v.rejectedBy && rejected
        ? { ...v, rejectedBy: HOST_TERMINAL_ORACLE_REJECTED }
        : v,
  }
}

/**
 * Evidence slots a `terminal_impact_unproven` rejection named beyond its generic unproven hint (always the final
 * entry, by kernel construction). Positional only; never reads `reason`. A non-empty result means the replay
 * lacked a precondition/control, not that the impact stopped recurring.
 */
function demandedUnprovenSlots(v: Pick<CompositeReceiptVerification, 'missingEvidence'>): string[] {
  return (v.missingEvidence ?? []).slice(0, -1)
}

export function classifyTerminalImpactRejection(
  v: Pick<CompositeReceiptVerification, 'rejectedBy' | 'terminalVerification' | 'missingEvidence'>,
): TerminalImpactRejectionClass {
  const failureCode = v.terminalVerification?.failureCode
  const byOracle = failureCode ? classifyOracleFailureCode(failureCode) : null
  if (byOracle && byOracle.kind !== 'impact_not_reproduced') return byOracle
  const code = v.rejectedBy ?? ''
  // A rejection is fixed-eligible only with a typed positive-remediation oracle code; untyped => structural.
  const requireTypedRemediation = (): TerminalImpactRejectionClass =>
    byOracle ?? { kind: 'receipt_structural', code: `${code} (oracle_failure_code_absent)` }
  switch (code) {
    case 'terminal_impact_unproven': {
      const demanded = demandedUnprovenSlots(v)
      return demanded.length
        ? { kind: 'receipt_structural', code: `${code} (${demanded.join(', ')})` }
        : { kind: 'impact_not_reproduced', code }
    }
    case 'embedded_receipt_rejected':
      return requireTypedRemediation()
    case HOST_TERMINAL_ORACLE_REJECTED:
      return { kind: 'impact_not_reproduced', code }
    case 'terminal_impact_summary_missing':
    case 'terminal_exchange_invalid':
    case 'terminal_proof_class_mismatch':
    case 'embedded_receipt_unbound':
    case 'terminal_class_unmapped':
    case 'v8_oracle_conflicting_keys':
    case 'v8_oracle_family_missing':
      return { kind: 'receipt_structural', code }
    default:
      return code.startsWith(V8_ORACLE_REJECTION_PREFIX)
        ? requireTypedRemediation()
        : { kind: 'rejection_unmapped', code: code || 'untyped_rejection' }
  }
}

/**
 * The kernel verifies every non-terminal hop's embedded receipt before the terminal one and reports any rejection
 * as `embedded_receipt_rejected`; the code names the terminal receipt only when no other embedded receipt exists.
 */
function embeddedRejectionIsTerminal(receipt: CompositeProofReceipt): boolean {
  const ti = receipt.terminalImpact
  return (
    ti.proofReceipt !== undefined &&
    receipt.hops.every(
      h => !h.proofReceipt || (h.hopId === ti.terminalHopId && h.proofReceipt === ti.proofReceipt),
    )
  )
}

/**
 * Fail-closed gate for a `terminal_impact` composite failure: exhaustive over custody codes and rejection
 * classes. Only `fixed_candidate` may feed the fixed gate; everything else is inconclusive.
 */
export function gateTerminalImpactFailure(
  replayedReceipt: CompositeProofReceipt,
  verification: Parameters<typeof classifyTerminalImpactRejection>[0],
  tx: TerminalCustodyTranscript,
): { kind: 'fixed_candidate' } | { kind: 'fail_closed'; why: string } {
  const custody = classifyTerminalEvidenceCustody(replayedReceipt, tx)
  switch (custody.code) {
    case 'custody_complete':
      break
    case 'terminal_hop_ambiguous':
    case 'terminal_exchange_absent':
    case 'terminal_exchange_unanswered':
    case 'cited_exchange_absent':
    case 'cited_oob_event_absent':
    case 'cited_browser_trace_absent':
    case 'terminal_probe_unanswered':
      return { kind: 'fail_closed', why: `${custody.code}: ${custody.missingIds.join(', ')}` }
    default:
      return assertNever(custody)
  }
  const rejection = classifyTerminalImpactRejection(verification)
  switch (rejection.kind) {
    case 'impact_not_reproduced':
      return verification.rejectedBy === 'embedded_receipt_rejected' &&
        !embeddedRejectionIsTerminal(replayedReceipt)
        ? {
            kind: 'fail_closed',
            why: 'embedded_receipt_non_terminal: rejected receipt is not the terminal proof',
          }
        : { kind: 'fixed_candidate' }
    case 'receipt_structural':
    case 'rejection_unmapped':
      return { kind: 'fail_closed', why: `${rejection.kind}: ${rejection.code}` }
    default:
      return assertNever(rejection)
  }
}

export function checkCompositeRetestHealth(entries: readonly HostTranscriptEntry[]): {
  healthy: boolean
  reason: string | null
} {
  const controlArms: RetestArmObservation[] = []
  const probeArms: RetestArmObservation[] = []
  for (const e of entries) {
    const authenticated = Boolean(e.actorPersona && e.actorPersona.trim())
    const arm: RetestArmObservation = {
      role: e.step.evidenceRole ?? e.step.arm,
      status: typeof e.step.status === 'number' ? e.step.status : null,
      authenticated,
      allowDenied: e.step.arm === 'control' || e.replayAttempt === 'ablation_control',
      method: e.step.method,
    }
    if (e.step.arm === 'control' || e.replayAttempt === 'ablation_control') controlArms.push(arm)
    else if (e.step.arm === 'probe') probeArms.push(arm)
  }
  const health = patchWorkflowHost().assessRetestHealth(
    { controlArms, requireControlArm: false },
    {
      arms: probeArms,
      requireProbeArm: false,
      allowRedirect: true,
      requireDefinitiveDenial: false,
    },
    { confirmed: false, failureReason: 'claim_not_reproduced' },
  )
  return { healthy: health.healthy, reason: health.reason }
}
