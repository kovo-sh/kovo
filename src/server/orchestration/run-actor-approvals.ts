/**
 * C15 split of `src/server/run-actor.ts` — pure Tier 3 approval helpers shared by the approval coordinator
 * (`run-actor-handlers.ts`): judge fact fields / run bindings, judge-evaluation card fields,
 * the duplicate-card suppression key, and the parked-worker decision wait.
 */
import type {
  Tier3ApprovalEvaluation,
  evaluateTier3Approval,
} from '../boundary/transport/approval-judge.ts'
import { resolveProfilePoolForRole } from '../runtime/llm/model-settings.ts'
import type { Run } from '../store.ts'
import type { buildWorkerApprovalRequestFacts } from './run-actor-helpers.ts'
import type { Tier3ApprovalCoordinatorHost } from './run-actor-types.ts'

export type Tier3ApprovalDecision = 'approved' | 'denied' | 'canceled' | 'expired'

type Tier3JudgeInput = Parameters<typeof evaluateTier3Approval>[0]

/** Host-derived worker-request facts forwarded to the Tier 3 safety judge. */
export function tier3JudgeFactFields(facts: ReturnType<typeof buildWorkerApprovalRequestFacts>) {
  return {
    hasMultipart: facts.hasMultipart,
    hasCompressedBody: facts.hasCompressedBody,
    isStructuralMutation: facts.isStructuralMutation,
    mutationKind: facts.mutationKind,
    hostFloor: facts.hostFloor,
    facts,
  }
}

/**
 * Run-scoped Tier 3 judge bindings: environment, the durable-lease authorizer (never in `local-lab`),
 * the `fast` judge profile pool, and the run LLM-spend recorder.
 */
export function tier3JudgeRunBindings(
  storage: Tier3ApprovalCoordinatorHost['storage'],
  run: Run,
  environment: Tier3JudgeInput['environment'],
): Pick<Tier3JudgeInput, 'environment' | 'leaseAuthorizes' | 'profiles' | 'onUsage'> {
  return {
    environment,
    leaseAuthorizes:
      environment === 'local-lab' ? undefined : storage.approvalLeaseAuthorizer(run.id),
    profiles: resolveProfilePoolForRole('fast', storage),
    onUsage: usage => {
      storage.recordLlmSpend(run.id, {
        usd: usage.costUsd,
        tokens: usage.inputTokens + usage.outputTokens,
      })
    },
  }
}

/** Judge-evaluation fields copied onto auto-decision rows and human approval cards. */
export function tier3EvaluationCardFields(
  evaluation: Tier3ApprovalEvaluation,
  hostFloorFallback: Tier3ApprovalEvaluation['hostFloor'] | null,
) {
  return {
    riskLevel: evaluation.riskLevel,
    policyNote: evaluation.reason,
    originalJudgeDecision: evaluation.originalJudgeDecision ?? null,
    originalRiskLevel: evaluation.originalRiskLevel ?? null,
    hostFloor: evaluation.hostFloor ?? hostFloorFallback,
    failSafeReason: evaluation.failSafeReason ?? null,
  }
}

/** Identity of a Tier 3 probe awaiting operator approval (suppresses duplicate parallel cards). */
export function tier3ApprovalKey(
  run: Run,
  input: {
    origin: string
    method: string
    pathAndQuery: string
    personaHandle?: string | null
    bodyPreview?: string | null
    isRceProof?: boolean
    isRaceBurst?: boolean
  },
): string {
  return [
    run.id,
    run.scopeRevision,
    input.origin,
    input.method.toUpperCase(),
    input.pathAndQuery,
    input.personaHandle ?? '',
    input.isRceProof ? 'rce' : '',
    input.isRaceBurst ? 'race' : '',
    input.bodyPreview ?? '',
  ].join('\0')
}

/**
 * Waits (run-event driven, 1s poll fallback) until a posted approval card leaves `pending`, settling it as
 * `expired` via `onExpired` once its deadline passes. Rejects on abort or on a storage read failure.
 */
export function awaitTier3ApprovalDecision(
  host: Pick<Tier3ApprovalCoordinatorHost, 'storage' | 'registerTimer'>,
  runId: string,
  approvalId: string,
  signal: AbortSignal,
  onExpired: () => void,
): Promise<Tier3ApprovalDecision> {
  return new Promise<Tier3ApprovalDecision>((resolveDecision, rejectDecision) => {
    const checkCurrent = () => {
      try {
        const latest = host.storage.getApprovalRequest(runId, approvalId)
        if (latest.status !== 'pending') {
          cleanup()
          resolveDecision(latest.status)
          return true
        }
        if (Date.now() >= latest.expiresAt) {
          onExpired()
          cleanup()
          resolveDecision('expired')
          return true
        }
      } catch (err) {
        cleanup()
        rejectDecision(err)
        return true
      }
      return false
    }

    const unsub = host.storage.onRunEvent(runId, () => {
      checkCurrent()
    })
    const timer = setInterval(() => {
      checkCurrent()
    }, 1_000)
    timer.unref?.()
    const unregisterTimer = host.registerTimer
      ? host.registerTimer(runId, 'tier3-approval-poll', timer)
      : () => {}
    const onAbort = () => {
      cleanup()
      rejectDecision(
        signal.reason instanceof Error
          ? signal.reason
          : new Error('Aborted while waiting for approval.'),
      )
    }
    const cleanup = () => {
      unsub()
      unregisterTimer()
      clearInterval(timer)
      signal.removeEventListener('abort', onAbort)
    }
    signal.addEventListener('abort', onAbort, { once: true })
    if (signal.aborted) {
      onAbort()
      return
    }
    checkCurrent()
  })
}
