import { and, asc, eq } from 'drizzle-orm'
import { workerHistory } from '../../../domain.ts'
import { coordinatorPrompt } from '../../runtime/agent/agent-prompts.ts'
import { llmRunHooks } from '../exec-exchange.ts'
import {
  resolveProfilePoolForRole,
  type ResolvedModelProfile,
} from '../../runtime/llm/model-settings.ts'
import { isErr } from '../../core/fx/result.ts'
import type { UnansweredTurn } from '../../runtime/agent/agent-session.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { redact } from '../../redact.ts'
import { TURN_ERROR_REASON_MAX_CHARS } from '../../run-safety-budgets.ts'
import { messages } from '../../storage/schema.ts'
import { OnStep } from '../../storage/step-machine.ts'
import type { Run } from '../../store.ts'
import type { CoordinatorTask, ExecReconPlannerHost } from './exec-recon-planner-state.ts'

type CoordinatorFailure = UnansweredTurn | { readonly kind: 'threw'; readonly error: unknown }

/** What the event of a failed coordinator turn says of its kind. */
function failureFieldsOf(failed: CoordinatorFailure): Record<string, unknown> {
  switch (failed.kind) {
    case 'provider_failed': {
      const { kind, retryable, status } = failed.failure
      return { failureKind: kind, retryable, ...(status !== undefined ? { status } : {}) }
    }
    case 'over_budget':
      return { failureKind: 'over_budget' }
    case 'threw':
      return {}
    default:
      return assertNever(failed, 'CoordinatorFailure')
  }
}

/**
 * Scrubbed, bounded cause of a failed coordinator turn for the `coordinator.unavailable` event: the error class, why the
 * model gave no answer when that is known, and the message redacted of every pool key and clipped at
 * the registered `TURN_ERROR_REASON_MAX_CHARS` (structured `truncated` / `detailChars` / `detailBudget` when clipped).
 */
function coordinatorFailureCause(
  failed: CoordinatorFailure,
  profiles: readonly ResolvedModelProfile[],
): Record<string, unknown> {
  const err = failed.kind === 'threw' ? failed.error : new Error(failed.message)
  const secrets = profiles
    .filter(p => p.key)
    .map(p => ({ value: p.key, placeholder: '[redacted]' }))
  const detail = redact(err instanceof Error ? err.message : String(err), secrets)
  const truncated = detail.length > TURN_ERROR_REASON_MAX_CHARS
  return {
    errorName: err instanceof Error ? err.name : typeof err,
    ...failureFieldsOf(failed),
    detail: truncated ? detail.slice(0, TURN_ERROR_REASON_MAX_CHARS) : detail,
    ...(truncated
      ? { truncated: true, detailChars: detail.length, detailBudget: 'TURN_ERROR_REASON_MAX_CHARS' }
      : {}),
  }
}

/** Coordinator chat turn for `ExecReconPlanner.startCoordinator` (answers the oldest unanswered operator question). */
export function startReconCoordinatorChat(
  host: ExecReconPlannerHost,
  run: Run,
  profiles: readonly ResolvedModelProfile[],
) {
  if (host.coordinator.has(run.id)) return
  const thread = host.storage.db
    .select()
    .from(messages)
    .where(and(eq(messages.runId, run.id), eq(messages.threadId, run.coordinatorId)))
    .orderBy(asc(messages.createdAt))
    .all()
  const answered = new Set(thread.map(item => item.replyTo))
  const next = thread.find(
    item =>
      item.role === 'operator' &&
      !answered.has(item.id) &&
      item.id !== run.reviewPlan?.goalMessageId,
  )
  if (!next) return

  const controller = new AbortController()
  const task: CoordinatorTask = {
    controller,
    goalRevision: run.goalRevision,
    scopeRevision: run.scopeRevision,
  }
  host.coordinator.set(run.id, task)

  const detail = host.storage.runDetail(run.id)
  const isFollowUp = detail.chainSteps.some(step => step.id === next.id)
  /** False when the operator took the follow-up back while the model was asked. */
  const settles = (event: OnStep): boolean =>
    !isFollowUp || host.storage.sendStep(next.id, event).ok
  const history = workerHistory(run, detail.assignments)
  const currentWorkers = detail.assignments.filter(worker => !history.has(worker.id))
  const prompt = coordinatorPrompt({
    phase: run.phase,
    status: run.status,
    approved: run.approved.length,
    queued: currentWorkers.filter(w => w.status === 'queued').length,
    complete: currentWorkers.filter(w => w.status === 'complete').length,
    question: next.content,
    capabilityTier: run.capabilityTier,
    facts: detail.facts.filter(f => !f.tainted).length,
    confirmedFindings: detail.findings.filter(f => f.status === 'confirmed').length,
    pendingFindings: detail.findings.filter(f => f.status === 'pending').length,
    spentUsd: run.spentUsd,
    budgetUsd: run.budgetUsd,
    spentRequests: run.spentRequests,
    budgetRequests: run.budgetRequests === 0 ? 'unlimited' : run.budgetRequests,
    turnsUsed: run.turnsUsed,
  })

  const ask = async (signal: AbortSignal): Promise<CoordinatorFailure | null> => {
    try {
      // Loaded with the first operator question: a scan nobody chats with never needs the durable-session stack.
      const { agentTurn } = await import('../../runtime/agent/agent-session.ts')
      const turn = await agentTurn({
        directory: host.storage.directory,
        sessionId: run.coordinatorId,
        requestId: `${next.id}:${run.goalRevision}:${run.scopeRevision}`,
        profiles: resolveProfilePoolForRole('fast', profiles),
        scenario: 'coordinator',
        roleAffinity: 'fast',
        thinkingLevel: 'off',
        prompt,
        signal,
        ...llmRunHooks(host.storage, run.id),
      })
      if (isErr(turn)) return turn.error
      if (!host.currentCoordinator(run.id, task)) return null
      host.storage.transaction(() => {
        if (!settles(OnStep.Answer())) return
        host.storage.message(run.id, run.coordinatorId, 'coordinator', turn.value, next.id)
        host.storage.event(run.id, 'coordinator.reply', 'The coordinator replied.')
      })
      return null
    } catch (error) {
      return { kind: 'threw', error }
    }
  }
  const runTurn = async (signal: AbortSignal) => {
    try {
      const failed = await ask(signal)
      if (failed === null || !host.currentCoordinator(run.id, task)) return
      const cause = coordinatorFailureCause(failed, profiles)
      const why =
        failed.kind === 'over_budget'
          ? 'This scan’s budget is used up, so the coordinator cannot answer.'
          : 'The coordinator could not reach the model.'
      host.storage.transaction(() => {
        if (!settles(OnStep.Fail())) return
        host.storage.message(
          run.id,
          run.coordinatorId,
          'kovo',
          `${why} Review the workflow for current progress.`,
          next.id,
        )
        host.storage.event(
          run.id,
          'coordinator.unavailable',
          'The coordinator could not complete its reply.',
          cause,
        )
      })
    } finally {
      host.coordinator.delete(run.id)
    }
  }

  if (host.spawnRunTask) {
    host.spawnRunTask(run.id, 'coordinator', runTurn, { controller })
  } else {
    void runTurn(controller.signal)
  }
}
