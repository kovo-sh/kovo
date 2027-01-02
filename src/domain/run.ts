/** Run command union, run/worker lifecycle states, and run phase predicates. */
import { z } from 'zod'
import { approvalPolicies } from './approval.ts'
import {
  goalText,
  id,
  maxBudgetRequests,
  maxRpsPerOriginCeiling,
  maxScopeHosts,
  runLabelText,
} from './primitives.ts'
import { addCandidate } from './project-inputs.ts'
import { boardHandlePattern, boardMessageKinds, maxBoardBodyLength } from './swarm-board.ts'

const boardHandle = z
  .string()
  .trim()
  .min(2)
  .max(25)
  .transform(value => value.replace(/^@+/, '').toLowerCase())
  .refine(
    value => boardHandlePattern.test(value),
    'Use a lowercase handle such as coordinator or bola.',
  )
const boardBody = z.string().trim().min(1).max(maxBoardBodyLength)
const boardMentions = z.array(boardHandle).max(8)

const commandBase = z.object({ requestId: id, runId: id })
export const runCommand = z.discriminatedUnion('action', [
  commandBase.extend({ action: z.literal('discover'), consent: z.literal(true) }),
  commandBase.extend({
    action: z.literal('scope'),
    assetIds: z.array(id).max(maxScopeHosts),
    expectedScopeRevision: z.number().int().nonnegative(),
    consent: z.literal(true),
    saveProject: z.boolean().optional(),
    capabilityTier: z.union([z.literal(0), z.literal(1), z.literal(2), z.literal(3)]).optional(),
    approvalPolicy: z.enum(approvalPolicies).optional(),
    approvedPersonaIds: z.array(id).max(32).optional(),
    budgetUsd: z.number().min(0.1).max(500).optional(),
    budgetRequests: z.number().int().min(0).max(maxBudgetRequests).optional(),
    maxRpsPerOrigin: z.number().int().min(1).max(maxRpsPerOriginCeiling).optional(),
  }),
  commandBase.extend({ action: z.literal('candidate'), candidate: addCandidate }),
  commandBase.extend({ action: z.literal('revise'), goal: goalText }),
  commandBase.extend({ action: z.literal('message'), message: goalText }),
  commandBase.extend({
    action: z.literal('board_post'),
    body: boardBody,
    mentions: boardMentions.optional(),
    kind: z.enum(boardMessageKinds).optional(),
    replyToSeq: z.number().int().positive().optional(),
  }),
  commandBase.extend({ action: z.literal('retire_member'), handle: boardHandle }),
  commandBase.extend({
    action: z.literal('inject_hint'),
    hint: goalText,
    targetAssetId: id.optional(),
  }),
  commandBase.extend({
    action: z.literal('set_approval_policy'),
    approvalPolicy: z.enum(approvalPolicies),
  }),
  commandBase.extend({ action: z.literal('rename_run'), label: runLabelText }),
  commandBase.extend({ action: z.literal('cancel_step'), stepId: id }),
  commandBase.extend({
    action: z.literal('raise_budget'),
    budgetUsd: z.number().min(0.1).max(500).optional(),
    budgetRequests: z.number().int().min(0).max(maxBudgetRequests).optional(),
    maxRpsPerOrigin: z.number().int().min(1).max(maxRpsPerOriginCeiling).optional(),
    resume: z.boolean().default(false),
  }),
  commandBase.extend({ action: z.literal('retest_finding'), findingId: id }),
  ...(['pause', 'stop', 'resume'] as const).map(action =>
    commandBase.extend({ action: z.literal(action) }),
  ),
])

export type RunCommand = z.output<typeof runCommand>
export type Phase =
  | 'consent'
  | 'discovery'
  | 'review'
  | 'threat_model'
  | 'investigation'
  | 'verification'
  | 'complete'
export type RunStatus =
  | 'waiting'
  | 'running'
  | 'paused'
  | 'budget_paused'
  | 'stopped'
  | 'failed'
  | 'complete'
export type WorkerPhase =
  | 'discovery'
  | 'threat_model'
  | 'investigation'
  | 'verification'
  | 'retest'
  | 'patch_trial'
/** The check of the user's fix, and the trial of a patch Kovo proposes: both also run on a completed run. */
export const isFixTrial = (phase: string): boolean => phase === 'retest' || phase === 'patch_trial'
export type WorkerStatus =
  | 'queued'
  | 'running'
  | 'paused'
  | 'waiting_approval'
  | 'complete'
  | 'canceled'
  | 'failed'

export function workerHistory(
  run: { goalRevision: number; scopeRevision: number; approved: readonly string[] },
  workers: readonly {
    id: string
    assetId: string | null
    phase: WorkerPhase
    goalRevision: number
    scopeRevision: number
  }[],
) {
  const approved = new Set(run.approved)
  const history = new Map<string, string>()
  for (const worker of workers) {
    if (worker.phase === 'discovery') continue
    if (worker.goalRevision !== run.goalRevision) {
      history.set(worker.id, `Earlier goal · Revision ${worker.goalRevision}`)
    } else if (worker.assetId && run.scopeRevision > 0 && !approved.has(worker.assetId)) {
      history.set(worker.id, 'Host removed from scope')
    }
  }
  return history
}

export function canReviewScope(phase: Phase, status: RunStatus) {
  return phase === 'review'
    ? status === 'waiting'
    : ['threat_model', 'investigation', 'verification'].includes(phase) &&
        status !== 'complete' &&
        status !== 'failed' &&
        status !== 'stopped'
}

/**
 * Discovery consent ("Approve & start" on a fresh run) is accepted exactly while the run waits in
 * the consent phase — the same guard the server's `discover` command enforces. Scope edits stay on
 * `canReviewScope` (which deliberately excludes the consent phase).
 */
export function canApproveDiscovery(phase: Phase, status: RunStatus) {
  return phase === 'consent' && status === 'waiting'
}
