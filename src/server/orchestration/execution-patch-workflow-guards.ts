/**
 * Guards for the on-demand verified patch workflow (`execution-patch-workflow.ts`):
 *   - repo resolution that strips the `/repos/` mount prefix from the project's first mounted repo;
 *   - a per-`${runId}:${findingId}` single-flight so duplicate clicks share one in-flight workflow;
 *   - the plain reason of a patch the run's budget no longer pays for;
 *   - fail-closed Gate-6 setup failure handling (event, orphaned retest assignment released, proposal withheld).
 */
import type { ClaimHandle } from '../assignment-claim.ts'
import type { PatchProposalStatus } from '../../domain.ts'
import { LlmCallOverBudgetError } from '../runtime/llm/provider.ts'
import { OnWorker } from '../storage/assignment-machine.ts'
import type { Run, Store } from '../store.ts'

export const GATE6_SETUP_FAILED_EVENT = 'remediation.gate6_setup_failed'

/** Explicit override > the finding's cited repo > the project's first mounted repo (mount prefix stripped). */
export function resolvePatchWorkflowRepo(
  repoOverride: string | undefined,
  citedRepo: string | undefined,
  mountedRepos: readonly string[],
): string {
  const repo = repoOverride?.trim() || citedRepo || mountedRepos[0]?.replace(/^\/repos\//, '')
  if (!repo) throw new Error('No mounted source repository found for this project.')
  return repo
}

/**
 * In-flight workflows keyed by `${runId}:${findingId}`. Each entry is removed in `finally` once its promise settles,
 * so the map only ever holds currently running workflows.
 */
const inFlightPatchWorkflows = new Map<string, Promise<unknown>>()

/** Return the in-flight promise for `runId`/`findingId` when one exists; otherwise start `start()` and track it. */
export function runPatchWorkflowSingleFlight<T>(
  runId: string,
  findingId: string,
  start: () => Promise<T>,
): Promise<T> {
  const key = `${runId}:${findingId}`
  const existing = inFlightPatchWorkflows.get(key)
  if (existing) return existing as Promise<T>
  const pending = (async () => {
    try {
      return await start()
    } finally {
      inFlightPatchWorkflows.delete(key)
    }
  })()
  inFlightPatchWorkflows.set(key, pending)
  return pending
}

type RunMoney = Pick<Run, 'budgetUsd' | 'spentUsd' | 'reservedUsd'>

function usedUpReason({ budgetUsd, spentUsd, reservedUsd }: RunMoney): string {
  const leftUsd = budgetUsd - spentUsd - reservedUsd
  const of = `$${budgetUsd.toFixed(2)}`
  if (leftUsd <= 0) return `This scan’s budget is used up: nothing is left of its ${of}.`
  const left = leftUsd < 0.01 ? 'less than $0.01' : `$${leftUsd.toFixed(2)}`
  return `This scan’s budget is used up: ${left} of its ${of} is left, too little for a patch.`
}

/** The run's meter refused a model call of the patch: what is left of the budget does not pay for it. */
export class PatchOverBudgetError extends Error {
  /** The budget the refusal was made under; a raised one may pay for the patch. */
  readonly budgetUsd: number

  constructor(money: RunMoney, options: ErrorOptions) {
    super(usedUpReason(money), options)
    this.name = 'PatchOverBudgetError'
    this.budgetUsd = money.budgetUsd
  }
}

/** Name the meter's refusal in plain words; every other failure of a patch stays as it is. */
export function namePatchFailure(error: unknown, runNow: () => RunMoney): unknown {
  if (!(error instanceof LlmCallOverBudgetError)) return error
  return new PatchOverBudgetError(runNow(), { cause: error })
}

export interface Gate6SetupFailureInput {
  runId: string
  findingId: string
  error: unknown
  /** The claimed retest assignment, settled `failed` (null when the claim never happened). */
  claim: ClaimHandle | null
  /** The retest assignment row created before the failure; cancelled when it was never claimed. */
  queuedAssignmentId: string | null
}

export interface Gate6SetupFailureHost {
  storage: Pick<Store, 'sendWorker'>
  safeEvent: (
    runId: string,
    kind: string,
    message: string,
    detail?: Record<string, unknown>,
  ) => void
}

/** Surface a Gate-6 setup failure and release its retest assignment; returns the error text for the proposal. */
export function failGate6Setup(host: Gate6SetupFailureHost, input: Gate6SetupFailureInput): string {
  const error = input.error instanceof Error ? input.error.message : String(input.error)
  const outcome = `Patch Gate 6 setup failed: ${error}`
  if (input.claim) {
    input.claim.settle({ status: 'failed', outcome })
  } else if (input.queuedAssignmentId) {
    host.storage.sendWorker(input.queuedAssignmentId, OnWorker.Cancel(), { outcome })
  }
  host.safeEvent(input.runId, GATE6_SETUP_FAILED_EVENT, outcome, {
    findingId: input.findingId,
    assignmentId: input.claim?.assignmentId ?? input.queuedAssignmentId,
    error,
  })
  return error
}

/** A proposal whose Gate-6 lab setup failed is never certified: approved/draft drop to `withheld`. */
export function gate6SetupFailedStatus(status: PatchProposalStatus): PatchProposalStatus {
  return status === 'approved' || status === 'draft' ? 'withheld' : status
}
