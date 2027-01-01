/** RPC handlers of the project Schedule & Alerts panel, and the scan start the scheduler uses (`src/actions-schedules.ts`). */
import { randomUUID } from 'node:crypto'
import { newRun } from '../../../domain.ts'
import { computeNextRunAt, type ProjectScheduler } from '../../scheduler/project-scheduler.ts'
import type { SlackPostOutcome } from '../../scheduler/slack-delta-alert.ts'
import {
  latestLiveRunId,
  parseSlackWebhookUrl,
  readProjectSchedule,
  saveProjectSchedule,
  type ProjectSchedule,
  type ScheduleTiming,
} from '../../storage/repos/schedules.ts'
import type { ActionContext } from '../action-context.ts'
import { runControlsRpc } from './run-controls.ts'
import { runsRpc } from './runs.ts'

/** What the browser sees: the webhook URL is a secret, so only its host is shown. */
export type ProjectScheduleView = Omit<
  ProjectSchedule,
  'projectId' | 'slackWebhookUrl' | 'lastAlertRunId'
> & {
  readonly webhook: { readonly kind: 'none' } | { readonly kind: 'saved'; readonly host: string }
}

export interface SaveScheduleInput extends ScheduleTiming {
  readonly projectId: string
  readonly enabled: boolean
  readonly webhook:
    | { readonly kind: 'keep' }
    | { readonly kind: 'remove' }
    | { readonly kind: 'replace'; readonly url: string }
}

const FIRST_SCAN_GOAL =
  'Map endpoints, API routes, and client bundles, and verify read-only exposures without state-changing requests.'

/**
 * A scheduled scan repeats the settings of the project's latest scan; a project without one gets a read-only scan with
 * the default limits. Nobody is watching it, so the "run every write without asking" policy (`yolo`) becomes Auto-Review;
 * Manual Approval (`strict`) is kept. Its scope is the hosts the operator approved in Inventory.
 */
async function launchScheduledScan(
  ctx: ActionContext,
  projectId: string,
): Promise<{ runId: string }> {
  const db = ctx.store()
  const { defaultScope } = db.project(projectId)
  if (defaultScope.length === 0) {
    throw new Error('Approve at least one host in Inventory before scheduling scans.')
  }
  const latest = latestLiveRunId(db.client, projectId)
  const preset =
    latest === null
      ? { goal: FIRST_SCAN_GOAL, capabilityTier: 1, approvalPolicy: 'auto_review' }
      : runControlsRpc.getRunRerunPreset(ctx, { runId: latest })
  const input = newRun.parse({
    ...preset,
    projectId,
    requestId: randomUUID(),
    approvalPolicy: preset.approvalPolicy === 'yolo' ? 'auto_review' : preset.approvalPolicy,
  })
  const { id: runId, reviewError } = await runsRpc.createRun(ctx, input)
  if (reviewError !== null)
    throw new Error(`Run ${runId} did not reach scope review: ${reviewError}`)
  const run = db.run(runId)
  const approved = new Set(defaultScope)
  await runsRpc.commandRun(ctx, {
    action: 'scope',
    requestId: randomUUID(),
    runId,
    assetIds: run.candidates.filter(asset => approved.has(asset.origin)).map(asset => asset.id),
    expectedScopeRevision: run.scopeRevision,
    consent: true,
  })
  return { runId }
}

/** The runtime's scheduler, started on first use. */
export function projectSchedulerOf(ctx: ActionContext): ProjectScheduler {
  return ctx
    .execution()
    .runtime.startProjectScheduler(projectId => launchScheduledScan(ctx, projectId))
}

function getSchedule({ store }: ActionContext, data: { projectId: string }): ProjectScheduleView {
  const db = store()
  db.project(data.projectId) // an unknown project throws
  const {
    projectId: _projectId,
    lastAlertRunId: _lastAlertRunId,
    slackWebhookUrl,
    ...schedule
  } = readProjectSchedule(db.client, data.projectId)
  return {
    ...schedule,
    webhook:
      slackWebhookUrl === null
        ? { kind: 'none' }
        : { kind: 'saved', host: new URL(slackWebhookUrl).host },
  }
}

function saveSchedule(ctx: ActionContext, data: SaveScheduleInput): ProjectScheduleView {
  const db = ctx.store()
  db.project(data.projectId)
  const { webhook, ...settings } = data
  const stored = readProjectSchedule(db.client, data.projectId)
  const sameSlots =
    stored.enabled &&
    stored.cadence === data.cadence &&
    stored.utcHour === data.utcHour &&
    stored.utcDayOfWeek === data.utcDayOfWeek
  const slackWebhookUrl =
    webhook.kind === 'replace'
      ? parseSlackWebhookUrl(webhook.url, projectSchedulerOf(ctx).webhookPolicy)
      : webhook.kind === 'keep'
        ? stored.slackWebhookUrl
        : null
  // A slot that is already due (the project was busy) survives an edit that leaves the timing alone.
  const nextRunAt = sameSlots ? stored.nextRunAt : computeNextRunAt(data, Date.now())
  saveProjectSchedule(db.client, {
    ...settings,
    slackWebhookUrl,
    nextRunAt: data.enabled ? nextRunAt : null,
  })
  return getSchedule(ctx, data)
}

function runScheduleNow(
  ctx: ActionContext,
  data: { projectId: string },
): Promise<{ readonly runId: string }> {
  ctx.store().project(data.projectId)
  return projectSchedulerOf(ctx).runNow(data.projectId)
}

function sendTestAlert(ctx: ActionContext, data: { projectId: string }): Promise<SlackPostOutcome> {
  ctx.store().project(data.projectId)
  return projectSchedulerOf(ctx).sendTestAlert(data.projectId)
}

/** Handler table backing the server functions; each entry is `(ctx: ActionContext, data)`. */
export const schedulesRpc = Object.freeze({
  getSchedule,
  saveSchedule,
  runScheduleNow,
  sendTestAlert,
})
