/**
 * Per-project scan schedules, their Slack webhook, and the run rows the scheduler and the run-over-run alert read.
 * The webhook URL is a secret: it leaves this module only for the delivery itself, never for a log or an API answer.
 */
import type { DatabaseSync } from 'node:sqlite'
import type { Finding } from '../../../domain.ts'
import { isCurrentGoalRevisionFinding } from '../../../findings-view.ts'
import { ACTIVELY_EXECUTING_RUN_STATUSES, isTerminalRunStatus } from '../../../shared/run-status.ts'
import { ensureProjectSchedulesSchema } from '../store-facade-migrations-schedules.ts'
import { COUNTED_FINDING_FILTER } from './telemetry-settings.ts'

export type ScheduleCadence = 'daily' | 'weekly'

export interface ScheduleTiming {
  readonly cadence: ScheduleCadence
  /** 0..23, UTC. */
  readonly utcHour: number
  /** 0 (Sunday) .. 6, UTC. Used by the weekly cadence only. */
  readonly utcDayOfWeek: number
}

export type AlertDelivery =
  | { readonly kind: 'none' }
  | { readonly kind: 'ok'; readonly at: number }
  | { readonly kind: 'failed'; readonly at: number; readonly error: string }

export interface ProjectSchedule extends ScheduleTiming {
  readonly projectId: string
  readonly enabled: boolean
  readonly slackWebhookUrl: string | null
  readonly lastRunId: string | null
  readonly lastRunAt: number | null
  /** Why the latest start failed; `null` once a run starts. */
  readonly lastRunError: string | null
  readonly nextRunAt: number | null
  /** The run whose alert is settled. A `lastRunId` that differs from it still owes one. */
  readonly lastAlertRunId: string | null
  readonly lastAlert: AlertDelivery
}

export interface WebhookUrlPolicy {
  /** Test servers only: also accept `http://127.0.0.1` and `http://localhost`. */
  readonly allowLoopback: boolean
}

/** The webhook URL in canonical form. Errors never repeat the input, which may hold a live secret. */
export function parseSlackWebhookUrl(raw: string, { allowLoopback }: WebhookUrlPolicy): string {
  const url = URL.parse(raw.trim())
  if (!url) throw new Error('Slack webhook URL is not a valid URL.')
  const isTestLoopback =
    allowLoopback &&
    url.protocol === 'http:' &&
    (url.hostname === '127.0.0.1' || url.hostname === 'localhost')
  if (url.protocol !== 'https:' && !isTestLoopback) {
    throw new Error('Slack webhook URL must start with https://.')
  }
  if (url.username || url.password) {
    throw new Error('Slack webhook URL must not contain a username or password.')
  }
  return url.href
}

const nullableNumber = (value: unknown): number | null => (value === null ? null : Number(value))
const nullableText = (value: unknown): string | null => (value === null ? null : String(value))

function alertDeliveryOf(row: Record<string, unknown>): AlertDelivery {
  const at = Number(row.last_alert_at)
  if (row.last_alert_status === 'ok') return { kind: 'ok', at }
  if (row.last_alert_status === 'failed') {
    return { kind: 'failed', at, error: nullableText(row.last_alert_error) ?? 'Unknown error' }
  }
  return { kind: 'none' }
}

function scheduleOf(row: Record<string, unknown>): ProjectSchedule {
  return {
    projectId: String(row.project_id),
    enabled: row.enabled === 1,
    cadence: row.cadence === 'weekly' ? 'weekly' : 'daily',
    utcHour: Number(row.utc_hour),
    utcDayOfWeek: Number(row.utc_day_of_week),
    slackWebhookUrl: nullableText(row.slack_webhook_url),
    lastRunId: nullableText(row.last_run_id),
    lastRunAt: nullableNumber(row.last_run_at),
    lastRunError: nullableText(row.last_run_error),
    nextRunAt: nullableNumber(row.next_run_at),
    lastAlertRunId: nullableText(row.last_alert_run_id),
    lastAlert: alertDeliveryOf(row),
  }
}

/** The stored schedule, or the disabled default of a project that never saved one. */
export function readProjectSchedule(client: DatabaseSync, projectId: string): ProjectSchedule {
  ensureProjectSchedulesSchema(client)
  const row = client.prepare('SELECT * FROM project_schedules WHERE project_id = ?').get(projectId)
  if (row) return scheduleOf(row)
  return {
    projectId,
    enabled: false,
    cadence: 'daily',
    utcHour: 2,
    utcDayOfWeek: 1,
    slackWebhookUrl: null,
    lastRunId: null,
    lastRunAt: null,
    lastRunError: null,
    nextRunAt: null,
    lastAlertRunId: null,
    lastAlert: { kind: 'none' },
  }
}

export function listProjectSchedules(client: DatabaseSync): ProjectSchedule[] {
  ensureProjectSchedulesSchema(client)
  return client.prepare('SELECT * FROM project_schedules ORDER BY project_id').all().map(scheduleOf)
}

export type ScheduleSettings = Pick<
  ProjectSchedule,
  'projectId' | 'enabled' | 'cadence' | 'utcHour' | 'utcDayOfWeek' | 'slackWebhookUrl' | 'nextRunAt'
>

/** Save the operator's settings; run and alert history stays as it is. */
export function saveProjectSchedule(client: DatabaseSync, settings: ScheduleSettings): void {
  ensureProjectSchedulesSchema(client)
  client
    .prepare(
      `INSERT INTO project_schedules
         (project_id, enabled, cadence, utc_hour, utc_day_of_week, slack_webhook_url, next_run_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT (project_id) DO UPDATE SET
         enabled = excluded.enabled, cadence = excluded.cadence, utc_hour = excluded.utc_hour,
         utc_day_of_week = excluded.utc_day_of_week, slack_webhook_url = excluded.slack_webhook_url,
         next_run_at = excluded.next_run_at, updated_at = excluded.updated_at`,
    )
    .run(
      settings.projectId,
      settings.enabled ? 1 : 0,
      settings.cadence,
      settings.utcHour,
      settings.utcDayOfWeek,
      settings.slackWebhookUrl,
      settings.nextRunAt,
      Date.now(),
    )
}

/** The row "Run now" and the test alert write their outcome to, for a project that never saved a schedule. */
function ensureRow(client: DatabaseSync, projectId: string): void {
  ensureProjectSchedulesSchema(client)
  client
    .prepare('INSERT OR IGNORE INTO project_schedules (project_id, updated_at) VALUES (?, ?)')
    .run(projectId, Date.now())
}

/** Move to the next slot BEFORE the scan starts, so a crash or a failed start never repeats the same slot. */
export function claimScheduleSlot(
  client: DatabaseSync,
  projectId: string,
  slot: { readonly startedAt: number; readonly nextRunAt: number | null },
): void {
  ensureRow(client, projectId)
  client
    .prepare(
      'UPDATE project_schedules SET last_run_at = ?, next_run_at = ?, updated_at = ? WHERE project_id = ?',
    )
    .run(slot.startedAt, slot.nextRunAt, Date.now(), projectId)
}

export type ScheduledStart =
  | { readonly kind: 'started'; readonly runId: string }
  | { readonly kind: 'failed'; readonly error: string }

export function recordScheduledStart(
  client: DatabaseSync,
  projectId: string,
  start: ScheduledStart,
): void {
  ensureRow(client, projectId)
  if (start.kind === 'started') {
    client
      .prepare(
        'UPDATE project_schedules SET last_run_id = ?, last_run_error = NULL, updated_at = ? WHERE project_id = ?',
      )
      .run(start.runId, Date.now(), projectId)
    return
  }
  client
    .prepare('UPDATE project_schedules SET last_run_error = ?, updated_at = ? WHERE project_id = ?')
    .run(start.error, Date.now(), projectId)
}

/** The run owes no alert any more: it was sent, it failed for good, or there was nothing to send. */
export function settleRunAlert(client: DatabaseSync, projectId: string, runId: string): void {
  ensureRow(client, projectId)
  client
    .prepare(
      'UPDATE project_schedules SET last_alert_run_id = ?, updated_at = ? WHERE project_id = ?',
    )
    .run(runId, Date.now(), projectId)
}

export function recordAlertDelivery(
  client: DatabaseSync,
  projectId: string,
  delivery: Exclude<AlertDelivery, { kind: 'none' }>,
): void {
  ensureRow(client, projectId)
  client
    .prepare(
      `UPDATE project_schedules SET last_alert_at = ?, last_alert_status = ?, last_alert_error = ?, updated_at = ?
       WHERE project_id = ?`,
    )
    .run(
      delivery.at,
      delivery.kind,
      delivery.kind === 'failed' ? delivery.error : null,
      Date.now(),
      projectId,
    )
}

/** True while any run of the project, scheduled or not, is executing. */
export function projectHasExecutingRun(client: DatabaseSync, projectId: string): boolean {
  const marks = ACTIVELY_EXECUTING_RUN_STATUSES.map(() => '?').join(', ')
  return (
    client
      .prepare(`SELECT 1 FROM runs WHERE project_id = ? AND status IN (${marks}) LIMIT 1`)
      .get(projectId, ...ACTIVELY_EXECUTING_RUN_STATUSES) !== undefined
  )
}

export function projectName(client: DatabaseSync, projectId: string): string {
  const row = client.prepare('SELECT name FROM projects WHERE id = ?').get(projectId)
  if (!row) throw new Error('Project not found.')
  return String(row.name)
}

/** The project's newest live scan; its settings are what a scheduled scan repeats. */
export function latestLiveRunId(client: DatabaseSync, projectId: string): string | null {
  const row = client
    .prepare(
      `SELECT id FROM runs WHERE project_id = ? AND source_mode = 'public' ORDER BY created_at DESC, rowid DESC LIMIT 1`,
    )
    .get(projectId)
  return row ? String(row.id) : null
}

export type ScheduledRunState = 'open' | 'complete' | 'ended_incomplete' | 'deleted'

export function scheduledRunState(client: DatabaseSync, runId: string): ScheduledRunState {
  const row = client.prepare('SELECT status FROM runs WHERE id = ?').get(runId)
  if (!row) return 'deleted'
  const status = String(row.status)
  if (status === 'complete') return 'complete'
  return isTerminalRunStatus(status) ? 'ended_incomplete' : 'open'
}

/** The project's newest completed run that started before `runId`. */
export function previousCompletedRunId(client: DatabaseSync, runId: string): string | null {
  const row = client
    .prepare(
      `SELECT prev.id FROM runs cur JOIN runs prev ON prev.project_id = cur.project_id AND prev.id <> cur.id
       WHERE cur.id = ? AND prev.status = 'complete'
         AND (prev.created_at < cur.created_at OR (prev.created_at = cur.created_at AND prev.rowid < cur.rowid))
       ORDER BY prev.created_at DESC, prev.rowid DESC LIMIT 1`,
    )
    .get(runId)
  return row ? String(row.id) : null
}

/** A confirmed finding row: the persisted fingerprint (`null` on rows older than it) and the finding itself. */
export interface ConfirmedFindingRow {
  readonly fingerprintHash: string | null
  readonly finding: Finding
}

/** The confirmed findings the run page and the reports count: none of an earlier goal revision of the run. */
export function confirmedFindingRows(client: DatabaseSync, runId: string): ConfirmedFindingRow[] {
  const run = client.prepare('SELECT goal_revision FROM runs WHERE id = ?').get(runId)
  const runGoalRevision = nullableNumber(run?.goal_revision)
  return client
    .prepare(
      `SELECT fingerprint_hash, finding, goal_revision FROM findings
       WHERE run_id = ? AND status = 'confirmed' AND ${COUNTED_FINDING_FILTER} ORDER BY id`,
    )
    .all(runId)
    .filter(row =>
      isCurrentGoalRevisionFinding(
        { goalRevision: nullableNumber(row.goal_revision) },
        runGoalRevision,
      ),
    )
    .map(row => ({
      fingerprintHash: nullableText(row.fingerprint_hash),
      finding: JSON.parse(String(row.finding)) as Finding,
    }))
}
