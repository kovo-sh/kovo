/**
 * In-process scheduler of per-project scans. Once a minute it (1) sends the Slack alert of every scheduled run that
 * finished and (2) starts every due schedule whose project is idle. All state is in `project_schedules`, so a restart
 * picks up a missed slot (once) and an alert that was never sent.
 */
import type { DatabaseSync } from 'node:sqlite'
import { redact } from '../redact.ts'
import { assertNever } from '../../shared/run-status.ts'
import {
  claimScheduleSlot,
  listProjectSchedules,
  projectHasExecutingRun,
  readProjectSchedule,
  recordScheduledStart,
  scheduledRunState,
  settleRunAlert,
  type ProjectSchedule,
  type ScheduleTiming,
  type WebhookUrlPolicy,
} from '../storage/repos/schedules.ts'
import {
  sendRunDeltaAlert,
  sendTestAlert,
  type AlertContext,
  type LoadRedactionPolicy,
  type SlackPostOutcome,
} from './slack-delta-alert.ts'

const SCHEDULER_TICK_MS = 60_000
const HOUR_MS = 3_600_000
const DAY_MS = 24 * HOUR_MS

/** The first slot strictly after `nowMs`. */
export function computeNextRunAt(timing: ScheduleTiming, nowMs: number): number {
  const midnight = Math.floor(nowMs / DAY_MS) * DAY_MS
  const slotToday = midnight + timing.utcHour * HOUR_MS
  switch (timing.cadence) {
    case 'daily':
      return slotToday > nowMs ? slotToday : slotToday + DAY_MS
    case 'weekly': {
      const daysAhead = (timing.utcDayOfWeek - new Date(nowMs).getUTCDay() + 7) % 7
      const slot = slotToday + daysAhead * DAY_MS
      return slot > nowMs ? slot : slot + 7 * DAY_MS
    }
    default:
      return assertNever(timing.cadence)
  }
}

/** Create a scan of the project with its approved scope and start it. */
export type LaunchScan = (projectId: string) => Promise<{ readonly runId: string }>

export interface ProjectSchedulerDeps {
  readonly client: () => DatabaseSync
  readonly launchScan: LaunchScan
  /** `false` (an expired license, a tripped kill switch) pauses scans and alerts; no schedule is changed. */
  readonly isSchedulerEnabled: () => boolean
  readonly dashboardOrigin: () => string
  readonly webhookPolicy: WebhookUrlPolicy
  readonly redactionPolicy: LoadRedactionPolicy
  readonly now: () => number
}

const errorText = (error: unknown): string =>
  redact(error instanceof Error ? error.message : String(error))

export class ProjectScheduler {
  readonly webhookPolicy: WebhookUrlPolicy
  private readonly deps: ProjectSchedulerDeps
  private readonly shutdown = new AbortController()
  private readonly starting = new Set<string>()
  /** One settlement per project, so a pass and "Run now" never send the same alert twice. */
  private readonly settling = new Map<string, Promise<void>>()
  /** Work that still uses the store; `stop()` waits for it. */
  private readonly pending = new Set<Promise<unknown>>()
  private timer: NodeJS.Timeout | null = null
  private ticking: Promise<void> | null = null

  constructor(deps: ProjectSchedulerDeps) {
    this.deps = deps
    this.webhookPolicy = deps.webhookPolicy
  }

  start(): void {
    if (this.timer || this.shutdown.signal.aborted) return
    this.timer = setInterval(() => {
      this.tick().catch((error: unknown) => {
        console.warn(`[kovo] project scheduler pass failed: ${errorText(error)}`)
      })
    }, SCHEDULER_TICK_MS)
    this.timer.unref()
  }

  /** Stop the timer, cut a Slack POST in flight, and wait for work that still uses the store. */
  async stop(): Promise<void> {
    if (this.timer) clearInterval(this.timer)
    this.timer = null
    this.shutdown.abort()
    await Promise.allSettled(this.pending)
  }

  /** One pass. A pass that is still running is joined, never overlapped. */
  tick(): Promise<void> {
    this.ticking ??= this.track(this.pass()).finally(() => {
      this.ticking = null
    })
    return this.ticking
  }

  /** Start a scan now, whether or not the schedule is on. Its alert is sent like a scheduled run's. */
  async runNow(projectId: string): Promise<{ readonly runId: string }> {
    this.assertActive()
    if (this.isBusy(projectId)) throw new Error('A scan of this project is already running.')
    return this.track(this.launch(projectId))
  }

  async sendTestAlert(projectId: string): Promise<SlackPostOutcome> {
    this.assertActive()
    return this.track(sendTestAlert(projectId, this.alertContext()))
  }

  private isPaused(): boolean {
    return this.shutdown.signal.aborted || !this.deps.isSchedulerEnabled()
  }

  private assertActive(): void {
    if (this.isPaused()) {
      throw new Error(
        'Scheduled scans and alerts are paused: check the license and the kill switch.',
      )
    }
  }

  private isBusy(projectId: string): boolean {
    return this.starting.has(projectId) || projectHasExecutingRun(this.deps.client(), projectId)
  }

  private track<T>(work: Promise<T>): Promise<T> {
    this.pending.add(work)
    const forget = () => void this.pending.delete(work)
    work.then(forget, forget)
    return work
  }

  private alertContext(): AlertContext {
    return {
      client: this.deps.client(),
      dashboardOrigin: this.deps.dashboardOrigin(),
      webhookPolicy: this.webhookPolicy,
      redactionPolicy: this.deps.redactionPolicy,
      signal: this.shutdown.signal,
    }
  }

  private async pass(): Promise<void> {
    if (this.isPaused()) return
    for (const { projectId } of listProjectSchedules(this.deps.client())) {
      if (this.isPaused()) return
      // One project's failure never keeps the others from running.
      try {
        await this.settleFinishedRun(projectId)
        if (this.isPaused()) return
        await this.startIfDue(readProjectSchedule(this.deps.client(), projectId))
      } catch (error) {
        console.warn(`[kovo] schedule of project ${projectId} failed: ${errorText(error)}`)
      }
    }
  }

  /** A busy project keeps its slot, so the scan starts on the first pass after the other one ends. */
  private async startIfDue({ projectId, enabled, nextRunAt }: ProjectSchedule): Promise<void> {
    if (!enabled || nextRunAt === null || nextRunAt > this.deps.now()) return
    if (this.isBusy(projectId)) return
    await this.launch(projectId)
  }

  private async launch(projectId: string): Promise<{ readonly runId: string }> {
    const client = this.deps.client()
    this.starting.add(projectId)
    try {
      await this.settleFinishedRun(projectId)
      const schedule = readProjectSchedule(client, projectId)
      const startedAt = this.deps.now()
      claimScheduleSlot(client, projectId, {
        startedAt,
        nextRunAt: schedule.enabled ? computeNextRunAt(schedule, startedAt) : null,
      })
      const { runId } = await this.deps.launchScan(projectId)
      recordScheduledStart(client, projectId, { kind: 'started', runId })
      return { runId }
    } catch (error) {
      recordScheduledStart(client, projectId, { kind: 'failed', error: errorText(error) })
      throw error
    } finally {
      this.starting.delete(projectId)
    }
  }

  private settleFinishedRun(projectId: string): Promise<void> {
    const running = this.settling.get(projectId)
    if (running) return running
    const work = this.settleLastRun(projectId).finally(() => this.settling.delete(projectId))
    this.settling.set(projectId, work)
    return work
  }

  private async settleLastRun(projectId: string): Promise<void> {
    const client = this.deps.client()
    const schedule = readProjectSchedule(client, projectId)
    const { lastRunId: runId, slackWebhookUrl: webhookUrl } = schedule
    if (runId === null || runId === schedule.lastAlertRunId) return
    const state = scheduledRunState(client, runId)
    switch (state) {
      case 'open':
        return
      case 'complete': {
        if (webhookUrl !== null) {
          const sent = await sendRunDeltaAlert(this.alertContext(), {
            projectId,
            runId,
            webhookUrl,
          })
          // Nothing was posted: the run still owes its alert, and the next pass sends it.
          if (sent.kind === 'aborted' || sent.kind === 'withheld') return
        }
        settleRunAlert(client, projectId, runId)
        return
      }
      // A stopped or failed scan covered only part of the app: comparing it would report false fixes.
      case 'ended_incomplete':
      case 'deleted':
        settleRunAlert(client, projectId, runId)
        return
      default:
        assertNever(state)
    }
  }
}
