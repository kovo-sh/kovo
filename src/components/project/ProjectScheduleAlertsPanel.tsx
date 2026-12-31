import { Link } from '@tanstack/react-router'
import { useState } from 'react'
import {
  runScheduleNowAction,
  saveProjectScheduleAction,
  sendTestAlertAction,
  type ProjectScheduleView,
  type SaveScheduleInput,
} from '../../actions-schedules.ts'
import { FormError, useAction } from '../common.tsx'
import { useServerDraft } from '../settings/useServerDraft.ts'
import { Badge } from '../ui/badge.tsx'
import { Button } from '../ui/button.tsx'
import { Card, CardBody, CardFooter, CardHeader } from '../ui/card.tsx'
import { Checkbox } from '../ui/checkbox.tsx'
import { Input, NativeSelect } from '../ui/input.tsx'

interface Props {
  projectId: string
  schedule: ProjectScheduleView
}

const WEEKDAYS = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday']
const HOURS = Array.from({ length: 24 }, (_, hour) => hour)
const FIELD_LABEL = 'grid gap-1 text-[12px] font-medium text-fg-muted'

type Timing = Pick<SaveScheduleInput, 'enabled' | 'cadence' | 'utcHour' | 'utcDayOfWeek'>

const sameTiming = (a: Timing, b: Timing): boolean =>
  a.enabled === b.enabled &&
  a.cadence === b.cadence &&
  a.utcHour === b.utcHour &&
  a.utcDayOfWeek === b.utcDayOfWeek

/** Always UTC, like the schedule itself, so the server and the browser render the same text. */
const formatUtc = (at: number): string =>
  `${new Date(at).toISOString().slice(0, 16).replace('T', ' ')} UTC`

function AlertBadge({ alert }: { alert: ProjectScheduleView['lastAlert'] }) {
  switch (alert.kind) {
    case 'none':
      return <Badge variant="neutral">No alert sent yet</Badge>
    case 'ok':
      return <Badge variant="ok">{`Last alert delivered ${formatUtc(alert.at)}`}</Badge>
    case 'failed':
      return <Badge variant="danger">{`Last alert failed ${formatUtc(alert.at)}`}</Badge>
  }
}

export function ProjectScheduleAlertsPanel({ projectId, schedule }: Props) {
  const { enabled, cadence, utcHour, utcDayOfWeek, webhook, lastAlert } = schedule
  const [timing, setTiming, timingMeta] = useServerDraft<Timing>(
    { enabled, cadence, utcHour, utcDayOfWeek },
    { equals: sameTiming },
  )
  const [webhookUrl, setWebhookUrl] = useState('')
  const [notice, setNotice] = useState('')
  const action = useAction()
  const newUrl = webhookUrl.trim()
  const unsaved = timingMeta.dirty || newUrl !== ''
  const edit = (change: Partial<Timing>) => setTiming(prev => ({ ...prev, ...change }))

  function submit<T>(run: () => Promise<T>, noticeOf: (result: T) => string) {
    setNotice('')
    void action.submit(run, result => setNotice(noticeOf(result)))
  }

  function save(webhookChange: SaveScheduleInput['webhook']) {
    submit(
      async () => {
        await saveProjectScheduleAction({ data: { projectId, ...timing, webhook: webhookChange } })
        setWebhookUrl('')
      },
      () => 'Schedule and alerts saved.',
    )
  }

  return (
    <section className="mt-[22px]" aria-label="Schedule and alerts">
      <Card className="overflow-hidden border-line">
        <form
          onSubmit={event => {
            event.preventDefault()
            save(newUrl === '' ? { kind: 'keep' } : { kind: 'replace', url: newUrl })
          }}
        >
          <CardHeader className="flex-wrap items-center py-2.5">
            <h2 className="m-0 text-[13px] font-semibold text-fg">Schedule &amp; Alerts</h2>
            <span className="text-[12px] tabular-nums text-fg-subtle" data-slot="schedule-next-run">
              {schedule.nextRunAt === null
                ? 'No scan scheduled'
                : `Next scan ${formatUtc(schedule.nextRunAt)}`}
            </span>
          </CardHeader>
          <CardBody className="grid gap-3 py-3.5">
            <p className="m-0 text-[12px] text-fg-subtle">
              Scans the approved hosts with the settings of the latest run. Risky writes always wait
              for approval.
            </p>
            <label className="inline-flex cursor-pointer select-none items-center gap-[7px] text-[12.5px] font-normal text-fg-muted">
              <Checkbox
                checked={timing.enabled}
                disabled={action.pending}
                aria-label="Run scans on a schedule"
                onCheckedChange={checked => edit({ enabled: Boolean(checked) })}
              />
              <span>Run scans on a schedule</span>
            </label>
            <div className="grid grid-cols-1 items-start gap-2.5 sm:grid-cols-3">
              <label className={FIELD_LABEL}>
                Repeat
                <NativeSelect
                  className="w-full"
                  name="cadence"
                  value={timing.cadence}
                  disabled={action.pending}
                  onChange={e =>
                    edit({ cadence: e.target.value === 'weekly' ? 'weekly' : 'daily' })
                  }
                >
                  <option value="daily">Daily</option>
                  <option value="weekly">Weekly</option>
                </NativeSelect>
              </label>
              {timing.cadence === 'weekly' && (
                <label className={FIELD_LABEL}>
                  Day (UTC)
                  <NativeSelect
                    className="w-full"
                    name="utcDayOfWeek"
                    value={timing.utcDayOfWeek}
                    disabled={action.pending}
                    onChange={e => edit({ utcDayOfWeek: Number(e.target.value) })}
                  >
                    {WEEKDAYS.map((day, index) => (
                      <option key={day} value={index}>
                        {day}
                      </option>
                    ))}
                  </NativeSelect>
                </label>
              )}
              <label className={FIELD_LABEL}>
                Hour (UTC)
                <NativeSelect
                  className="w-full tabular-nums"
                  name="utcHour"
                  value={timing.utcHour}
                  disabled={action.pending}
                  onChange={e => edit({ utcHour: Number(e.target.value) })}
                >
                  {HOURS.map(hour => (
                    <option key={hour} value={hour}>{`${String(hour).padStart(2, '0')}:00`}</option>
                  ))}
                </NativeSelect>
              </label>
            </div>
            <label className={FIELD_LABEL}>
              Slack webhook URL
              <Input
                className="w-full font-mono text-[12px]"
                name="slackWebhookUrl"
                type="password"
                autoComplete="off"
                value={webhookUrl}
                disabled={action.pending}
                onChange={e => setWebhookUrl(e.target.value)}
                placeholder={
                  webhook.kind === 'saved'
                    ? `Saved (${webhook.host}). Paste a new URL to replace it.`
                    : 'https://hooks.slack.com/services/…'
                }
              />
            </label>
            <div className="flex min-w-0 flex-wrap items-center gap-2" data-slot="schedule-alert">
              <AlertBadge alert={lastAlert} />
              {webhook.kind === 'saved' && (
                <Button
                  type="button"
                  variant="ghost"
                  disabled={action.pending}
                  onClick={() => save({ kind: 'remove' })}
                >
                  Remove webhook
                </Button>
              )}
              {schedule.lastRunId !== null && schedule.lastRunAt !== null && (
                <Link
                  to="/runs/$runId"
                  params={{ runId: schedule.lastRunId }}
                  className="text-[12px] font-medium tabular-nums text-fg-muted no-underline transition-colors hover:text-fg"
                >
                  {`Last scheduled scan ${formatUtc(schedule.lastRunAt)}`}
                </Link>
              )}
            </div>
            {lastAlert.kind === 'failed' && (
              <p className="m-0 text-[12px] text-danger [overflow-wrap:anywhere]">
                {lastAlert.error}
              </p>
            )}
            {schedule.lastRunError !== null && (
              <p className="m-0 text-[12px] text-danger [overflow-wrap:anywhere]">
                {`The last scheduled scan did not start: ${schedule.lastRunError}`}
              </p>
            )}
            {notice && (
              <p role="status" className="m-0 text-[12.5px] text-fg-muted">
                {notice}
              </p>
            )}
            <FormError error={action.error} />
          </CardBody>
          <CardFooter className="flex-wrap">
            <Button
              type="button"
              variant="outline"
              disabled={action.pending}
              onClick={() =>
                submit(
                  () => runScheduleNowAction({ data: { projectId } }),
                  () => 'Scan started.',
                )
              }
            >
              Run now
            </Button>
            <Button
              type="button"
              variant="outline"
              disabled={action.pending || webhook.kind === 'none' || newUrl !== ''}
              title={
                webhook.kind === 'none' || newUrl !== '' ? 'Save the webhook URL first.' : undefined
              }
              onClick={() =>
                submit(
                  () => sendTestAlertAction({ data: { projectId } }),
                  outcome =>
                    outcome.kind === 'ok'
                      ? 'Test alert delivered.'
                      : 'Test alert was not delivered.',
                )
              }
            >
              Send Test Alert
            </Button>
            <Button type="submit" variant="outline" disabled={action.pending || !unsaved}>
              Save
            </Button>
          </CardFooter>
        </form>
      </Card>
    </section>
  )
}
