/**
 * The outbound Slack alert of a finished scheduled scan: compare its confirmed findings with the project's previous
 * completed run, build one Block Kit message, and POST it. A delivery failure is recorded on the schedule and returned;
 * it never throws into the scheduler and never touches the scan.
 */
import type { DatabaseSync } from 'node:sqlite'
import type { Finding } from '../../domain.ts'
import { chainFindingDedupKey, findingSeverityOrder } from '../../findings-view.ts'
import { assertNever } from '../../shared/run-status.ts'
import { egressFetch } from '../boundary/egress/gateway.ts'
import { EgressDeniedError } from '../boundary/egress/gateway-types.ts'
import {
  SLACK_ALERT_TOP_FINDINGS,
  SLACK_DELIVERY_TIMEOUT_MS,
  SLACK_HEADER_TEXT_MAX_CHARS,
  SLACK_SECTION_TEXT_MAX_CHARS,
} from '../core/budgets/run-safety-budgets-slack.ts'
import { RedactionUnavailableError } from '../core/result/stage-result.ts'
import { isZdrModeEnabled, redact, redactExportText, type RedactionPolicy } from '../redact.ts'
import {
  confirmedFindingRows,
  latestLiveRunId,
  parseSlackWebhookUrl,
  previousCompletedRunId,
  projectName,
  readProjectSchedule,
  recordAlertDelivery,
  type ConfirmedFindingRow,
  type WebhookUrlPolicy,
} from '../storage/repos/schedules.ts'

/** The policy the report exports of this run use. Throws `RedactionUnavailableError` when its secrets cannot be read. */
export type LoadRedactionPolicy = (run: {
  readonly id: string
  readonly projectId: string
}) => RedactionPolicy

export interface AlertContext {
  readonly client: DatabaseSync
  /** Origin of the dashboard, for the link to the run. */
  readonly dashboardOrigin: string
  readonly webhookPolicy: WebhookUrlPolicy
  readonly redactionPolicy: LoadRedactionPolicy
  /** Aborted on shutdown. */
  readonly signal: AbortSignal
}

// --- Delta ---

export type FindingDelta = {
  readonly baseline: 'first_completed_run' | 'previous_completed_run'
  readonly newConfirmed: readonly Finding[]
  readonly stillOpen: readonly Finding[]
  /** Confirmed in the previous run, absent from this one. Not a fix: only a retest verdict proves that. */
  readonly notReobserved: readonly Finding[]
}

/** The persisted `computeFindingFingerprint` hash; baseline checks and old rows have none and key by host and class. */
const fingerprintOf = ({ fingerprintHash, finding }: ConfirmedFindingRow): string =>
  fingerprintHash ?? chainFindingDedupKey(finding)

const byFingerprint = (rows: readonly ConfirmedFindingRow[]): Map<string, Finding> =>
  new Map(rows.map(row => [fingerprintOf(row), row.finding]))

/** `previous` is `null` when the project has no earlier completed run. */
export function computeFindingDelta(
  current: readonly ConfirmedFindingRow[],
  previous: readonly ConfirmedFindingRow[] | null,
): FindingDelta {
  const now = byFingerprint(current)
  const before = byFingerprint(previous ?? [])
  const pick = (from: Map<string, Finding>, keep: (fingerprint: string) => boolean): Finding[] =>
    [...from]
      .filter(([fingerprint]) => keep(fingerprint))
      .map(([, finding]) => finding)
      .sort((a, b) => findingSeverityOrder[a.severity] - findingSeverityOrder[b.severity])
  return {
    baseline: previous === null ? 'first_completed_run' : 'previous_completed_run',
    newConfirmed: pick(now, fingerprint => !before.has(fingerprint)),
    stillOpen: pick(now, fingerprint => before.has(fingerprint)),
    notReobserved: pick(before, fingerprint => !now.has(fingerprint)),
  }
}

// --- Block Kit message ---

type SlackBlock =
  | { type: 'header'; text: { type: 'plain_text'; text: string } }
  | { type: 'section'; text: { type: 'mrkdwn'; text: string } }
  | { type: 'section'; fields: { type: 'mrkdwn'; text: string }[] }
  | { type: 'context'; elements: { type: 'mrkdwn'; text: string }[] }
  | {
      type: 'actions'
      elements: { type: 'button'; text: { type: 'plain_text'; text: string }; url: string }[]
    }

export interface SlackMessage {
  /** Notification text, and the fallback of clients that show no blocks. */
  readonly text: string
  readonly blocks: readonly SlackBlock[]
}

/** The three characters Slack's mrkdwn reserves. */
const escapeMrkdwn = (char: string): string =>
  char === '&' ? '&amp;' : char === '<' ? '&lt;' : char === '>' ? '&gt;' : char

/** Text cut to Slack's limit with a visible ellipsis. `render` escapes one character, so no entity is cut in half. */
function fitText(raw: string, maxChars: number, render: (char: string) => string): string {
  let out = ''
  let beforeEllipsis = ''
  for (const char of raw) {
    out += render(char)
    if (out.length > maxChars) return `${beforeEllipsis}…`
    if (out.length < maxChars) beforeEllipsis = out
  }
  return out
}

/**
 * Untrusted text inside mrkdwn: escaped, so a finding title can never mention a channel or forge a link. It is redacted
 * before it is cut, so the cut never leaves half of a secret or an address that the policy no longer recognises.
 */
const mrkdwn = (raw: string, maxChars: number, policy: RedactionPolicy): string =>
  fitText(redactExportText(raw, policy), maxChars, escapeMrkdwn)
const plain = (raw: string, policy: RedactionPolicy): string =>
  fitText(redactExportText(raw, policy), SLACK_HEADER_TEXT_MAX_CHARS, char => char)

function topFindingsText(
  findings: readonly Finding[],
  runUrl: string,
  policy: RedactionPolicy,
): string {
  const shown = findings.slice(0, SLACK_ALERT_TOP_FINDINGS)
  const omitted = findings.length - shown.length
  // The heading, every finding and the "more" line share one section.
  const lineMaxChars = Math.floor(SLACK_SECTION_TEXT_MAX_CHARS / (SLACK_ALERT_TOP_FINDINGS + 2)) - 1
  const lines = shown.map(finding =>
    mrkdwn(`• [${finding.severity}] ${finding.title} · ${finding.origin}`, lineMaxChars, policy),
  )
  return [
    '*Top new findings*',
    ...lines,
    ...(omitted > 0 ? [`<${runUrl}|${omitted} more in the run>`] : []),
  ].join('\n')
}

export function buildDeltaMessage(input: {
  readonly projectName: string
  readonly runUrl: string
  readonly delta: FindingDelta
  readonly policy: RedactionPolicy
}): SlackMessage {
  const { delta, runUrl, policy } = input
  const counts = [
    ['New confirmed', delta.newConfirmed.length],
    ['Still open', delta.stillOpen.length],
    ['Not re-observed', delta.notReobserved.length],
  ] as const
  return {
    text: mrkdwn(
      `Kovo scan of ${input.projectName}: ${counts.map(([label, n]) => `${n} ${label.toLowerCase()}`).join(', ')}`,
      SLACK_SECTION_TEXT_MAX_CHARS,
      policy,
    ),
    blocks: [
      {
        type: 'header',
        text: {
          type: 'plain_text',
          text: plain(`Kovo scan finished: ${input.projectName}`, policy),
        },
      },
      {
        type: 'section',
        fields: counts.map(([label, n]) => ({ type: 'mrkdwn', text: `*${label}*\n${n}` })),
      },
      ...(delta.newConfirmed.length > 0
        ? [
            {
              type: 'section',
              text: { type: 'mrkdwn', text: topFindingsText(delta.newConfirmed, runUrl, policy) },
            } as const,
          ]
        : []),
      {
        type: 'context',
        elements: [
          {
            type: 'mrkdwn',
            text:
              delta.baseline === 'first_completed_run'
                ? 'First completed run of this project: nothing to compare with yet.'
                : 'Compared with the previous completed run. Not re-observed: confirmed then, not in this run. ' +
                  'This does not prove a fix; use Verify Fix on the finding.',
          },
        ],
      },
      {
        type: 'actions',
        elements: [{ type: 'button', text: { type: 'plain_text', text: 'Open run' }, url: runUrl }],
      },
    ],
  }
}

function buildTestMessage(name: string, projectUrl: string, policy: RedactionPolicy): SlackMessage {
  return {
    text: mrkdwn(`Kovo test alert for ${name}`, SLACK_SECTION_TEXT_MAX_CHARS, policy),
    blocks: [
      {
        type: 'header',
        text: { type: 'plain_text', text: plain(`Kovo test alert: ${name}`, policy) },
      },
      {
        type: 'section',
        text: {
          type: 'mrkdwn',
          text: 'Slack alerts work. Scheduled scans will report new, still open and not re-observed findings here.',
        },
      },
      {
        type: 'actions',
        elements: [
          { type: 'button', text: { type: 'plain_text', text: 'Open project' }, url: projectUrl },
        ],
      },
    ],
  }
}

// --- Delivery ---

export type SlackPostOutcome =
  | { readonly kind: 'ok' }
  | { readonly kind: 'failed'; readonly error: string }
  /** Shutdown cut the POST: nothing is known, so nothing is recorded and the next start sends it. */
  | { readonly kind: 'aborted' }

/** `withheld`: the text could not be cleaned, so nothing was posted. Recorded as failed; the run still owes its alert. */
export type RunAlertOutcome =
  | SlackPostOutcome
  | { readonly kind: 'withheld'; readonly error: string }

type AttemptOutcome =
  | Exclude<SlackPostOutcome, { kind: 'failed' }>
  | { readonly kind: 'failed'; readonly error: string; readonly transient: boolean }

/** `text` without the webhook URL or its path, which is the secret part. */
export function redactWebhook(text: string, webhookUrl: string): string {
  const { href, pathname, search } = new URL(webhookUrl)
  const secrets = [href, webhookUrl, `${pathname}${search}`, pathname].filter(s => s.length > 1)
  return redact(
    text,
    secrets.map(value => ({ value, placeholder: '[redacted webhook]' })),
  )
}

async function attemptPost(
  webhookUrl: string,
  message: SlackMessage,
  { webhookPolicy, signal }: Pick<AlertContext, 'webhookPolicy' | 'signal'>,
): Promise<AttemptOutcome> {
  try {
    // Parsed again here: a URL stored under a looser policy is never dialed under a stricter one.
    const url = parseSlackWebhookUrl(webhookUrl, webhookPolicy)
    const response = await egressFetch(
      url,
      {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(message),
        signal: AbortSignal.any([signal, AbortSignal.timeout(SLACK_DELIVERY_TIMEOUT_MS)]),
      },
      {
        timeoutMs: SLACK_DELIVERY_TIMEOUT_MS,
        ...(webhookPolicy.allowLoopback
          ? { allowLoopbackOrigin: (origin: string) => origin === new URL(url).origin }
          : {}),
      },
    )
    if (response.ok) return { kind: 'ok' }
    return {
      kind: 'failed',
      error: `Slack answered HTTP ${response.status}.`,
      transient: response.status >= 500,
    }
  } catch (error) {
    if (signal.aborted) return { kind: 'aborted' }
    const reason = error instanceof Error ? error.message : String(error)
    return {
      kind: 'failed',
      error: redactWebhook(`Slack could not be reached: ${reason}`, webhookUrl),
      transient: !(error instanceof EgressDeniedError),
    }
  }
}

/** One POST, and one more after a 5xx answer or a network error. */
export async function postToSlack(
  webhookUrl: string,
  message: SlackMessage,
  ctx: Pick<AlertContext, 'webhookPolicy' | 'signal'>,
): Promise<SlackPostOutcome> {
  let outcome = await attemptPost(webhookUrl, message, ctx)
  if (outcome.kind === 'failed' && outcome.transient) {
    outcome = await attemptPost(webhookUrl, message, ctx)
  }
  return outcome.kind === 'failed' ? { kind: 'failed', error: outcome.error } : outcome
}

function recordFailure(ctx: AlertContext, projectId: string, error: string): void {
  recordAlertDelivery(ctx.client, projectId, { kind: 'failed', error, at: Date.now() })
  console.warn(`[kovo] Slack alert for project ${projectId} failed: ${error}`)
}

/** Builds the message under one policy and posts it. Without the policy there is no message. */
async function deliver(
  ctx: AlertContext,
  { projectId, webhookUrl }: { readonly projectId: string; readonly webhookUrl: string },
  loadPolicy: () => RedactionPolicy,
  compose: (policy: RedactionPolicy) => SlackMessage,
): Promise<RunAlertOutcome> {
  let policy: RedactionPolicy
  try {
    policy = loadPolicy()
  } catch (error) {
    if (!(error instanceof RedactionUnavailableError)) throw error
    recordFailure(ctx, projectId, error.message)
    return { kind: 'withheld', error: error.message }
  }
  const outcome = await postToSlack(webhookUrl, compose(policy), ctx)
  switch (outcome.kind) {
    case 'ok':
      recordAlertDelivery(ctx.client, projectId, { kind: 'ok', at: Date.now() })
      return outcome
    case 'failed':
      recordFailure(ctx, projectId, outcome.error)
      return outcome
    case 'aborted':
      return outcome
    default:
      return assertNever(outcome)
  }
}

/** The alert of one completed run. */
export async function sendRunDeltaAlert(
  ctx: AlertContext,
  input: { readonly projectId: string; readonly runId: string; readonly webhookUrl: string },
): Promise<RunAlertOutcome> {
  const { client } = ctx
  const { projectId, runId } = input
  const previousRunId = previousCompletedRunId(client, runId)
  return deliver(
    ctx,
    input,
    () => ctx.redactionPolicy({ id: runId, projectId }),
    policy =>
      buildDeltaMessage({
        projectName: projectName(client, projectId),
        runUrl: new URL(`/runs/${runId}`, ctx.dashboardOrigin).href,
        delta: computeFindingDelta(
          confirmedFindingRows(client, runId),
          previousRunId === null ? null : confirmedFindingRows(client, previousRunId),
        ),
        policy,
      }),
  )
}

/**
 * The "Send Test Alert" button: a fixed message to the saved webhook. It is cleaned with the secrets of the latest scan, so
 * it also shows that the alert of that scan could be cleaned.
 */
export async function sendTestAlert(
  projectId: string,
  ctx: AlertContext,
): Promise<SlackPostOutcome> {
  const name = projectName(ctx.client, projectId)
  const { slackWebhookUrl } = readProjectSchedule(ctx.client, projectId)
  if (slackWebhookUrl === null) throw new Error('Save a Slack webhook URL first.')
  const projectUrl = new URL(`/projects/${projectId}`, ctx.dashboardOrigin).href
  const runId = latestLiveRunId(ctx.client, projectId)
  const outcome = await deliver(
    ctx,
    { projectId, webhookUrl: slackWebhookUrl },
    () =>
      runId === null
        ? { zdr: isZdrModeEnabled(), secrets: [] }
        : ctx.redactionPolicy({ id: runId, projectId }),
    policy => buildTestMessage(name, projectUrl, policy),
  )
  return outcome.kind === 'withheld' ? { kind: 'failed', error: outcome.error } : outcome
}
