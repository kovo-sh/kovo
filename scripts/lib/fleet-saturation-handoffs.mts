/**
 * fleet-saturation-check handoffs: each actionable finding becomes one `<pino-msg kind="task">` block addressed to the
 * room that acts on it (`ANOMALY_OWNER`). Steady state (work-conserving, recall on track) carries no ask, so it emits
 * no block: an hourly "keep monitoring" card would only be noise.
 *
 * An anomaly's block follows the alert routing: a room whose alert the cooldown suppressed gets no block, so a
 * relayed report never re-wakes a room with the same news.
 */
import type { RecallAlarm } from './coord-backlog-drainer-capacity.mts'
import { ANOMALY_OWNER } from './fleet-saturation-alerts.mts'
import type { AlertRoom, RoomAlert } from './fleet-saturation-alerts.mts'
import { assertNever } from './merge-infra-verdict.mts'
import { formatPinoMsg } from './pino-msg.mts'
import type { PinoMsg } from './pino-msg.mts'

export interface FleetHandoffFacts {
  /** Set only for an UNDERUTILIZED verdict (a violation streak past one tick). */
  readonly underutilized: {
    readonly openBacklog: number
    readonly admissibleNodes: readonly string[]
  } | null
  /** Set when the ticket worker starts nothing (fleet-standstill.mts); it replaces the `underutilized` ask. */
  readonly standstill?: { readonly text: string } | null
  readonly alarms: readonly RecallAlarm[]
  readonly unenqueuedCleanBranches: readonly { readonly branch: string; readonly ageMin: number }[]
  readonly alerts: readonly RoomAlert[]
}

const handle = (room: AlertRoom) => room.slice(1)

function recallHandoff(alarm: RecallAlarm): PinoMsg {
  const to = handle(ANOMALY_OWNER[alarm.kind])
  switch (alarm.kind) {
    case 'RECALL_MERGE_STALL':
      return {
        to,
        kind: 'task',
        title: 'Dispatch open P0 recall rows',
        body: [
          `**Why:** RECALL_MERGE_STALL: ${alarm.outstanding} P0 recall row(s) outstanding, no recall merge for ` +
            `${alarm.hours}h since ${alarm.stalledSince}.`,
          '**Note:** the drainer reserves >= 50% of coding slots for them.',
        ],
      }
    case 'CANARY_STALE':
      return {
        to,
        kind: 'task',
        title: 'Re-score Canary-10 on current main',
        body: [
          alarm.scoredAt === null
            ? `**Why:** CANARY_STALE: no Canary-10 score recorded; \`main\` head ${alarm.mainHeadAt}.`
            : `**Why:** CANARY_STALE: last score ${alarm.hours}h ago at ${alarm.scoredAt}; ` +
              `\`main\` moved ${alarm.mainHeadAt}.`,
        ],
      }
    default:
      return assertNever(alarm)
  }
}

/** The handoff blocks for one tick, in report order (dispatch, recall alarms, un-enqueued branches). */
export function fleetHandoffs(facts: FleetHandoffFacts): PinoMsg[] {
  const live = new Set(facts.alerts.flatMap(a => (a.kind === 'alert' ? [a.room] : [])))
  const handoffs: PinoMsg[] = []
  if (facts.standstill) {
    if (live.has(ANOMALY_OWNER.DISPATCH_STANDSTILL))
      handoffs.push({
        to: handle(ANOMALY_OWNER.DISPATCH_STANDSTILL),
        kind: 'task',
        title: 'Get the ticket worker starting work again',
        body: [`**Why:** DISPATCH_STANDSTILL: ${facts.standstill.text}`],
      })
  } else if (facts.underutilized)
    handoffs.push({
      to: 'coordinator',
      kind: 'task',
      title: 'Dispatch ready backlog to idle nodes',
      body: [
        `**Why:** UNDERUTILIZED: ${facts.underutilized.openBacklog} open backlog item(s), no coding work admitted.`,
        `**Idle nodes:** ${facts.underutilized.admissibleNodes.map(n => `\`${n}\``).join(', ')}`,
      ],
    })
  for (const alarm of facts.alarms)
    if (live.has(ANOMALY_OWNER[alarm.kind])) handoffs.push(recallHandoff(alarm))
  if (facts.unenqueuedCleanBranches.length && live.has(ANOMALY_OWNER.UNENQUEUED_CLEAN_BRANCHES))
    handoffs.push({
      to: handle(ANOMALY_OWNER.UNENQUEUED_CLEAN_BRANCHES),
      kind: 'task',
      title: 'Enqueue or drop idle clean branches',
      body: [
        '**Why:** UNENQUEUED_CLEAN_BRANCHES: ahead of origin/main, no train ticket, no live dispatcher.',
        `**Branches:** ${facts.unenqueuedCleanBranches.map(b => `\`${b.branch}\` (${b.ageMin} min)`).join(', ')}`,
      ],
    })
  return handoffs
}

/** The Markdown tail: each block on its own lines (Pino relays a block only when its open tag starts a line). */
export function formatFleetHandoffs(handoffs: readonly PinoMsg[]): string {
  return handoffs.map(formatPinoMsg).join('\n\n')
}
