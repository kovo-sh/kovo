/**
 * fleet-saturation-check alert routing: each wake anomaly goes to the room that owns it, and an unchanged anomaly
 * signature is re-alerted at most once per cooldown (so a 15-minute timer never re-wakes a room with the same news).
 *
 * State `<state>/fleet-saturation-alert-state.json` (atomic tmp + rename): the last alerted signature per room. A room
 * whose anomalies clear is dropped, so a recurrence alerts at once; a new anomaly changes the signature and alerts at
 * once; an unreadable state file is a hard error (never silently reset into a re-wake storm).
 */
import { createHash } from 'node:crypto'
import { existsSync, readFileSync, renameSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import type { RecallAlarm } from './coord-backlog-drainer-capacity.mts'

export type Anomaly =
  | RecallAlarm['kind']
  | 'DISPATCH_STANDSTILL'
  | 'DRAINER_DEAD'
  | 'DAG_BLOCKED'
  | 'UNENQUEUED_CLEAN_BRANCHES'
export type AlertRoom = '@coordinator' | '@foundry-warm-farm-ops'

/** The room that acts on each anomaly (CANARY_STALE is a Foundry re-score, never a coordinator dispatch). */
export const ANOMALY_OWNER: Readonly<Record<Anomaly, AlertRoom>> = {
  RECALL_MERGE_STALL: '@coordinator',
  DISPATCH_STANDSTILL: '@coordinator',
  DRAINER_DEAD: '@coordinator',
  DAG_BLOCKED: '@coordinator',
  UNENQUEUED_CLEAN_BRANCHES: '@coordinator',
  CANARY_STALE: '@foundry-warm-farm-ops',
}
export const ALERT_STATE_FILE = 'fleet-saturation-alert-state.json'
const ALERT_STATE_SCHEMA = 'kovo.fleet-saturation-alert-state/v1' as const
/** Default re-alert cooldown for an unchanged anomaly signature (operator-tunable: --cooldown-sec). */
export const DEFAULT_ALERT_COOLDOWN_MS = 2 * 3600 * 1000

type RoomAlertState = { signature: string; alertedAtIso: string }
type AlertState = {
  schema: typeof ALERT_STATE_SCHEMA
  /** Signature over every active (room, anomaly) pair; null once all anomalies cleared. */
  lastSignature: string | null
  lastAlertedAtIso: string | null
  lastAlertedByRoom: Partial<Record<AlertRoom, RoomAlertState>>
}
/** How alerts are deduplicated this tick: report-only runs neither read nor advance the wake state. */
export type AlertDedup =
  | { kind: 'cooldown'; cooldownMs: number }
  | { kind: 'disabled'; reason: 'no_dedup_flag' | 'report_only' }
type RoomAlertBase = { room: AlertRoom; anomalies: Anomaly[]; signature: string }
export type RoomAlert =
  | (RoomAlertBase & { kind: 'alert' })
  | (RoomAlertBase & {
      kind: 'suppressed'
      suppressReason: 'cooldown_dedup'
      lastAlertedAtIso: string
      cooldownEndsAtIso: string
    })
export type AlertRouting = {
  dedup: AlertDedup
  alerts: RoomAlert[]
  /** Rooms alerted (woken under the wake contract) this tick. */
  wakeRooms: AlertRoom[]
  /** True when anomalies are active but every owning room's alert is in cooldown. */
  suppressed: boolean
  suppressReason: 'cooldown_dedup' | null
}

const sha256 = (text: string) => createHash('sha256').update(text).digest('hex')

function readAlertState(path: string): AlertState {
  const empty: AlertState = {
    schema: ALERT_STATE_SCHEMA,
    lastSignature: null,
    lastAlertedAtIso: null,
    lastAlertedByRoom: {},
  }
  if (!existsSync(path)) return empty
  const data = JSON.parse(readFileSync(path, 'utf8')) as Partial<AlertState>
  const rooms = data.lastAlertedByRoom
  if (data.schema !== ALERT_STATE_SCHEMA || typeof rooms !== 'object' || rooms === null)
    throw new Error(`${path} has an unexpected schema; refusing to overwrite it`)
  for (const [room, entry] of Object.entries(rooms))
    if (
      typeof entry?.signature !== 'string' ||
      !Number.isFinite(Date.parse(String(entry.alertedAtIso)))
    )
      throw new Error(`${path}: invalid lastAlertedByRoom entry for ${room}`)
  return data as AlertState
}

function writeAlertState(path: string, state: AlertState): void {
  const tmp = `${path}.${process.pid}.tmp`
  writeFileSync(tmp, `${JSON.stringify(state)}\n`)
  renameSync(tmp, path)
}

/** Split active anomalies by owning room, dedupe each room's signature against its last alert, persist the state. */
export function routeAlerts(
  anomalies: readonly Anomaly[],
  stateDir: string,
  dedup: AlertDedup,
  nowMs: number,
): AlertRouting {
  const byRoom = new Map<AlertRoom, Anomaly[]>()
  for (const anomaly of anomalies) {
    const room = ANOMALY_OWNER[anomaly]
    byRoom.set(room, [...(byRoom.get(room) ?? []), anomaly])
  }
  const rooms = [...byRoom].map(([room, codes]) => {
    const sorted = [...new Set(codes)].sort()
    return { room, anomalies: codes, signature: sha256(`${room}\t${sorted.join(',')}`) }
  })
  const path = join(stateDir, ALERT_STATE_FILE)
  const persist = dedup.kind === 'cooldown' || dedup.reason === 'no_dedup_flag'
  const prior = persist ? readAlertState(path) : null
  const nowIso = new Date(nowMs).toISOString()

  const alerts = rooms.map((r): RoomAlert => {
    const last = prior?.lastAlertedByRoom[r.room]
    if (dedup.kind !== 'cooldown' || !last || last.signature !== r.signature)
      return { ...r, kind: 'alert' }
    const endsAt = Date.parse(last.alertedAtIso) + dedup.cooldownMs
    if (nowMs >= endsAt) return { ...r, kind: 'alert' }
    return {
      ...r,
      kind: 'suppressed',
      suppressReason: 'cooldown_dedup',
      lastAlertedAtIso: last.alertedAtIso,
      cooldownEndsAtIso: new Date(endsAt).toISOString(),
    }
  })
  const wakeRooms = alerts.flatMap(a => (a.kind === 'alert' ? [a.room] : []))

  if (prior) {
    const lastAlertedByRoom: AlertState['lastAlertedByRoom'] = {}
    for (const a of alerts)
      lastAlertedByRoom[a.room] =
        a.kind === 'alert'
          ? { signature: a.signature, alertedAtIso: nowIso }
          : { signature: a.signature, alertedAtIso: a.lastAlertedAtIso }
    writeAlertState(path, {
      schema: ALERT_STATE_SCHEMA,
      lastSignature: alerts.length
        ? sha256(alerts.map(a => `${a.room}\t${a.signature}`).join('\n'))
        : null,
      lastAlertedAtIso: wakeRooms.length ? nowIso : prior.lastAlertedAtIso,
      lastAlertedByRoom,
    })
  }
  const suppressed = alerts.length > 0 && wakeRooms.length === 0
  return {
    dedup,
    alerts,
    wakeRooms,
    suppressed,
    suppressReason: suppressed ? 'cooldown_dedup' : null,
  }
}
