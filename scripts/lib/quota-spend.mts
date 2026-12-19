/**
 * GEMINI-SPEND (Will: GEMINI-SPEND a) — place Gemini work by PROJECTED spare quota, not by "most % left".
 *
 * "kovo worker one only has 10% left, but it's going to refill in 2 hours … at the current pace there's going to be
 * excess capacity. We should use it and have a little bit of buffer." So the rule both pulls work toward spare quota
 * that expires soon AND steers it away from accounts on track to run dry before they refill.
 *
 * Per account, per window (weekly, five_hour, any other the screen shows):
 *   pace    least-squares slope of remainingPct over the last 6 h of the CURRENT reset window (fallback 24 h); needs
 *           ≥ 3 readings spanning ≥ 2 h, else unknown. The current reset window = readings whose resetAt is within
 *           ±1 h of the newest reading's (resetAt jitters by seconds between readings — never exact equality).
 *           A rising slope (noise) counts as pace 0.
 *   spare   left − pace × hoursToReset (left projected from the newest reading's time).
 *   buffer  max(5 %, pace × 0.5 h).
 *   score   (spare − buffer) / max(hoursToReset, 0.25) — spare per hour left; spare that expires soonest wins.
 *   unknown pace → the near-reset rule gives the spare: within 3 h of reset with ≥ 5 % left counts as full (100), else
 *           % left; buffer 5 %, same score formula (so every account sits on one scale).
 *   a passed reset counts as refilled: 100 % left, pace unknown, next reset one window length on.
 * The binding window is the one with the smaller spare; the account's score is that window's. An account is DRY when
 * any window with a known pace has spare − buffer < 0 (projected to run into the buffer before it refills).
 *
 * Ranking ({@link compareSpend}): accounts with a reading and not dry, by score (highest first) → accounts with no
 * reading → dry accounts (least bad first); ties → most % left now, then fewer rooms, then most free memory.
 *
 * Pure and import-free ON PURPOSE: guardian's dispatch registry (scripts/lib/agy-node-registry.mts) ports this file
 * as-is. Pino uses it in shared/node-placement.ts recommendRow and the ~/runs/gemini-spend.md live view.
 */

/** One stored reading (pino-quota-history.json `readings[]`, any account — pass ONE account's rows). */
export interface SpendReading {
  /** ISO time or ms. */
  at: string | number
  /** `weekly` / `five_hour` / … */
  window: string
  /** The quota group (`Gemini Models`); windows are keyed group + window. Absent: one group. */
  group?: string
  remainingPct: number
  /** ISO time or ms; null: unknown. */
  resetAt: string | number | null
}

export type SpendStatus = 'spare' | 'dry' | 'unknown' | 'none'

/** One window's projection. */
export interface WindowSpend {
  group: string
  window: string
  /** The newest reading's time (ms). */
  asOf: number
  /** % left now (100 after a passed reset). */
  leftPct: number
  /** The (next) reset (ms); null unknown. */
  resetAt: number | null
  /** Hours from `now` to the reset (unknown reset: the window's length, else 168). */
  hoursToReset: number
  /** The stored reset has passed: counted as refilled. */
  refilled: boolean
  /** %/h used (≥ 0); null: not enough readings. */
  pacePctPerHour: number | null
  /** Readings / hours the pace was measured over (0 when unknown). */
  paceReadings: number
  paceSpanHours: number
  /** Projected % still unused at the reset (unknown pace: the near-reset rule's value). */
  sparePct: number
  bufferPct: number
  /** Unknown pace, within 3 h of reset with ≥ 5 % left: counted as full. */
  nearResetFull: boolean
  /** Known pace and spare − buffer < 0. */
  dry: boolean
  /** (spare − buffer) / max(hoursToReset, 0.25). */
  score: number
}

/** An account's verdict (what placement rows carry over the wire). */
export interface SpendSummary {
  status: SpendStatus
  /** The binding window's score (%/h of spare beyond the buffer); null: no reading. */
  score: number | null
  /** The lowest window's % left now (100 after a passed reset); null: no reading. */
  leftPct: number | null
  /** The binding window. */
  window: string | null
  sparePct: number | null
  bufferPct: number | null
  hoursToReset: number | null
  pacePctPerHour: number | null
  /** Dry: hours before the reset the binding window runs out at this pace (null: it lasts, or into the buffer only). */
  runsOutHoursEarly: number | null
  /** One plain line (`10% spare expires in 2 h`). */
  reason: string
}

export interface AccountSpend extends SpendSummary {
  windows: WindowSpend[]
}

const HOUR = 3_600_000
export const SPEND_RECENT_H = 6
export const SPEND_FALLBACK_H = 24
export const SPEND_MIN_READINGS = 3
export const SPEND_MIN_SPAN_H = 2 // 1 h read a fresh account's first burst as running dry (worker-2 81% left)
/** resetAt within this of the newest reading's = the same reset window. */
export const SPEND_RESET_GROUP_MS = HOUR
export const SPEND_BUFFER_MIN_PCT = 5
export const SPEND_BUFFER_HOURS = 0.5
export const SPEND_NEAR_RESET_H = 3
export const SPEND_NEAR_RESET_MIN_PCT = 5
export const SPEND_MIN_HOURS = 0.25
const WINDOW_H: Readonly<Record<string, number>> = { weekly: 168, five_hour: 5, daily: 24 }
const SCORE_EPS = 1e-9

const toMs = (v: unknown): number =>
  typeof v === 'number' ? v : typeof v === 'string' && v ? Date.parse(v) : NaN
const clampPct = (v: number): number => Math.max(0, Math.min(100, v))

/** Least-squares slope (%/h) of pct against time (ms). */
function slopePerHour(rows: readonly { at: number; pct: number }[]): number {
  const n = rows.length
  if (n < 2) return 0
  const mx = rows.reduce((s, r) => s + r.at, 0) / n
  const my = rows.reduce((s, r) => s + r.pct, 0) / n
  let num = 0
  let den = 0
  for (const r of rows) {
    num += (r.at - mx) * (r.pct - my)
    den += (r.at - mx) ** 2
  }
  return den > 0 ? (num / den) * HOUR : 0
}

/**
 * The readings of the newest reading's reset window (resetAt within ±1 h of it; both unknown = the same), oldest
 * first. `rows`: one group + window, parsed.
 */
export function currentResetWindow<T extends { at: number; resetAt: number | null }>(
  rows: readonly T[],
): T[] {
  const sorted = rows.slice().sort((a, b) => a.at - b.at)
  const last = sorted[sorted.length - 1]
  if (!last) return []
  return sorted.filter(r =>
    last.resetAt === null
      ? r.resetAt === null
      : r.resetAt !== null && Math.abs(r.resetAt - last.resetAt) <= SPEND_RESET_GROUP_MS,
  )
}

/** Pace (%/h, ≥ 0) over the last 6 h of `series` (fallback 24 h): ≥ 3 readings over ≥ 2 h, else null. */
export function measurePace(series: readonly { at: number; pct: number }[]): {
  pace: number | null
  readings: number
  spanHours: number
} {
  const last = series[series.length - 1]
  if (!last) return { pace: null, readings: 0, spanHours: 0 }
  for (const h of [SPEND_RECENT_H, SPEND_FALLBACK_H]) {
    const rows = series.filter(r => r.at >= last.at - h * HOUR && r.at <= last.at)
    const span = rows.length ? (rows[rows.length - 1]!.at - rows[0]!.at) / HOUR : 0
    if (rows.length >= SPEND_MIN_READINGS && span >= SPEND_MIN_SPAN_H)
      return { pace: Math.max(0, -slopePerHour(rows)), readings: rows.length, spanHours: span }
  }
  return { pace: null, readings: 0, spanHours: 0 }
}

/** One window's projection from its readings (one group + window, any order). */
export function windowSpend(readings: readonly SpendReading[], now: number): WindowSpend | null {
  const rows = readings
    .map(r => ({
      at: toMs(r.at),
      pct: Number(r.remainingPct),
      resetAt: Number.isFinite(toMs(r.resetAt)) ? toMs(r.resetAt) : null,
      group: r.group ?? '',
      window: r.window,
    }))
    .filter(r => Number.isFinite(r.at) && Number.isFinite(r.pct))
  const series = currentResetWindow(rows)
  const last = series[series.length - 1]
  if (!last) return null
  const winH = WINDOW_H[last.window] ?? null
  let resetAt = last.resetAt
  const refilled = resetAt !== null && resetAt <= now
  if (refilled && resetAt !== null) {
    // A passed reset counts as refilled; the next one is a window length on (unknown length: unknown).
    if (winH) while (resetAt <= now) resetAt += winH * HOUR
    else resetAt = null
  }
  const hoursToReset = resetAt !== null ? (resetAt - now) / HOUR : (winH ?? WINDOW_H.weekly!)
  const measured = refilled ? { pace: null, readings: 0, spanHours: 0 } : measurePace(series)
  const pace = measured.pace
  const leftPct = refilled ? 100 : clampPct(last.pct)
  let sparePct: number
  let bufferPct: number
  let nearResetFull = false
  if (pace !== null) {
    const hoursFromReading =
      resetAt !== null
        ? Math.max(0, (resetAt - last.at) / HOUR)
        : hoursToReset + Math.max(0, (now - last.at) / HOUR)
    sparePct = leftPct - pace * hoursFromReading
    bufferPct = Math.max(SPEND_BUFFER_MIN_PCT, pace * SPEND_BUFFER_HOURS)
  } else {
    nearResetFull =
      !refilled &&
      resetAt !== null &&
      hoursToReset <= SPEND_NEAR_RESET_H &&
      leftPct >= SPEND_NEAR_RESET_MIN_PCT
    sparePct = nearResetFull ? 100 : leftPct
    bufferPct = SPEND_BUFFER_MIN_PCT
  }
  // An empty window is dry whatever its pace (no history / too few readings still leaves nothing to spend).
  const dry = leftPct <= 0 || (pace !== null && sparePct - bufferPct < 0)
  return {
    group: last.group,
    window: last.window,
    asOf: last.at,
    leftPct,
    resetAt,
    hoursToReset,
    refilled,
    pacePctPerHour: pace,
    paceReadings: measured.readings,
    paceSpanHours: measured.spanHours,
    sparePct,
    bufferPct,
    nearResetFull,
    dry,
    score: (sparePct - bufferPct) / Math.max(hoursToReset, SPEND_MIN_HOURS),
  }
}

const NONE: SpendSummary = {
  status: 'none',
  score: null,
  leftPct: null,
  window: null,
  sparePct: null,
  bufferPct: null,
  hoursToReset: null,
  pacePctPerHour: null,
  runsOutHoursEarly: null,
  reason: 'no quota reading yet',
}

/**
 * An account's projection from its readings (pino-quota-history.json `readings[]` of ONE account; the newest reading of
 * each window must be among them). `now`: ms.
 */
export function accountSpend(
  readings: readonly SpendReading[],
  now: number = Date.now(),
): AccountSpend {
  const byKey = new Map<string, SpendReading[]>()
  for (const r of readings || []) {
    if (!r || typeof r.window !== 'string') continue
    const k = `${r.group ?? ''}\u0000${r.window}`
    const list = byKey.get(k) ?? []
    list.push(r)
    byKey.set(k, list)
  }
  const windows: WindowSpend[] = []
  for (const list of byKey.values()) {
    const w = windowSpend(list, now)
    if (w) windows.push(w)
  }
  if (!windows.length) return { ...NONE, windows: [] }
  const binding = windows.reduce((a, b) => (b.sparePct < a.sparePct ? b : a))
  const dryWindows = windows.filter(w => w.dry)
  // A dry window binds (the account is dry); else the smaller spare.
  const bind = dryWindows.length
    ? dryWindows.reduce((a, b) => (b.score < a.score ? b : a))
    : binding
  const status: SpendStatus = dryWindows.length
    ? 'dry'
    : bind.pacePctPerHour === null
      ? 'unknown'
      : 'spare'
  // Runs out at asOf + left ÷ pace; early = the reset minus that (null: it lasts to the reset and only eats the buffer).
  const hoursReadingToReset = bind.resetAt !== null ? (bind.resetAt - bind.asOf) / HOUR : null
  const lastsH = bind.pacePctPerHour ? bind.leftPct / bind.pacePctPerHour : null
  const runsOutHoursEarly =
    status === 'dry' &&
    lastsH !== null &&
    hoursReadingToReset !== null &&
    lastsH < hoursReadingToReset
      ? hoursReadingToReset - lastsH
      : null
  const summary: SpendSummary = {
    status,
    score: bind.score,
    leftPct: Math.min(...windows.map(w => w.leftPct)),
    window: bind.window,
    sparePct: bind.sparePct,
    bufferPct: bind.bufferPct,
    hoursToReset: bind.hoursToReset,
    pacePctPerHour: bind.pacePctPerHour,
    runsOutHoursEarly,
    reason: '',
  }
  return { ...summary, reason: spendReason(summary, bind), windows }
}

/**
 * No readings history, only a % left (an older client / a source with no series): unknown pace, unknown reset —
 * ranked on the same scale (spare = % left over a week), so the order is "most % left" as before.
 */
export function spendFromLeft(leftPct: number | null | undefined): SpendSummary {
  if (typeof leftPct !== 'number' || !Number.isFinite(leftPct)) return NONE
  const left = clampPct(leftPct)
  const h = WINDOW_H.weekly!
  return {
    ...NONE,
    status: left <= 0 ? 'dry' : 'unknown', // nothing left is dry, pace unknown or not
    score: (left - SPEND_BUFFER_MIN_PCT) / h,
    leftPct: left,
    sparePct: left,
    bufferPct: SPEND_BUFFER_MIN_PCT,
    hoursToReset: null,
    reason: `${Math.round(left)}% left`,
  }
}

/** `45 min` / `2 h` / `3 d` (hours in, ≥ 1 min). */
export function spendSpanText(hours: number): string {
  const h = Math.max(0, hours)
  if (h < 1) return `${Math.max(1, Math.round(h * 60))} min`
  if (h < 48) return `${Math.round(h)} h`
  return `${Math.round(h / 24)} d`
}

const pct = (v: number): string =>
  v > 0 && v < 1 ? `${v.toFixed(1)}%` : `${Math.round(Math.max(0, v))}%`
const paceText = (v: number): string =>
  v >= 10 ? String(Math.round(v)) : v >= 0.1 ? v.toFixed(1) : v.toFixed(2)
const windowName = (w: string | null): string =>
  w === 'five_hour' ? '5-hour' : w === 'weekly' ? 'weekly' : w === 'daily' ? 'daily' : (w ?? '')

/**
 * The plain line a placement row's tooltip shows:
 *   spare     `10% spare expires in 2 h` (`5-hour: …` when the 5-hour window binds)
 *   dry       `on track to run out ~6 h before it refills (0.8%/h)` / `only 3% spare before it refills in 2 d (keeps 5%)`
 *   unknown   `refills in 2 h with 9% left — counts as full` / `52% left — pace not known yet`
 *   none      `no quota reading yet`
 */
export function spendReason(
  s: SpendSummary,
  w?: Pick<WindowSpend, 'nearResetFull' | 'refilled'>,
): string {
  if (s.status === 'none' || s.leftPct === null) return NONE.reason
  const prefix = s.window === 'five_hour' ? '5-hour: ' : ''
  const h = s.hoursToReset
  if (s.status === 'dry') {
    const pace = s.pacePctPerHour ?? 0
    if (s.runsOutHoursEarly !== null)
      return `${prefix}on track to run out ~${spendSpanText(s.runsOutHoursEarly)} before it refills (${paceText(pace)}%/h)`
    return `${prefix}only ${pct(Math.max(0, s.sparePct ?? 0))} spare before it refills${h !== null ? ` in ${spendSpanText(h)}` : ''} (keeps ${pct(s.bufferPct ?? SPEND_BUFFER_MIN_PCT)})`
  }
  if (s.status === 'unknown') {
    if (w?.refilled) return `${prefix}refilled — ${windowName(s.window)} pace not known yet`
    if (w?.nearResetFull && h !== null)
      return `${prefix}refills in ${spendSpanText(h)} with ${pct(s.leftPct)} left — counts as full`
    return `${prefix}${pct(s.leftPct)} left — pace not known yet`
  }
  return `${prefix}${pct(s.sparePct ?? 0)} spare expires in ${spendSpanText(h ?? 0)}`
}

/** Rank tier: 0 scored (spare / unknown), 1 no reading, 2 dry. */
const tier = (s: SpendSummary | null | undefined): number =>
  !s || s.status === 'none' ? 1 : s.status === 'dry' ? 2 : 0

export interface SpendCandidate {
  spend: SpendSummary | null | undefined
  /** Live rooms there (tie-break: fewer first). */
  rooms?: number
  /** Free memory GB (tie-break: more first). */
  freeGb?: number | null
}

/** Sort comparator: < 0 when `a` should get the work before `b`. */
export function compareSpend(a: SpendCandidate, b: SpendCandidate): number {
  const ta = tier(a.spend)
  const tb = tier(b.spend)
  if (ta !== tb) return ta - tb
  const sa = a.spend?.score ?? null
  const sb = b.spend?.score ?? null
  if (sa !== null && sb !== null && Math.abs(sa - sb) > SCORE_EPS) return sb - sa
  const la = a.spend?.leftPct ?? null
  const lb = b.spend?.leftPct ?? null
  if (la !== null && lb !== null && Math.abs(la - lb) > SCORE_EPS) return lb - la
  if ((a.rooms ?? 0) !== (b.rooms ?? 0)) return (a.rooms ?? 0) - (b.rooms ?? 0)
  return (b.freeGb ?? 0) - (a.freeGb ?? 0)
}

/** The work-placement order of `cands` (a new array). */
export function rankBySpend<T extends SpendCandidate>(cands: readonly T[]): T[] {
  return cands.slice().sort(compareSpend)
}

/** The wire part of an account's projection (drops the per-window detail). */
export function spendSummary(s: AccountSpend | SpendSummary): SpendSummary {
  const {
    status,
    score,
    leftPct,
    window,
    sparePct,
    bufferPct,
    hoursToReset,
    pacePctPerHour,
    runsOutHoursEarly,
    reason,
  } = s
  return {
    status,
    score,
    leftPct,
    window,
    sparePct,
    bufferPct,
    hoursToReset,
    pacePctPerHour,
    runsOutHoursEarly,
    reason,
  }
}
