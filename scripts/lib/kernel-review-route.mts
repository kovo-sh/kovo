/**
 * Reviewer route of the async post-merge R3-05 kernel review (`DECISION: R305-GEMINI-SPILLOVER`). There is one decision
 * per dispatched review (`kernel-post-merge-review.mts` `dispatchKernelPostReviews`), down one ladder:
 *   1. `opus`: the regular Opus reviewer (dispatch-worker standard route, host login). It is the default, and the
 *      route stays here until a reviewer session proves an Opus outage, or this review's Opus session safety-stopped.
 *   2. `cyber`: Opus Cyber (dispatch-worker `--model opus-cyber`, the Tier-1.5 proxy custody route) for a review whose
 *      standard-route session safety-stopped (dispatch-worker exit 42 / handoff), unless Cyber has a recorded outage
 *      (a typed quota error or a missing custody file on the node) or this review's Cyber session safety-stopped too.
 *   3. `neon`: `gemini-4-neon-high` (an admitted R3-05 reviewer, `KERNEL_REVIEW_NEON_MODEL`) on ONE non-coordinator AgY
 *      node. This applies only while Opus is unavailable for the review (a typed Opus outage, `parseOpusQuotaOutage`,
 *      never a guess; or the safety-stop ladder above) and the summed Gemini quota of the distinct qualified
 *      subscriptions on remote nodes is >= R305_GEMINI_SPILLOVER_MIN_SUM_PCT (`selectGeminiSpillover`, the
 *      coordinator's own `local` node excluded from both the sum and the pick).
 *   4. `wait`: no tier available (too little Gemini quota, an unreadable AgY registry, or every tier safety-stopped).
 *      The review is deferred and writes no ledger row, so the next landing re-runs this decision. It never settles.
 * A reviewer session's end is one `ReviewerSessionEnd` (`classifyReviewerSessionEnd`): verdict, quota outage, safety
 * stop or other fault. A safety stop is never a verdict: the stopped session's `VERDICT:` text is never adopted, the
 * stopped tier is recorded for that review (`safetyStops`, so the next landing does not retry it there) and the review
 * re-runs on the next tier under the full R3-05 bar. A verdict drops the review's record.
 * Hourly probe: while an outage is recorded, the first decision at least R305_GEMINI_SPILLOVER_OPUS_RETRY_MS after the
 * last outage or probe routes to that tier again and stamps `checkedAt`, so the rest of that window skips it. A probe
 * that reaches a verdict clears the outage. A probe that hits the outage again, or safety-stops, re-stamps it.
 * State: `<gate state>/kernel-review-route.json`, written tmp + rename under a file lock. It holds the outages, the
 * per-review safety stops and the last decision (`--status`). A hand-recorded `opusOutage` (only `since` or
 * `checkedAt`, no `detail`, no `schema`) reads as a normal outage. An unreadable state file routes to `opus`, the probe
 * that rewrites it. Codex never reviews: these four routes are the whole vocabulary.
 */
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { writeFileAtomic } from './coord-backlog.mts'
import { withFileLockSync } from './file-lock.mts'
import {
  LOCAL_NODE,
  type AgyNodeRecord,
  openAgyNodeStore,
  selectGeminiSpillover,
} from './agy-node-registry.mts'
import { ledgerPath, readLedger, resolveStateDir } from './post-merge-review-ledger.mts'
import { foldReviewStates } from './post-merge-review-state.mts'

/** R305-GEMINI-SPILLOVER operator threshold: summed remote Gemini quota (percent) that admits a Neon reviewer. */
export const R305_GEMINI_SPILLOVER_MIN_SUM_PCT = 150
/** R305-GEMINI-SPILLOVER retry cadence (not a cap): how long an Opus outage holds before the next Opus probe. */
export const R305_GEMINI_SPILLOVER_OPUS_RETRY_MS = 60 * 60_000
export const KERNEL_REVIEW_ROUTE_FILE = 'kernel-review-route.json'
/** dispatch-worker's handoff exit (worker-registry.mjs HANDOFF_EXIT_CODE): a safety stop / model handoff. */
export const REVIEWER_SAFETY_STOP_EXIT = 42
const SCHEMA = 'kovo.kernel-review-route.v1'
const LOCK_OPTS = {
  staleMs: 10_000,
  timeoutMs: 5_000,
  retryMs: 5,
  label: 'kernel-review-route',
  busyCode: 'KERNEL_REVIEW_ROUTE_BUSY',
} as const

/** The one reviewer-route decision of a post-merge kernel review. */
export type KernelReviewRoute =
  | { readonly kind: 'opus' }
  | { readonly kind: 'cyber' }
  | { readonly kind: 'neon'; readonly node: string }
  | { readonly kind: 'wait'; readonly reason: string }
/** A route that runs a reviewer (what the review child and its `review_started` row carry). */
export type KernelReviewerRoute = Exclude<KernelReviewRoute, { kind: 'wait' }>
/** A reviewer tier of the ladder. */
type ReviewerTier = KernelReviewerRoute['kind']
const LADDER: readonly ReviewerTier[] = ['opus', 'cyber', 'neon']
const isTier = (x: unknown): x is ReviewerTier => LADDER.some(t => t === x)

/**
 * How one reviewer session ended. `verdict`: the loop reached an approval or a final-round verdict to settle;
 * `quota_outage`: a typed 429/503 API error (or Cyber's missing custody file) made the tier unavailable;
 * `safety_stop`: the reviewer's dispatch-worker exited 42 (safety stop / model handoff), never a verdict;
 * `fault`: anything else (`transport`: a pool placement fault, the review never ran).
 */
export type ReviewerSessionEnd =
  | { readonly kind: 'verdict'; readonly status: 'approved' | 'exhausted' }
  | { readonly kind: 'quota_outage'; readonly detail: string }
  | { readonly kind: 'safety_stop'; readonly detail: string }
  | { readonly kind: 'fault'; readonly transport: boolean; readonly detail: string }

/** A recorded outage: first seen, last seen or probed (the hourly cadence counts from here), the typed error. */
export interface OpusOutage {
  readonly since: string
  readonly checkedAt: string
  readonly detail: string
}
type OutageState =
  | { readonly kind: 'none' }
  | ({ readonly kind: 'outage' } & OpusOutage)
  | { readonly kind: 'unreadable'; readonly detail: string }
/** The tiers one review's sessions safety-stopped on (ladder order), the last stop's time and detail. */
interface SafetyStop {
  readonly tiers: readonly ReviewerTier[]
  readonly at: string
  readonly detail: string
}
interface RouteDoc {
  readonly schema: typeof SCHEMA
  readonly opusOutage: OpusOutage | null
  readonly cyberOutage: OpusOutage | null
  readonly safetyStops: Readonly<Record<string, SafetyStop>>
  readonly last: { readonly at: string; readonly reviewId: string; readonly route: string } | null
}
interface ReadState {
  readonly doc: RouteDoc
  readonly outage: OutageState
  readonly cyberOutage: OutageState
}

export function formatKernelReviewRoute(r: KernelReviewRoute): string {
  switch (r.kind) {
    case 'opus':
      return 'reviewer=opus'
    case 'cyber':
      return 'reviewer=cyber'
    case 'neon':
      return `reviewer=neon node=${r.node}`
    case 'wait':
      return `reviewer=wait reason=${r.reason}`
    default: {
      const never: never = r
      throw new Error(`unknown kernel review route ${JSON.stringify(never)}`)
    }
  }
}

/** The ledger `tier` of a reviewer route (`opus`, `opus-cyber`, `neon@<node>`). */
export function kernelReviewerTier(r: KernelReviewerRoute): string {
  switch (r.kind) {
    case 'opus':
      return 'opus'
    case 'cyber':
      return 'opus-cyber'
    case 'neon':
      return `neon@${r.node}`
    default: {
      const never: never = r
      throw new Error(`unknown kernel reviewer route ${JSON.stringify(never)}`)
    }
  }
}

/**
 * Classify one redblue run's reviewer session (kernel-post-review-pool-session `runPooledRedblue`). A safety stop
 * (the session's exit 42, or the loop's `handoff` / exit 42) wins over any verdict the loop could report, so a
 * stopped session's `VERDICT:` text is never adopted.
 */
export function classifyReviewerSessionEnd(r: {
  readonly status: string
  readonly exit: number
  readonly transportFault: string | null
  readonly opusOutage: string | null
  readonly safetyStop: string | null
}): ReviewerSessionEnd {
  if (r.transportFault !== null) return { kind: 'fault', transport: true, detail: r.transportFault }
  if (r.opusOutage !== null) return { kind: 'quota_outage', detail: r.opusOutage }
  if (r.safetyStop !== null || r.status === 'handoff' || r.exit === REVIEWER_SAFETY_STOP_EXIT)
    return {
      kind: 'safety_stop',
      detail: r.safetyStop ?? `redblue status=${r.status} exit=${r.exit}`,
    }
  if (r.exit === 0 && r.status === 'approved') return { kind: 'verdict', status: 'approved' }
  if (r.status === 'exhausted') return { kind: 'verdict', status: 'exhausted' }
  return { kind: 'fault', transport: false, detail: `redblue status=${r.status} exit=${r.exit}` }
}

/**
 * The typed Opus outage in a reviewer session's output, else null. Claude reports a failed API call as
 * `API Error: <http status> <error JSON>`. The outage is HTTP 429 (quota) or 503 (the gateway's pinned account
 * unavailable). The detail names the status and the provider's `error.type`. Stream-json logs carry the line inside
 * a JSON string, so every JSON line's string leaves are read as well as the raw lines.
 */
export function parseOpusQuotaOutage(text: string): string | null {
  let unparsed: string | null = null
  for (const s of candidateStrings(text)) {
    const at = s.indexOf('API Error: ')
    if (at < 0) continue
    const rest = s.slice(at + 'API Error: '.length)
    const status = Number.parseInt(rest.slice(0, 3), 10)
    if (status !== 429 && status !== 503) continue
    const body = rest.slice(3).trim()
    const type = errorType(body.slice(0, body.lastIndexOf('}') + 1))
    if (type !== null) return `http=${status} type=${type}`
    unparsed ??= `http=${status} type=unparsed_body`
  }
  return unparsed
}

/** The provider's `error.type` of an API error body, or null when the body is not that JSON. */
function errorType(body: string): string | null {
  try {
    const doc = JSON.parse(body) as { error?: { type?: unknown } } | null
    return typeof doc?.error?.type === 'string' ? doc.error.type : null
  } catch (err) {
    return err instanceof SyntaxError ? null : String(err)
  }
}

function* candidateStrings(text: string): Generator<string> {
  for (const line of text.split('\n')) {
    if (!line.includes('API Error: ')) continue
    yield line
    const trimmed = line.trim()
    if (!trimmed.startsWith('{')) continue
    let doc: unknown
    try {
      doc = JSON.parse(trimmed)
    } catch {
      continue // the raw line above is the only candidate
    }
    yield* stringLeaves(doc)
  }
}

function* stringLeaves(v: unknown): Generator<string> {
  if (typeof v === 'string') yield v
  else if (Array.isArray(v)) for (const x of v) yield* stringLeaves(x)
  else if (v && typeof v === 'object') for (const x of Object.values(v)) yield* stringLeaves(x)
}

const routePath = (stateDir: string) => join(stateDir, KERNEL_REVIEW_ROUTE_FILE)
const EMPTY: RouteDoc = {
  schema: SCHEMA,
  opusOutage: null,
  cyberOutage: null,
  safetyStops: {},
  last: null,
}

/**
 * One recorded outage. A hand-recorded one may carry only `since` or only `checkedAt`, and no `detail`: the missing
 * time is the other one. Neither a parseable time: malformed.
 */
function parseOutage(raw: unknown): OpusOutage | null | 'malformed' {
  if (raw == null) return null
  if (typeof raw !== 'object') return 'malformed'
  const o = raw as Record<string, unknown>
  const time = (x: unknown) =>
    typeof x === 'string' && Number.isFinite(Date.parse(x)) ? x : undefined
  const since = time(o.since) ?? time(o.checkedAt)
  const checkedAt = time(o.checkedAt) ?? since
  if (since === undefined || checkedAt === undefined) return 'malformed'
  const detail = typeof o.detail === 'string' ? o.detail : 'recorded without detail'
  return { since, checkedAt, detail }
}

/** Per-review safety stops; an entry without a known tier is dropped (that review just retries its tier). */
function parseSafetyStops(raw: unknown): Record<string, SafetyStop> {
  const out: Record<string, SafetyStop> = {}
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) return out
  for (const [id, v] of Object.entries(raw as Record<string, unknown>)) {
    const e = (v ?? {}) as Record<string, unknown>
    const tiers = Array.isArray(e.tiers)
      ? LADDER.filter(t => (e.tiers as unknown[]).includes(t))
      : []
    if (tiers.length === 0) continue
    out[id] = {
      tiers,
      at: typeof e.at === 'string' ? e.at : '',
      detail: typeof e.detail === 'string' ? e.detail : '',
    }
  }
  return out
}

const outageState = (o: OpusOutage | null): OutageState =>
  o === null ? { kind: 'none' } : { kind: 'outage', ...o }

function readDoc(stateDir: string): ReadState {
  const unreadable = (detail: string): ReadState => ({
    doc: EMPTY,
    outage: { kind: 'unreadable', detail },
    cyberOutage: { kind: 'none' },
  })
  const file = routePath(stateDir)
  if (!existsSync(file))
    return { doc: EMPTY, outage: { kind: 'none' }, cyberOutage: { kind: 'none' } }
  let d: Record<string, unknown>
  try {
    d = JSON.parse(readFileSync(file, 'utf8')) as Record<string, unknown>
  } catch (err) {
    return unreadable((err as Error).message)
  }
  if (d === null || typeof d !== 'object' || Array.isArray(d)) return unreadable('not an object')
  // A hand-written state file may omit `schema`; any other schema is not this file.
  if (d.schema !== undefined && d.schema !== SCHEMA) return unreadable('off-schema')
  const opus = parseOutage(d.opusOutage)
  if (opus === 'malformed') return unreadable('malformed opusOutage')
  const cyber = parseOutage(d.cyberOutage)
  if (cyber === 'malformed') return unreadable('malformed cyberOutage')
  const doc: RouteDoc = {
    schema: SCHEMA,
    opusOutage: opus,
    cyberOutage: cyber,
    safetyStops: parseSafetyStops(d.safetyStops),
    last: (d.last ?? null) as RouteDoc['last'],
  }
  return { doc, outage: outageState(opus), cyberOutage: outageState(cyber) }
}

const mutate = <T,>(stateDir: string, fn: (s: ReadState) => { doc: RouteDoc; value: T }): T =>
  withFileLockSync(
    routePath(stateDir),
    () => {
      const { doc, value } = fn(readDoc(stateDir))
      writeFileAtomic(routePath(stateDir), `${JSON.stringify(doc, null, 2)}\n`)
      return value
    },
    LOCK_OPTS,
  )

/** Whether a tier with this outage state may run now, and whether that run is its hourly probe. */
function tierOpen(s: OutageState, now: number): { open: boolean; probe: boolean } {
  if (s.kind === 'none') return { open: true, probe: false }
  if (s.kind === 'unreadable') return { open: true, probe: true }
  const checked = Date.parse(s.checkedAt)
  const due = !(checked <= now) || now - checked >= R305_GEMINI_SPILLOVER_OPUS_RETRY_MS
  return { open: due, probe: due }
}

/**
 * The pure route decision (module doc). `stopped` = the tiers this review's sessions safety-stopped on. `probe` is
 * true when the decision is the route's hourly retry (or an unreadable state file's rewrite), which the caller stamps.
 */
export function decideKernelReviewRoute(o: {
  readonly outage: OutageState
  readonly cyberOutage: OutageState
  readonly stopped: readonly ReviewerTier[]
  readonly nodes: () => readonly AgyNodeRecord[]
  readonly now: number
}): { readonly route: KernelReviewRoute; readonly probe: boolean } {
  const stopped = new Set(o.stopped)
  let why = 'opus_outage'
  if (!stopped.has('opus')) {
    const opus = tierOpen(o.outage, o.now)
    if (opus.open) return { route: { kind: 'opus' }, probe: opus.probe }
  } else if (!stopped.has('cyber')) {
    const cyber = tierOpen(o.cyberOutage, o.now)
    if (cyber.open) return { route: { kind: 'cyber' }, probe: cyber.probe }
    why = 'opus_safety_stop_cyber_outage'
  } else why = 'opus_cyber_safety_stop'
  if (stopped.has('neon'))
    return { route: { kind: 'wait', reason: `safety_stop_on_every_tier` }, probe: false }
  let remote: AgyNodeRecord[]
  try {
    remote = o.nodes().filter(n => n.node !== LOCAL_NODE) // never the coordinator's own node
  } catch (err) {
    const msg = (err as Error).message.split('\n', 1)[0]
    return { route: { kind: 'wait', reason: `agy_registry_unreadable (${msg})` }, probe: false }
  }
  const pick = selectGeminiSpillover(remote, {
    minSumPct: R305_GEMINI_SPILLOVER_MIN_SUM_PCT,
    now: o.now,
  })
  if (pick.useGemini) return { route: { kind: 'neon', node: pick.node }, probe: false }
  const reason = `${why}_gemini_below_${R305_GEMINI_SPILLOVER_MIN_SUM_PCT}pct:sum=${pick.sumPct}`
  return { route: { kind: 'wait', reason }, probe: false }
}

/** Decide one review's route, stamp a probe, and record the decision for `--status`. */
export function nextKernelReviewRoute(o: {
  readonly stateDir: string
  readonly reviewId: string
  readonly nodes: () => readonly AgyNodeRecord[]
  readonly now: number
}): { readonly route: KernelReviewRoute; readonly probe: boolean } {
  return mutate(o.stateDir, s => {
    const doc = s.doc
    const stopped = doc.safetyStops[o.reviewId]?.tiers ?? []
    const decision = decideKernelReviewRoute({
      ...{ outage: s.outage, cyberOutage: s.cyberOutage, stopped },
      ...{ nodes: o.nodes, now: o.now },
    })
    const at = new Date(o.now).toISOString()
    const stamp = (x: OpusOutage | null, kind: ReviewerTier) =>
      decision.probe && decision.route.kind === kind && x !== null ? { ...x, checkedAt: at } : x
    const last = { at, reviewId: o.reviewId, route: formatKernelReviewRoute(decision.route) }
    const opusOutage = stamp(doc.opusOutage, 'opus')
    const cyberOutage = stamp(doc.cyberOutage, 'cyber')
    return { doc: { ...doc, opusOutage, cyberOutage, last }, value: decision }
  })
}

/**
 * The post-merge dispatcher's decision for review `id` over the production AgY registry and gate state dir, with its
 * telemetry line (`R305_POST_MERGE_ROUTE_WAIT` for a wait; `R305_POST_MERGE_ROUTE` for cyber, neon or a probe).
 */
export function dispatchReviewRoute(
  env: NodeJS.ProcessEnv,
  id: string,
  say: (line: string) => void,
): KernelReviewRoute {
  const nodes = () => openAgyNodeStore({ env }).nodes()
  const stateDir = resolveStateDir(env)
  const d = nextKernelReviewRoute({ stateDir, reviewId: id, nodes, now: Date.now() })
  const stops = readDoc(stateDir).doc.safetyStops[id]
  const esc = stops ? ` escalation=safety_stop:${stops.tiers.join(',')}` : ''
  const line = `id=${id} ${formatKernelReviewRoute(d.route)}${d.probe ? ' probe=1' : ''}${esc}`
  if (d.route.kind === 'wait') say(`[kernel-post-merge-review] R305_POST_MERGE_ROUTE_WAIT ${line}`)
  else if (d.route.kind !== 'opus' || d.probe)
    say(`[kernel-post-merge-review] R305_POST_MERGE_ROUTE ${line}`)
  return d.route
}

/** The next tier of the ladder after `stopped` (what `--status` and the ledger reason name), else `wait`. */
const nextTier = (stopped: readonly ReviewerTier[]): ReviewerTier | 'wait' =>
  LADDER.find(t => !stopped.includes(t)) ?? 'wait'

/**
 * Record how review `reviewId`'s session on `route` ended (the one writer of outages and safety stops):
 *   - verdict: the route's outage (if any) is over, and the review's safety stops are dropped;
 *   - quota_outage: the Opus or Cyber outage opens (first) or is re-stamped (a Neon outage is the AgY registry's);
 *   - safety_stop: the tier is recorded for this review, and a recorded outage of that tier is re-stamped, never
 *     cleared (a safety-stopped hourly probe holds the outage another hour);
 *   - fault: nothing.
 * Returns the `--status` / ledger note: what changed and where the review goes next.
 */
export function recordReviewerSessionEnd(o: {
  readonly stateDir: string
  readonly reviewId: string
  readonly route: KernelReviewerRoute
  readonly end: ReviewerSessionEnd
  readonly now: number
}): string {
  const at = new Date(o.now).toISOString()
  const tier = o.route.kind
  const key = tier === 'opus' ? 'opusOutage' : tier === 'cyber' ? 'cyberOutage' : null
  switch (o.end.kind) {
    case 'fault':
      return `tier=${kernelReviewerTier(o.route)} fault`
    case 'verdict': {
      const { doc } = readDoc(o.stateDir)
      if ((key === null || doc[key] === null) && !doc.safetyStops[o.reviewId])
        return `tier=${kernelReviewerTier(o.route)} verdict`
      return mutate(o.stateDir, ({ doc: d }) => {
        const { [o.reviewId]: _dropped, ...safetyStops } = d.safetyStops
        const cleared = key !== null && d[key] !== null
        const next = { ...d, safetyStops, ...(key === null ? {} : { [key]: null }) }
        const note = `tier=${kernelReviewerTier(o.route)} verdict${cleared ? ` ${tier}_outage_cleared` : ''}`
        return { doc: next, value: note }
      })
    }
    case 'quota_outage': {
      if (key === null) return `tier=${kernelReviewerTier(o.route)} quota_outage (AgY registry)`
      const detail = o.end.detail
      return mutate(o.stateDir, ({ doc }) => {
        const outage = { since: doc[key]?.since ?? at, checkedAt: at, detail }
        return { doc: { ...doc, [key]: outage }, value: `tier=${tier} ${tier}_outage=${detail}` }
      })
    }
    case 'safety_stop': {
      const detail = o.end.detail
      return mutate(o.stateDir, ({ doc }) => {
        const prior = doc.safetyStops[o.reviewId]?.tiers ?? []
        const tiers = LADDER.filter(t => t === tier || prior.includes(t))
        const safetyStops = { ...doc.safetyStops, [o.reviewId]: { tiers, at, detail } }
        const held =
          key !== null && doc[key] !== null ? { [key]: { ...doc[key]!, checkedAt: at } } : {}
        const note = `tier=${kernelReviewerTier(o.route)} safety_stop escalate=${nextTier(tiers)}`
        return { doc: { ...doc, ...held, safetyStops }, value: note }
      })
    }
    default: {
      const never: never = o.end
      throw new Error(`unknown reviewer session end ${JSON.stringify(never)}`)
    }
  }
}

const outageLine = (name: string, s: OutageState): string =>
  s.kind === 'unreadable'
    ? `state_unreadable (${s.detail})`
    : s.kind === 'none'
      ? name
      : `${name}_outage since=${s.since} (${s.detail}) next_${name}_probe=${new Date(
          Date.parse(s.checkedAt) + R305_GEMINI_SPILLOVER_OPUS_RETRY_MS,
        ).toISOString()}`

/**
 * The `merge-queue-daemon --status` lines: the Opus / Cyber outages + next probes and the last route decision (a
 * `wait` names its reason), each in-flight kernel review's route from its `review_started` row, then each review that
 * safety-stopped: its stopped tiers and the tier it escalates to.
 */
export function kernelReviewRouteStatusLines(stateDir: string): string[] {
  const { doc, outage, cyberOutage } = readDoc(stateDir)
  const last = doc.last
    ? ` last=${doc.last.route} id=${doc.last.reviewId} at=${doc.last.at}`
    : ' last=-'
  const cyber = cyberOutage.kind === 'none' ? '' : ` ${outageLine('cyber', cyberOutage)}`
  const { records } = readLedger(ledgerPath(stateDir))
  const routes = new Map<string, string>()
  for (const r of records)
    if (r.kind === 'review_started' && r.reviewer !== null)
      routes.set(r.reviewId, formatKernelReviewRoute(r.reviewer))
  const inFlight = [...foldReviewStates(records).values()]
    .filter(s => s.attempt.kind === 'started' && routes.has(s.reviewId))
    .map(s => `    ${s.reviewId}: ${routes.get(s.reviewId)}`)
  const stops = Object.entries(doc.safetyStops).map(
    ([id, s]) =>
      `    ${id}: safety_stop tiers=${s.tiers.join(',')} escalate=${nextTier(s.tiers)} at=${s.at} (${s.detail})`,
  )
  return [
    `  kernel_review_route: ${outageLine('opus', outage)}${cyber}${last}`,
    ...inFlight,
    ...stops,
  ]
}
