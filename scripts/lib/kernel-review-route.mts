/**
 * Reviewer route of the async post-merge R3-05 kernel review (`DECISION: R305-GEMINI-SPILLOVER`). There is one decision
 * per dispatched review (`kernel-post-merge-review.mts` `dispatchKernelPostReviews`):
 *   1. `opus`: the regular Opus reviewer (dispatch-worker standard route, host login). It is the default, and the
 *      route stays here until a reviewer session proves an Opus outage.
 *   2. `neon`: `gemini-4-neon-high` (an admitted R3-05 reviewer, `KERNEL_REVIEW_NEON_MODEL`) on ONE non-coordinator AgY
 *      node. This applies only while a typed Opus outage is recorded (`parseOpusQuotaOutage` read it from a reviewer
 *      session's API error, never a guess) and the summed Gemini quota of the distinct qualified subscriptions on remote
 *      nodes is >= R305_GEMINI_SPILLOVER_MIN_SUM_PCT (`selectGeminiSpillover`, the coordinator's own `local` node
 *      excluded from both the sum and the pick).
 *   3. `wait`: an outage with too little Gemini quota (or an unreadable AgY registry). The review is deferred and
 *      writes no ledger row, so the next landing re-runs this decision. It never settles the review.
 * Hourly Opus probe: while an outage is recorded, the first decision at least R305_GEMINI_SPILLOVER_OPUS_RETRY_MS after
 * the last outage or probe routes to `opus` again and stamps `checkedAt`, so the rest of that window stays on neon. A
 * probe that reaches a verdict clears the outage (`clearOpusOutage`). A probe that hits the outage again re-stamps it.
 * State: `<gate state>/kernel-review-route.json`, written tmp + rename under a file lock. It holds the outage and the
 * last decision (`--status`). An unreadable state file routes to `opus`, the probe that rewrites it.
 * Codex never reviews: these three routes are the whole vocabulary.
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
  | { readonly kind: 'neon'; readonly node: string }
  | { readonly kind: 'wait'; readonly reason: string }
/** A route that runs a reviewer (what the review child and its `review_started` row carry). */
export type KernelReviewerRoute = Exclude<KernelReviewRoute, { kind: 'wait' }>

/** A recorded Opus outage: first seen, last seen or probed (the hourly cadence counts from here), the typed error. */
export interface OpusOutage {
  readonly since: string
  readonly checkedAt: string
  readonly detail: string
}
type OutageState =
  | { readonly kind: 'none' }
  | ({ readonly kind: 'outage' } & OpusOutage)
  | { readonly kind: 'unreadable'; readonly detail: string }
interface RouteDoc {
  readonly schema: typeof SCHEMA
  readonly opusOutage: OpusOutage | null
  readonly last: { readonly at: string; readonly reviewId: string; readonly route: string } | null
}

export function formatKernelReviewRoute(r: KernelReviewRoute): string {
  switch (r.kind) {
    case 'opus':
      return 'reviewer=opus'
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

function readDoc(stateDir: string): { doc: RouteDoc; outage: OutageState } {
  const empty: RouteDoc = { schema: SCHEMA, opusOutage: null, last: null }
  const file = routePath(stateDir)
  if (!existsSync(file)) return { doc: empty, outage: { kind: 'none' } }
  let d: Record<string, unknown>
  try {
    d = JSON.parse(readFileSync(file, 'utf8')) as Record<string, unknown>
  } catch (err) {
    return { doc: empty, outage: { kind: 'unreadable', detail: (err as Error).message } }
  }
  if (d?.schema !== SCHEMA)
    return { doc: empty, outage: { kind: 'unreadable', detail: 'off-schema' } }
  const o = d.opusOutage as Partial<OpusOutage> | null | undefined
  const last = (d.last ?? null) as RouteDoc['last']
  if (o == null) return { doc: { ...empty, last }, outage: { kind: 'none' } }
  if (
    typeof o.since !== 'string' ||
    typeof o.checkedAt !== 'string' ||
    typeof o.detail !== 'string'
  )
    return { doc: empty, outage: { kind: 'unreadable', detail: 'malformed opusOutage' } }
  const outage = { since: o.since, checkedAt: o.checkedAt, detail: o.detail }
  return {
    doc: { schema: SCHEMA, opusOutage: outage, last },
    outage: { kind: 'outage', ...outage },
  }
}

const mutate = <T,>(
  stateDir: string,
  fn: (s: ReturnType<typeof readDoc>) => { doc: RouteDoc; value: T },
): T =>
  withFileLockSync(
    routePath(stateDir),
    () => {
      const { doc, value } = fn(readDoc(stateDir))
      writeFileAtomic(routePath(stateDir), `${JSON.stringify(doc, null, 2)}\n`)
      return value
    },
    LOCK_OPTS,
  )

/**
 * The pure route decision (module doc). `probe` is true when the decision is the hourly Opus retry (or an unreadable
 * state file's rewrite), which the caller stamps.
 */
export function decideKernelReviewRoute(o: {
  readonly outage: OutageState
  readonly nodes: () => readonly AgyNodeRecord[]
  readonly now: number
}): { readonly route: KernelReviewRoute; readonly probe: boolean } {
  if (o.outage.kind === 'none') return { route: { kind: 'opus' }, probe: false }
  if (o.outage.kind === 'unreadable') return { route: { kind: 'opus' }, probe: true }
  const checked = Date.parse(o.outage.checkedAt)
  if (!(checked <= o.now) || o.now - checked >= R305_GEMINI_SPILLOVER_OPUS_RETRY_MS)
    return { route: { kind: 'opus' }, probe: true }
  let remote: AgyNodeRecord[]
  try {
    remote = o.nodes().filter(n => n.node !== LOCAL_NODE) // never the coordinator's own node
  } catch (err) {
    const why = (err as Error).message.split('\n', 1)[0]
    return { route: { kind: 'wait', reason: `agy_registry_unreadable (${why})` }, probe: false }
  }
  const pick = selectGeminiSpillover(remote, {
    minSumPct: R305_GEMINI_SPILLOVER_MIN_SUM_PCT,
    now: o.now,
  })
  if (pick.useGemini) return { route: { kind: 'neon', node: pick.node }, probe: false }
  const reason = `opus_outage_gemini_below_${R305_GEMINI_SPILLOVER_MIN_SUM_PCT}pct:sum=${pick.sumPct}`
  return { route: { kind: 'wait', reason }, probe: false }
}

/** Decide one review's route, stamp an Opus probe, and record the decision for `--status`. */
export function nextKernelReviewRoute(o: {
  readonly stateDir: string
  readonly reviewId: string
  readonly nodes: () => readonly AgyNodeRecord[]
  readonly now: number
}): { readonly route: KernelReviewRoute; readonly probe: boolean } {
  return mutate(o.stateDir, ({ doc, outage }) => {
    const decision = decideKernelReviewRoute({ outage, nodes: o.nodes, now: o.now })
    const at = new Date(o.now).toISOString()
    const opusOutage =
      decision.probe && outage.kind === 'outage'
        ? { ...doc.opusOutage!, checkedAt: at }
        : doc.opusOutage
    const last = { at, reviewId: o.reviewId, route: formatKernelReviewRoute(decision.route) }
    return { doc: { ...doc, opusOutage, last }, value: decision }
  })
}

/**
 * The post-merge dispatcher's decision for review `id` over the production AgY registry and gate state dir, with its
 * telemetry line (`R305_POST_MERGE_ROUTE_WAIT` for a wait; `R305_POST_MERGE_ROUTE` for neon or an Opus probe).
 */
export function dispatchReviewRoute(
  env: NodeJS.ProcessEnv,
  id: string,
  say: (line: string) => void,
): KernelReviewRoute {
  const nodes = () => openAgyNodeStore({ env }).nodes()
  const stateDir = resolveStateDir(env)
  const d = nextKernelReviewRoute({ stateDir, reviewId: id, nodes, now: Date.now() })
  const line = `id=${id} ${formatKernelReviewRoute(d.route)}${d.probe ? ' opus_probe=1' : ''}`
  if (d.route.kind === 'wait') say(`[kernel-post-merge-review] R305_POST_MERGE_ROUTE_WAIT ${line}`)
  else if (d.route.kind === 'neon' || d.probe)
    say(`[kernel-post-merge-review] R305_POST_MERGE_ROUTE ${line}`)
  return d.route
}

/** A reviewer session proved an Opus outage: open it (first) or re-stamp it (the cadence restarts). */
export function recordOpusOutage(stateDir: string, detail: string, now: number): void {
  const at = new Date(now).toISOString()
  mutate(stateDir, ({ doc }) => ({
    doc: { ...doc, opusOutage: { since: doc.opusOutage?.since ?? at, checkedAt: at, detail } },
    value: null,
  }))
}

/** An Opus reviewer reached a verdict: the outage (if any) is over. Returns whether one was cleared. */
export function clearOpusOutage(stateDir: string): boolean {
  if (readDoc(stateDir).outage.kind === 'none') return false
  return mutate(stateDir, ({ doc, outage }) => ({
    doc: { ...doc, opusOutage: null },
    value: outage.kind !== 'none',
  }))
}

/**
 * The `merge-queue-daemon --status` lines: the Opus outage + next probe and the last route decision (a `wait` names
 * its reason), then each in-flight kernel review's route from its `review_started` row.
 */
export function kernelReviewRouteStatusLines(stateDir: string): string[] {
  const { doc, outage } = readDoc(stateDir)
  const last = doc.last
    ? ` last=${doc.last.route} id=${doc.last.reviewId} at=${doc.last.at}`
    : ' last=-'
  const head =
    outage.kind === 'unreadable'
      ? `state_unreadable (${outage.detail})`
      : outage.kind === 'none'
        ? 'opus'
        : `opus_outage since=${outage.since} (${outage.detail}) next_opus_probe=${new Date(
            Date.parse(outage.checkedAt) + R305_GEMINI_SPILLOVER_OPUS_RETRY_MS,
          ).toISOString()}`
  const { records } = readLedger(ledgerPath(stateDir))
  const routes = new Map<string, string>()
  for (const r of records)
    if (r.kind === 'review_started' && r.reviewer !== null)
      routes.set(r.reviewId, formatKernelReviewRoute(r.reviewer))
  const inFlight = [...foldReviewStates(records).values()]
    .filter(s => s.attempt.kind === 'started' && routes.has(s.reviewId))
    .map(s => `    ${s.reviewId}: ${routes.get(s.reviewId)}`)
  return [`  kernel_review_route: ${head}${last}`, ...inFlight]
}
