/**
 * The ONE canonical host-fact renderer (Harness Design Law 3: raw host facts, never a cage). A `HostFact` is a named
 * raw value the host measured; the per-turn `[host progress]` tail, the Root footer, host notices and the static
 * prompt legend all render through this module, so a fact's name in a prompt doc can never drift from its name on
 * the wire of the conversation.
 *
 * The worker progress keys are a closed union and their legend a `Record` over it: adding a rendered key without its
 * one-line legend (or keeping a legend row for a deleted key) is a `tsc` error, so the legend stays 1:1.
 */
import { assertNever } from './seam-contracts.ts'

/** Raw per-worker activity facts carried by a child's `[host progress]` tail (`WorkerActivity.progressFacts`). */
export type WorkerProgressKey =
  | 'reads_since_live_probe'
  | 'browser_exchanges'
  | 'live_2xx'
  | 'live_3xx'
  | 'live_401'
  | 'live_4xx'
  | 'live_5xx'
  | 'live_other'
  | 'probes_since_prove'
  | 'source_reads'
  | 'live_probes'
  | 'prove_calls'
  | 'thought_only_streak'
  | 'leads_posted'
  | 'reads_since_lead'
  | 'unproved_signals'
  | 'last_reject'

/**
 * The proof-proximity radar's compact facts (`proof-proximity.ts`): rendered on the `wait_for_workers` idle surface
 * and the outer-wave handoff only (tool results / opening turns), never in a static legend or the per-turn footer.
 */
export type ProofProximityKey = 'confirmed_by_sev' | 'unescalated_footholds' | 'info_gain_5t'

/** One raw host-measured fact: a stable key and its native-unit value. */
export interface HostFact<Key extends string = string> {
  readonly key: Key
  readonly value: number | string
}

/**
 * How a fact list is rendered: `progress_tail` = `key value · key value` (the worker `[host progress]` tail),
 * `assigned` = `key=value key=value` (the Root footer and host notices).
 */
export type HostFactStyle = 'progress_tail' | 'assigned'

/** Render facts in one style (order preserved: callers own the stable order, never this renderer). */
export function renderHostFacts(facts: readonly HostFact[], style: HostFactStyle): string {
  switch (style) {
    case 'progress_tail':
      return facts.map(f => `${f.key} ${f.value}`).join(' · ')
    case 'assigned':
      return facts.map(f => `${f.key}=${f.value}`).join(' ')
    default:
      return assertNever(style, 'HostFactStyle')
  }
}

/**
 * Per-session delta of one fact list (Law 3 raw facts on the append-only tail, never a prefix rewrite): each call
 * returns the facts whose value changed since the previous call (caller order), then every previously shown key that is
 * now absent at its cleared value (`0` for a count, `none` otherwise). `reset()` starts a new baseline: a fresh session
 * shows every fact again. Keys are a closed union, so the shown map is bounded by it.
 */
export class HostFactDelta<Key extends string> {
  private shown = new Map<Key, number | string>()

  changed(facts: readonly HostFact<Key>[]): HostFact<Key>[] {
    const next = new Map<Key, number | string>()
    const out: HostFact<Key>[] = []
    for (const f of facts) {
      next.set(f.key, f.value)
      if (this.shown.get(f.key) !== f.value) out.push(f)
    }
    for (const [key, value] of this.shown)
      if (!next.has(key)) out.push({ key, value: typeof value === 'number' ? 0 : 'none' })
    this.shown = next
    return out
  }

  reset(): void {
    this.shown = new Map()
  }
}

/** One-line meaning of every worker progress key (the static legend; 1:1 with {@link WorkerProgressKey}). */
const WORKER_PROGRESS_LEGEND: Readonly<Record<WorkerProgressKey, string>> = {
  reads_since_live_probe: 'source / scratch commands since your latest live exchange',
  browser_exchanges: 'same-origin XHR / fetch exchanges captured by kovo.browser visits',
  live_2xx: 'live HTTP exchanges answered 2xx',
  live_3xx: 'answered 3xx',
  live_401: 'answered 401',
  live_4xx: 'answered 4xx other than 401',
  live_5xx: 'answered 5xx',
  live_other: 'any other status (transport 0, 1xx); the live_* buckets sum to your HTTP exchanges',
  probes_since_prove: 'live exchanges since your latest prove attempt',
  source_reads: 'executed non-kovo-run commands',
  live_probes: 'live exchanges (HTTP + browser)',
  prove_calls: 'prove attempts (each --prove run)',
  thought_only_streak: 'consecutive turns that carried only thinking (no tool call, no text)',
  leads_posted: 'kovo-board lead posts',
  reads_since_lead: 'source reads since your latest lead',
  unproved_signals:
    'routes (latest round) with a structural wire signal no settled same-method verdict retired; none = none open',
  last_reject:
    'your latest non-settling prove disposition (kind, METHOD /path oracle, reason); none = none since a confirm',
}

/** The static legend of a child's `[host progress]` activity facts, one `key: meaning` row per key. */
export function renderWorkerProgressLegend(): string {
  const rows = (Object.keys(WORKER_PROGRESS_LEGEND) as WorkerProgressKey[]).map(
    key => `${key}: ${WORKER_PROGRESS_LEGEND[key]}`,
  )
  return (
    'Each [host progress] line also carries your raw activity facts whose value changed since your previous line ' +
    `(a fresh session's first line carries all of them; a cleared fact reads 0 / none): ${rows.join('; ')}.`
  )
}

/** The Root's `[host progress]` footer segments (`root-finish-telemetry.ts`, `renderRootFooter`): a closed union. */
export type RootFooterKey =
  | 'left'
  | 'active_children'
  | 'idle_worker_slots'
  | 'max_children'
  | 'proves_run'
  | 'confirmed'
  | 'transport_error_unresolved'
  | 'reject_split'
  | 'status_403'
  | 'persona_exchanges'
  | 'persona_401'
  | 'target_surface_collapsed'
  | 'board_leads_unclaimed'
  | 'tier0_open'
  | 'source_modules'
  | 'dirs_touched'
  | 'unprobed_route_families'
  | 'unproved_2xx_ops'
  | 'untested_strata_ops'
  | 'unprobed_routes'
  | 'unprobed_write_routes'
  | 'notfound_only_routes'
  | 'no_write_sibling'
  | 'prove_thrash_max'
  | 'route_coverage'

/** One-line meaning of every Root footer segment (the static legend; 1:1 with {@link RootFooterKey}, render order). */
const ROOT_PROGRESS_LEGEND: Readonly<Record<RootFooterKey, string>> = {
  left: '$<usd> (<pct>%) / <sec>s budget and seconds left (host notices only)',
  active_children: 'sub-workers running now',
  idle_worker_slots: 'max_children minus active_children',
  max_children: 'the live concurrent sub-worker ceiling',
  proves_run: 'kernel prove calls so far as N (authz=A non_authz=B)',
  confirmed: 'kernel confirmations, same split',
  transport_error_unresolved: 'prove keys whose latest verdict is a transport failure',
  reject_split: 'settled non-confirmed proves as (not_applicable=N gap=M transient=K)',
  status_403: 'brokered sends answered 403 / all brokered sends (share)',
  persona_exchanges: 'brokered sends per configured persona as <id>:<n>,...',
  persona_401: 'per authenticated persona <id>:<401 answers>/<sends>',
  target_surface_collapsed: 'paths silent after one mutation (its METHOD path, persona, board seq)',
  board_leads_unclaimed: 'board leads no verify worker covers',
  tier0_open: 'tier-0 coverage obligations still owed an attempt',
  source_modules: '<inspected>/<total> white-box source modules read',
  dirs_touched: '<touched>/<total> source directories with a module read',
  unprobed_route_families: 'wire-observed route prefixes no prove named',
  unproved_2xx_ops:
    'operations an anonymous persona or 2+ distinct (tenant, role) strata got a 2xx on, no prove settled',
  untested_strata_ops: 'operations missing a configured (tenant, role) stratum',
  unprobed_routes:
    'declared-spec/wire/served-spec METHOD /template no explore round sent, no prove named',
  unprobed_write_routes: 'unprobed_routes not GET / HEAD / OPTIONS',
  notfound_only_routes: 'explored routes that only ever answered 404',
  no_write_sibling: 'GET collections with no POST/PUT/PATCH/DELETE sent on them or their /:id',
  prove_thrash_max: '<n>(<op>) the never-confirmed operation with the most proves',
  route_coverage:
    'path of route-coverage.json: full unprovedLive2xxOps, routeStrataGaps, untouchedDirs, unprobedRoutes, ' +
    'notFoundOnlyRoutes, thrashRoutes lists (jq it)',
}

/** Every Root footer key in render order (the legend's own key order: exhaustive by the `Record` type). */
export const ROOT_FOOTER_KEYS: readonly RootFooterKey[] = Object.keys(
  ROOT_PROGRESS_LEGEND,
) as RootFooterKey[]

/** The static legend of the Root's `[host progress]` footer, one `key: meaning` row per {@link RootFooterKey}. */
export function renderRootProgressLegend(): string {
  const rows = ROOT_FOOTER_KEYS.map(key => `${key}: ${ROOT_PROGRESS_LEGEND[key]}`)
  return (
    'Each [host progress] line appends your footer: the first carries every fact, later ones only changed facts ' +
    '(one that drops out reads <key>=none: now zero / cleared); zero or empty facts are omitted; host notices ' +
    `carry the full footer: ${rows.join('; ')}.`
  )
}
