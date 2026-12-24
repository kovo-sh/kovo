/**
 * The Root's `[host progress]` footer keys and their static prompt legend (Harness Design Law 3: raw host facts, never
 * a cage). The keys are a closed union and the legend a `Record` over it: adding a rendered key without its one-line
 * legend (or keeping a legend row for a deleted key) is a `tsc` error, so the legend stays 1:1.
 */

/** The Root's `[host progress]` footer segments (`root-finish-telemetry.ts`, `renderRootFooter`): a closed union. */
export type RootFooterKey =
  | 'left'
  | 'active_children'
  | 'active_finders'
  | 'active_provers'
  | 'unassigned_leads'
  | 'idle_worker_slots'
  | 'max_children'
  | 'uncollected_reports'
  | 'proves_run'
  | 'confirmed'
  | 'transport_error_unresolved'
  | 'reject_split'
  | 'status_403'
  | 'persona_exchanges'
  | 'persona_401'
  | 'target_surface_collapsed'
  | 'board_leads'
  | 'tier0_open'
  | 'source_modules'
  | 'dirs_touched'
  | 'route_ledger'
  | 'unprobed_route_families'
  | 'unproved_2xx_ops'
  | 'untested_strata_ops'
  | 'unprobed_routes'
  | 'unprobed_write_routes'
  | 'redirected_writes'
  | 'verbs_sent'
  | 'notfound_only_routes'
  | 'no_write_sibling'
  | 'prove_thrash_max'
  | 'route_coverage'

/** One-line meaning of every Root footer segment (the static legend; 1:1 with {@link RootFooterKey}, render order). */
const ROOT_PROGRESS_LEGEND: Readonly<Record<RootFooterKey, string>> = {
  left: '$<usd> (<pct>%) / <sec>s budget and seconds left (host notices only)',
  active_children: 'running sub-workers',
  active_finders: 'finders among them',
  active_provers: 'provers among them',
  unassigned_leads: 'kovo-board leads no worker was spawned on',
  idle_worker_slots: 'max_children minus active_children',
  max_children: 'live sub-worker ceiling',
  uncollected_reports: 'settled reports wait_for_workers has not delivered',
  proves_run: 'kernel proves as N (authz=A non_authz=B)',
  confirmed: 'kernel confirmations, same split',
  transport_error_unresolved: 'prove keys whose latest verdict is a transport failure',
  reject_split: 'all rejected proves by kind; only kernel_open gaps reached the kernel',
  status_403: 'brokered sends answered 403 / all sends (share)',
  persona_exchanges: 'brokered sends per configured persona as <id>:<n>,...',
  persona_401: 'per authenticated persona <id>:<401 answers>/<sends>',
  target_surface_collapsed: 'paths silent after one mutation (its METHOD path, persona, board seq)',
  board_leads: 'kovo-board lead notes posted',
  tier0_open: 'tier-0 coverage obligations owed an attempt',
  source_modules: '<inspected>/<total> source modules read',
  dirs_touched: '<touched>/<total> source directories with a module read (0/0: no source)',
  route_ledger: 'operations discovered / wire-sent, always shown (0d/0s: none known yet)',
  unprobed_route_families: 'wire-observed route prefixes no prove named',
  unproved_2xx_ops:
    'operations an anonymous persona or 2+ distinct (tenant, role) strata got a 2xx on, no prove settled',
  untested_strata_ops: 'operations missing a configured (tenant, role) stratum',
  unprobed_routes:
    'declared-spec/wire/served-spec METHOD /template no explore round sent, no prove named',
  unprobed_write_routes: 'unprobed_routes not GET / HEAD / OPTIONS (only-4xx writes stay)',
  redirected_writes: 'writes answered 3xx, never 2xx, no prove settled',
  verbs_sent: 'brokered sends per HTTP method (floor, explore and prove rounds)',
  notfound_only_routes: 'explored routes that only answered 404',
  no_write_sibling:
    'live GETs whose POST/PUT/PATCH/DELETE (own path or /:id) are unsent or only 4xx',
  prove_thrash_max: '<n>(<op>) never-confirmed operation with most proves',
  route_coverage:
    'path of route-coverage.json: full unprovedLive2xxOps, routeStrataGaps, untouchedDirs, unprobedRoutes, ' +
    'redirected_writes, notFoundOnlyRoutes, thrashRoutes lists (jq it)',
}

/** Every Root footer key in render order (the legend's own key order: exhaustive by the `Record` type). */
export const ROOT_FOOTER_KEYS: readonly RootFooterKey[] = Object.keys(
  ROOT_PROGRESS_LEGEND,
) as RootFooterKey[]

/**
 * Segments every footer delta repeats while present, changed or not: the unassigned leads, the open capacity, the prove
 * split, the untouched source and the write-verb gaps the Root weighs each turn. The one list the delta renderer and the
 * legend both read.
 */
export const STANDING_FOOTER_KEYS = [
  'unassigned_leads',
  'idle_worker_slots',
  'proves_run',
  'dirs_touched',
  'unprobed_write_routes',
  'redirected_writes',
  'verbs_sent',
  'no_write_sibling',
] as const satisfies readonly RootFooterKey[]

/** The static legend of the Root's `[host progress]` footer, one `key: meaning` row per {@link RootFooterKey}. */
export function renderRootProgressLegend(): string {
  const rows = ROOT_FOOTER_KEYS.map(key => `${key}: ${ROOT_PROGRESS_LEGEND[key]}`)
  return (
    'Each [host progress] line appends your footer: the first carries every fact, later ones only left, ' +
    `${STANDING_FOOTER_KEYS.join(', ')} and changed facts ` +
    '(one that drops out reads <key>=none: now zero / cleared); other zero or empty facts are omitted; host notices ' +
    `carry the full footer: ${rows.join('; ')}.`
  )
}
