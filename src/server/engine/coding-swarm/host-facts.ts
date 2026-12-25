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
  | 'live_routes'
  | 'verbs_sent'
  | 'route_coverage'

/** One-line meaning of every Root footer segment (the static legend; 1:1 with {@link RootFooterKey}, render order). */
const ROOT_PROGRESS_LEGEND: Readonly<Record<RootFooterKey, string>> = {
  left: '$<usd> (<pct>%) / <sec>s budget and seconds left',
  active_children: 'running sub-workers',
  active_finders: 'running finders',
  active_provers: 'running provers',
  unassigned_leads: 'unclaimed, unsettled leads',
  idle_worker_slots: 'free sub-worker slots',
  max_children: 'live sub-worker ceiling',
  uncollected_reports: 'reports wait_for_workers has not delivered',
  proves_run: 'kernel proves as N (authz=A non_authz=B)',
  confirmed: 'kernel confirmations, same split',
  transport_error_unresolved: 'prove keys last settled by a transport failure',
  reject_split: 'all rejected proves by kind; only kernel_open gaps reached the kernel',
  status_403: 'sends answered 403 / all sends',
  persona_exchanges: 'sends per persona as <id>:<n>,...',
  persona_401: 'per authenticated persona <id>:<401 answers>/<sends>',
  target_surface_collapsed: 'paths silent after one mutation (its METHOD path, persona, board seq)',
  board_leads: 'kovo-board lead notes posted',
  tier0_open: 'tier-0 coverage obligations owed an attempt',
  source_modules: '<inspected>/<total>',
  dirs_touched:
    '<touched>/<total> source directories with a module read (0/0: no source); while no finder runs, a closing ' +
    'unread_dirs=<unread>/<total> names the unread ones, then only those read since',
  route_ledger: 'operations discovered / wire-sent (0d/0s: none known yet)',
  live_routes: 'distinct METHOD /template operations the wire answered 2xx or 3xx',
  verbs_sent: 'sends per HTTP method, all rounds',
  route_coverage:
    'path of route-coverage.json: full raw liveRoutes ({op, statuses, liveExemplar}), sentRoutes (each answer by ' +
    'persona), discoveredRoutes ({op, origin}) and untouchedDirs lists (jq it)',
}

/** Every Root footer key in render order (the legend's own key order: exhaustive by the `Record` type). */
export const ROOT_FOOTER_KEYS: readonly RootFooterKey[] = Object.keys(
  ROOT_PROGRESS_LEGEND,
) as RootFooterKey[]

/** The static legend of the Root's `[host progress]` footer, one `key: meaning` row per {@link RootFooterKey}. */
export function renderRootProgressLegend(): string {
  const rows = ROOT_FOOTER_KEYS.map(key => `${key}: ${ROOT_PROGRESS_LEGEND[key]}`)
  return (
    'Each [host progress] line appends your footer: the first carries every fact, later ones only left and changed ' +
    'facts (one that drops out reads <key>=none: now zero / cleared); other zero or empty facts are omitted; host notices ' +
    `carry the full footer: ${rows.join('; ')}.`
  )
}
